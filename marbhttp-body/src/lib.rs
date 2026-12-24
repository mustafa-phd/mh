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
        #[repr(u8)]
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
    use marbhttp_header_secure::{value_control_free, ByteSink, SinkOverflow};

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
    const SUFFIX_NONE: u8 = 0;
    const SUFFIX_CRLF: u8 = 1;
    const SUFFIX_FINAL_CHUNK: u8 = 2;
    const SUFFIX_EMPTY_FINAL: u8 = 3;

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
        (hdr[16], hdr[17]) = (b'\r', b'\n');
        (hdr, pos as u8)
    }

    /// Returns the exact wire byte length of a single chunk frame for `payload_len` bytes,
    /// or `0` when `payload_len == 0` (empty slices emit no chunk frame).
    #[inline(always)]
    pub const fn chunk_encoded_len(payload_len: usize) -> usize {
        if payload_len == 0 {
            0
        } else {
            ((usize::BITS - payload_len.leading_zeros()).div_ceil(4) as usize).saturating_add(4).saturating_add(payload_len)
        }
    }

    macro_rules! encode_const_fns {
        ($($(#[$m:meta])* $name:ident $(<$lt:lifetime>)? ($($p:ident: $pt:ty),*) -> $ret:ty => $body:expr;)*) => {
            $($(#[$m])* #[inline(always)] pub const fn $name $(<$lt>)? ($($p: $pt),*) -> $ret { $body })*
        };
    }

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
        #[inline(always)]
        const fn build(payload: &'a [u8], empty_suf: u8, non_empty_suf: u8) -> Self {
            let (hdr, hdr_start) = format_chunk_header(payload.len());
            Self { hdr, hdr_start, suffix_kind: if payload.is_empty() { empty_suf } else { non_empty_suf }, payload }
        }
        encode_const_fns!(
            /// Frames `payload` into stack-formatted prefix + borrowed payload + CRLF suffix slices.
            ///
            /// An empty `payload` produces an empty frame (`wire_len() == 0`) with empty slices.
            new(payload: &'a [u8]) -> Self => Self::build(payload, SUFFIX_NONE, SUFFIX_CRLF);
            /// Frames the final `payload` coalesced with the terminating `0\r\n\r\n` chunk in one vectored write.
            ///
            /// When `payload` is empty, emits only the 5-byte `0\r\n\r\n` terminator in [`Self::suffix`].
            new_final(payload: &'a [u8]) -> Self => Self::build(payload, SUFFIX_EMPTY_FINAL, SUFFIX_FINAL_CHUNK);
        );
        #[inline(always)]
        pub(crate) const fn raw(payload: &'a [u8]) -> Self {
            Self { hdr: [0u8; 18], hdr_start: 18, suffix_kind: SUFFIX_NONE, payload }
        }
        crate::const_getters!(
            /// Returns the borrowed payload slice without copying.
            payload() -> &'a [u8] => |s| s.payload;
            /// Returns the trailing frame suffix slice (`""`, `"\r\n"`, `"\r\n0\r\n\r\n"`, or `"0\r\n\r\n"`), respecting any prior [`Self::advance`].
            suffix() -> &'static [u8] => |s| {
                let raw: &'static [u8] = match s.suffix_kind & 0x03 { SUFFIX_CRLF => b"\r\n", SUFFIX_FINAL_CHUNK => b"\r\n0\r\n\r\n", SUFFIX_EMPTY_FINAL => b"0\r\n\r\n", _ => b"" };
                let off = (s.suffix_kind >> 2) as usize;
                if off >= raw.len() { b"" } else { raw.split_at(off).1 }
            };
            /// Returns `true` if this frame includes the terminating `0\r\n\r\n` chunk.
            is_final() -> bool => |s| (s.suffix_kind & 0x03) >= SUFFIX_FINAL_CHUNK;
            /// Returns `true` if this frame emits zero wire bytes.
            is_empty() -> bool => |s| s.wire_len() == 0;
            /// Returns the total framed wire length in bytes (`0` when empty).
            wire_len() -> usize => |s| (18 - s.hdr_start as usize).saturating_add(s.payload.len()).saturating_add(s.suffix().len());
        );
        /// Advances this frame's cursor by `n` written bytes in O(1) for zero-copy resumption across short `write_vectored` calls.
        #[inline(always)]
        pub const fn advance(&mut self, mut n: usize) {
            let p = 18 - self.hdr_start as usize;
            let tp = if n < p { n } else { p };
            self.hdr_start += tp as u8;
            n -= tp;
            if n > 0 {
                let b = self.payload.len();
                let tb = if n < b { n } else { b };
                self.payload = self.payload.split_at(tb).1;
                n -= tb;
            }
            if n > 0 {
                let s = self.suffix().len();
                self.suffix_kind += (if n < s { n } else { s } as u8) << 2;
            }
        }
        crate::inline_methods! {
            /// Returns the stack-formatted `<hex-len>\r\n` prefix slice (empty for raw or empty frames).
            pub fn prefix(&self) -> &[u8] { &self.hdr[self.hdr_start as usize..] }
            /// Returns `[prefix, payload, suffix]` slices for zero-copy vectored writes.
            pub fn slices(&self) -> [&[u8]; 3] { [self.prefix(), self.payload, self.suffix()] }
            /// Returns `[IoSlice; 3]` ready for `std::io::Write::write_vectored`.
            #[cfg(feature = "std")]
            pub fn io_slices(&self) -> [std::io::IoSlice<'_>; 3] { [std::io::IoSlice::new(self.prefix()), std::io::IoSlice::new(self.payload), std::io::IoSlice::new(self.suffix())] }
        }
    }

    encode_const_fns!(
        /// Creates a zero-copy [`VectoredChunk`] frame for `payload` without copying payload bytes.
        frame_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> => VectoredChunk::new(payload);
        /// Creates a zero-copy [`VectoredChunk`] coalescing `payload` with the terminating `0\r\n\r\n` chunk.
        frame_final_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> => VectoredChunk::new_final(payload);
        /// Derives RFC 9112 outbound response [`Framing`] from HTTP minor `version` (`0` = 1.0, `1` = 1.1),
        /// `status` code, originating `method`, and optional `content_length` (never emitting HTTP/1.0 chunked).
        outbound_response_framing(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Framing, EncodeError> => {
            if version > 1 || status < 100 || status > 999 || ((status < 200 || status == 204 || (matches!(method, RequestMethod::Connect) && status < 300)) && content_length.is_some()) { return Err(EncodeError::InvalidFraming); }
            if response_has_no_body(status, method) { return Ok(Framing::NoBody); }
            Ok(match content_length { Some(n) => Framing::ContentLength(n), None if version == 1 => Framing::Chunked, None => Framing::CloseDelimited })
        };
        /// Derives RFC 9112 outbound request [`Framing`] from HTTP minor `version`, optional `content_length`,
        /// and `chunked` flag (rejecting HTTP/1.0 chunked and CL+chunked conflicts).
        outbound_request_framing(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Framing, EncodeError> => {
            if version > 1 || (chunked && (version == 0 || content_length.is_some())) { return Err(EncodeError::InvalidFraming); }
            Ok(if chunked { Framing::Chunked } else if let Some(n) = content_length { Framing::ContentLength(n) } else { Framing::NoBody })
        };
    );

    #[inline(always)]
    fn write_atomic<S: ByteSink + ?Sized, T, E>(out: &mut S, f: impl FnOnce(&mut S) -> Result<T, E>) -> Result<T, E> {
        let start = out.len();
        let res = f(out);
        if res.is_err() {
            out.truncate(start);
        }
        res
    }

    /// Writes a single HTTP/1.1 chunk (`<hex-len>\r\n<data>\r\n`) into `out`.
    ///
    /// An empty `data` slice is a no-op returning `Ok(0)` so callers never accidentally emit a
    /// premature terminating `0\r\n` chunk. On [`EncodeError::SinkOverflow`], `out` is rolled back
    /// to its prior length.
    #[inline]
    pub fn encode_chunk<S: ByteSink + ?Sized>(data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        let len = data.len();
        if len == 0 {
            return Ok(0);
        }
        let hex_len = (usize::BITS - len.leading_zeros()).div_ceil(4) as usize;
        let total = hex_len.checked_add(len).and_then(|n| n.checked_add(4)).ok_or(EncodeError::SinkOverflow)?;
        if let Some(dst) = out.try_claim_slice(total) {
            let (mut n, mut pos) = (len, hex_len);
            while pos > 0 {
                pos -= 1;
                dst[pos] = HEX_LOWER[n & 0xF];
                n >>= 4;
            }
            (dst[hex_len], dst[hex_len + 1], dst[total - 2], dst[total - 1]) = (b'\r', b'\n', b'\r', b'\n');
            dst[hex_len + 2..hex_len + 2 + len].copy_from_slice(data);
            return Ok(total);
        }
        let (hdr, pos) = format_chunk_header(len);
        write_atomic(out, |out| {
            out.reserve(total);
            for s in [&hdr[pos as usize..], data, b"\r\n"] {
                out.try_extend_from_slice(s)?;
            }
            Ok(total)
        })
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
    pub fn encode_chunk_end_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, &[u8], &[u8], bool) -> Result<(), EncodeError>>(
        trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F,
    ) -> Result<usize, EncodeError> {
        let mut iter = trailers.into_iter();
        let Some(first) = iter.next() else { return encode_chunk_end(out) };
        let start = out.len();
        write_atomic(out, |out| {
            out.reserve(32);
            out.try_extend_from_slice(b"0\r\n")?;
            for (i, (name, value)) in core::iter::once(first).chain(iter).enumerate() {
                let has_us = crate::validate_token_name(name).ok_or(EncodeError::InvalidTrailerName)?;
                if !value_control_free(value) {
                    return Err(EncodeError::InvalidTrailerValue);
                }
                check(i + 1, name, value, has_us)?;
                let line_len = name.len().checked_add(value.len()).and_then(|n| n.checked_add(4)).ok_or(EncodeError::SinkOverflow)?;
                if let Some(dst) = out.try_claim_slice(line_len) {
                    let nl = name.len();
                    dst[..nl].copy_from_slice(name);
                    dst[nl + 2..nl + 2 + value.len()].copy_from_slice(value);
                    (dst[nl], dst[nl + 1], dst[line_len - 2], dst[line_len - 1]) = (b':', b' ', b'\r', b'\n');
                } else {
                    out.reserve(line_len.saturating_add(2));
                    for s in [name, b": ".as_slice(), value, b"\r\n".as_slice()] {
                        out.try_extend_from_slice(s)?;
                    }
                }
            }
            out.try_extend_from_slice(b"\r\n")?;
            Ok(out.len() - start)
        })
    }

    /// Writes the terminating chunk (`0\r\n`), validated RFC 9110 trailer lines, and final `\r\n` into `out`.
    ///
    /// Rejects empty or non-`tchar` trailer names and control bytes in trailer values, rolling back
    /// `out` to its prior length on any error.
    #[inline]
    pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
        encode_chunk_end_with_trailers_checked(trailers, out, |_, _, _, _| Ok(()))
    }

    /// Policy hook validating outbound HTTP trailer headers (no-op for syntax-only `marbhttp-body`,
    /// RFC 9110 §6.5.1 + optional allowlist for `marbhttp-body-secure`).
    #[doc(hidden)]
    pub trait EncodePolicy: Copy {
        /// Validates one outbound trailer `(count, name, value, has_underscore)` after basic syntax checks.
        fn check_trailer(&self, count: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError>;
    }

    impl EncodePolicy for () {
        #[inline(always)]
        fn check_trailer(&self, _: usize, _: &[u8], _: &[u8], _: bool) -> Result<(), EncodeError> {
            Ok(())
        }
    }

    macro_rules! impl_encoder_policy {
        () => {
            /// Returns a copy of the encoder's policy.
            #[inline(always)]
            pub const fn policy(&self) -> P {
                self.policy
            }
            /// Replaces the encoder's policy and returns `self`.
            #[inline(always)]
            pub const fn set_policy(mut self, policy: P) -> Self {
                (self.policy = policy, self).1
            }
            /// Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes.
            #[inline]
            pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
                self.frame_inner(payload, false)
            }
            /// Frames the final `payload` coalesced with `0\r\n\r\n` (when chunked) as a zero-copy [`VectoredChunk`], marking the encoder finished.
            #[inline]
            pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
                self.frame_inner(payload, true)
            }
            /// Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished.
            #[inline]
            pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
                let p = self.policy;
                self.finish_with_trailers_checked(trailers, out, |n, name, val, has_us| p.check_trailer(n, name, val, has_us))
            }
        };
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
        encode_const_fns!(
            /// Creates a new chunked encoder.
            new() -> Self => Self::with_policy(());
        );
    }

    impl<P: EncodePolicy> ChunkedEncoder<P> {
        encode_const_fns!(
            /// Creates a new chunked encoder with the given trailer [`EncodePolicy`].
            with_policy(policy: P) -> Self => Self { payload_written: 0, wire_written: 0, finished: false, policy };
        );
        impl_encoder_policy!();
        crate::inline_methods! {
            /// Resets the encoder for reuse on a new message while preserving policy.
            pub fn reset(&mut self) { (self.payload_written, self.wire_written, self.finished) = (0, 0, false); }
            /// Writes the terminating `0\r\n\r\n` frame into `out`, marking the encoder finished.
            pub fn finish[S: ByteSink + ?Sized](&mut self, out: &mut S) -> Result<usize, EncodeError> { if self.finished { Err(EncodeError::AlreadyFinished) } else { self.commit_finish(encode_chunk_end(out)) } }
            /// Writes the terminating chunk and policy-checked trailer lines into `out`, marking the encoder finished.
            #[doc(hidden)]
            pub fn finish_with_trailers_checked['a, S: ByteSink + ?Sized, F: FnMut(usize, &[u8], &[u8], bool) -> Result<(), EncodeError>](&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EncodeError> {
                if self.finished { Err(EncodeError::AlreadyFinished) } else { self.commit_finish(encode_chunk_end_with_trailers_checked(trailers, out, check)) }
            }
            /// Encodes `data` as one chunk frame into `out`, returning wire bytes written.
            pub fn write_chunk[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                let n = encode_chunk(data, out)?;
                (self.payload_written, self.wire_written) = (self.payload_written + data.len() as u64, self.wire_written + n as u64);
                Ok(n)
            }
            fn frame_inner['a](&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EncodeError> {
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                let frame = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) };
                (self.payload_written, self.wire_written, self.finished) = (self.payload_written + payload.len() as u64, self.wire_written + frame.wire_len() as u64, self.finished | is_final);
                Ok(frame)
            }
            fn commit_finish(&mut self, n: Result<usize, EncodeError>) -> Result<usize, EncodeError> {
                let n = n?;
                (self.wire_written, self.finished) = (self.wire_written + n as u64, true);
                Ok(n)
            }
        }
        crate::const_getters!(
            /// Returns total unframed payload bytes written so far.
            total_payload() -> u64 => |s| s.payload_written;
            /// Returns total framed wire bytes written so far.
            wire_written() -> u64 => |s| s.wire_written;
            /// Returns `true` once the terminating `0\r\n...\r\n` block has been written.
            is_finished() -> bool => |s| s.finished;
        );
    }

    /// Stateful, zero-allocation HTTP/1.1 `Content-Length` body framing helper.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ClEncoder {
        remaining: u64,
        written: u64,
    }

    impl ClEncoder {
        encode_const_fns!(
            /// Creates a new `Content-Length` encoder expecting exactly `content_length` bytes.
            new(content_length: u64) -> Self => Self { remaining: content_length, written: 0 };
        );
        crate::inline_methods! {
            /// Resets the encoder for a new `content_length` byte body.
            pub fn reset(&mut self, content_length: u64) { *self = Self::new(content_length); }
            /// Writes `data` into `out`, rejecting writes that would exceed `Content-Length`.
            pub fn write[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                let len = data.len() as u64;
                if len > self.remaining { return Err(EncodeError::LengthOverflow); }
                if !data.is_empty() { out.try_extend_from_slice(data)?; (self.remaining, self.written) = (self.remaining - len, self.written + len); }
                Ok(data.len())
            }
        }
        crate::const_getters!(
            /// Returns the number of payload bytes still expected.
            remaining() -> u64 => |s| s.remaining;
            /// Returns total payload bytes written so far.
            total_written() -> u64 => |s| s.written;
            /// Returns `true` when all declared `Content-Length` bytes have been written.
            is_finished() -> bool => |s| s.remaining == 0;
            /// Verifies that all declared `Content-Length` bytes have been written.
            finish() -> Result<(), EncodeError> => |s| if s.remaining == 0 { Ok(()) } else { Err(EncodeError::IncompleteBody) };
        );
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BodyEncoderInner {
        NoBody,
        ContentLength(ClEncoder),
        Chunked(ChunkedEncoder<()>),
        CloseDelimited(u64),
    }

    /// Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`] parameterized by [`EncodePolicy`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BodyEncoder<P = ()> {
        inner: BodyEncoderInner,
        finished: bool,
        policy: P,
    }

    impl BodyEncoder<()> {
        encode_const_fns!(
            /// Creates a new unified body encoder for `framing`.
            new(framing: Framing) -> Self => Self::with_policy(framing, ());
            /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`].
            for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> => Self::for_response_with_policy(version, status, method, content_length, ());
            /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`].
            for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> => Self::for_request_with_policy(version, content_length, chunked, ());
        );
    }

    impl<P: EncodePolicy> BodyEncoder<P> {
        encode_const_fns!(
            /// Creates a new unified body encoder for `framing` and trailer [`EncodePolicy`].
            with_policy(framing: Framing, policy: P) -> Self => {
                use BodyEncoderInner as I;
                let inner = match framing { Framing::NoBody => I::NoBody, Framing::ContentLength(n) => I::ContentLength(ClEncoder::new(n)), Framing::Chunked => I::Chunked(ChunkedEncoder::new()), Framing::CloseDelimited => I::CloseDelimited(0) };
                Self { inner, finished: false, policy }
            };
            /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`] with `policy`.
            for_response_with_policy(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, policy: P) -> Result<Self, EncodeError> => match outbound_response_framing(version, status, method, content_length) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) };
            /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`] with `policy`.
            for_request_with_policy(version: u8, content_length: Option<u64>, chunked: bool, policy: P) -> Result<Self, EncodeError> => match outbound_request_framing(version, content_length, chunked) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) };
        );
        impl_encoder_policy!();
        crate::inline_methods! {
            /// Resets the encoder for a new `framing` mode while preserving policy.
            pub fn reset(&mut self, framing: Framing) { *self = Self::with_policy(framing, self.policy); }
            fn frame_inner['a](&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EncodeError> {
                use BodyEncoderInner as I;
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                let frame = match &mut self.inner {
                    I::Chunked(c) => c.frame_inner(payload, is_final)?,
                    I::NoBody if !payload.is_empty() => return Err(EncodeError::LengthOverflow),
                    I::NoBody => VectoredChunk::raw(b""),
                    I::ContentLength(enc) => {
                        let len = payload.len() as u64;
                        if len > enc.remaining { return Err(EncodeError::LengthOverflow); }
                        if is_final && len < enc.remaining { return Err(EncodeError::IncompleteBody); }
                        (enc.remaining, enc.written) = (enc.remaining - len, enc.written + len);
                        VectoredChunk::raw(payload)
                    }
                    I::CloseDelimited(w) => { *w += payload.len() as u64; VectoredChunk::raw(payload) }
                };
                self.finished |= is_final;
                Ok(frame)
            }
            /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
            pub fn write[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                use BodyEncoderInner as I;
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                match &mut self.inner {
                    I::NoBody if !data.is_empty() => Err(EncodeError::LengthOverflow),
                    I::NoBody => Ok(0),
                    I::ContentLength(enc) => enc.write(data, out),
                    I::Chunked(c) => c.write_chunk(data, out),
                    I::CloseDelimited(w) => { if !data.is_empty() { out.try_extend_from_slice(data)?; *w += data.len() as u64; } Ok(data.len()) }
                }
            }
            /// Finishes the body (writing `0\r\n\r\n` for chunked, or checking `Content-Length` completion).
            pub fn finish[S: ByteSink + ?Sized](&mut self, out: &mut S) -> Result<usize, EncodeError> {
                use BodyEncoderInner as I;
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                let n = match &mut self.inner { I::Chunked(c) => c.finish(out)?, I::ContentLength(enc) => enc.finish().map(|()| 0)?, I::NoBody | I::CloseDelimited(_) => 0 };
                self.finished = true;
                Ok(n)
            }
            /// Finishes a chunked body with policy-checked trailers (or behaves like [`Self::finish`] when `trailers` is empty for non-chunked modes).
            #[doc(hidden)]
            pub fn finish_with_trailers_checked['a, S: ByteSink + ?Sized, F: FnMut(usize, &[u8], &[u8], bool) -> Result<(), EncodeError>](&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EncodeError> {
                if self.finished { return Err(EncodeError::AlreadyFinished); }
                match &mut self.inner {
                    BodyEncoderInner::Chunked(c) => { let n = c.finish_with_trailers_checked(trailers, out, check)?; self.finished = true; Ok(n) }
                    _ if trailers.into_iter().next().is_some() => Err(EncodeError::InvalidTrailerName),
                    _ => self.finish(out),
                }
            }
        }
        crate::const_getters!(
            /// Returns the active [`Framing`] mode of this encoder.
            framing() -> Framing => |s| match s.inner { BodyEncoderInner::NoBody => Framing::NoBody, BodyEncoderInner::ContentLength(c) => Framing::ContentLength(c.written + c.remaining), BodyEncoderInner::Chunked(_) => Framing::Chunked, BodyEncoderInner::CloseDelimited(_) => Framing::CloseDelimited };
            /// Returns total unframed payload bytes written so far.
            total_payload() -> u64 => |s| match s.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.total_payload(), BodyEncoderInner::CloseDelimited(w) => w };
            /// Returns total wire bytes written so far (including chunked framing overhead).
            wire_written() -> u64 => |s| match s.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.wire_written(), BodyEncoderInner::CloseDelimited(w) => w };
            /// Returns `true` when the outbound body has been explicitly finished.
            is_finished() -> bool => |s| s.finished;
        );
    }
}

macro_rules! inline_methods {
    ($($(#[$m:meta])* $v:vis fn $name:ident $([$($g:tt)*])? ($($p:tt)*) $(-> $ret:ty)? $(where [$($w:tt)*])? { $($body:tt)* })*) => {
        $($(#[$m])* #[inline(always)] $v fn $name $(<$($g)*>)? ($($p)*) $(-> $ret)? $(where $($w)*)? { $($body)* })*
    };
}
pub(crate) use inline_methods;

macro_rules! const_getters {
    ($($(#[$m:meta])* $name:ident() -> $t:ty => |$s:ident| $body:expr;)*) => {
        $($(#[$m])* #[inline(always)] pub const fn $name(&self) -> $t { let $s = self; $body })*
    };
}
pub(crate) use const_getters;

use core::marker::PhantomData;
use core::mem::MaybeUninit;

use marbhttp_header::span::{parse_headers_uninit, Header as SpanHeader, RequestN, ResponseN};
use marbhttp_header::Header as SliceHeader;
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};
use marbhttp_header_secure::{parse_content_length, te_chunked, trim_ows, SecureOutcome, SecureResponseOutcome, HEX_LUT, TE_TOKEN_CHARS};

pub use crate::encode::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyEncoder, ChunkedEncoder,
    ClEncoder, EncodeError, EncodePolicy, VectoredChunk,
};
pub use marbhttp_header_secure::{ByteSink, RequestMethod, SinkOverflow, SliceSink};

use {BodyError as BE, ChunkPullState as PS};

type R<T> = Result<T, BodyError>;

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
const CRLF_U16: u16 = u16::from_le_bytes(*b"\r\n");
const CRLF2_U32: u32 = u32::from_le_bytes(*b"\r\n\r\n");

#[doc(hidden)]
#[inline(always)]
pub const fn starts_with_crlf(s: &[u8]) -> bool {
    s.len() >= 2 && u16::from_le_bytes([s[0], s[1]]) == CRLF_U16
}

/// Validates a non-empty RFC 9110 `tchar` header/trailer name, returning `Some(has_underscore)`.
#[doc(hidden)]
#[inline(always)]
pub fn validate_token_name(name: &[u8]) -> Option<bool> {
    (!name.is_empty()).then(|| name.iter().try_fold(false, |u, &b| TE_TOKEN_CHARS[b as usize].then_some(u | (b == b'_'))))?
}

#[inline(always)]
const fn hex_val(b: u8) -> u8 {
    HEX_LUT[b as usize]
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

macro_rules! slice_views {
    ($($(#[$m:meta])* $name:ident => |$s:ident, $b:ident| $e:expr;)*) => { $($(#[$m])* #[inline(always)] pub fn $name<'a>(&self, $b: &'a [u8]) -> &'a [u8] { let $s = self; $e })* };
}

impl InPlaceDecoded {
    const_getters!(
        /// Returns the byte range of the raw trailer block within the input buffer.
        trailers_range() -> core::ops::Range<usize> => |s| s.trailers_start..s.trailers_end;
    );
    slice_views!(
        /// Returns the compacted decoded body slice from `b`.
        body => |s, b| &b[..s.decoded_len];
        /// Returns the raw validated trailer block slice from `b`.
        trailers => |s, b| &b[s.trailers_start..s.trailers_end];
        /// Returns any unconsumed pipelined bytes following the decoded body in `b`.
        remaining => |s, b| &b[s.consumed..];
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrlfError {
    Incomplete,
    Invalid,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkPullState {
    Size,
    SizeCont,
    Data,
    DataCrlf,
    Trailers,
    Done,
    Errored,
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
    #[inline(always)]
    fn max_body(&self) -> u64 {
        self.limits().0
    }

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

    /// Optional SIMD fast path validating a complete trailer block and delivering parsed trailers to `on_trl`.
    #[inline(always)]
    fn scan_trailers_fast_cb<'a>(&self, _buf: &'a [u8], _pos: usize, _cnt: usize, _lim: usize, _on_trl: &mut dyn FnMut(Trailer<'a>)) -> Option<(usize, usize)> {
        None
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! impl_body_policy {
    ($cfg:ty, $err:ty, |$s1:ident, $b:ident, $p:ident, $nc:ident| $trl:expr, $fast_ok:expr, |$s2:ident, $h1:ident, $v1:ident| $req:expr, |$s3:ident, $h2:ident, $v2:ident, $code:ident, $m:ident| $resp:expr) => {
        impl $crate::BodyPolicy for $cfg {
            type Error = $err;
            #[inline(always)]
            fn limits(&self) -> (u64, usize, bool) {
                (self.max_body, self.max_extension, self.strict_crlf)
            }
            #[inline(always)]
            fn trailer_limits(&self) -> (usize, usize) {
                (self.max_trailers, self.max_trailer_line)
            }
            #[inline(always)]
            fn trailer_line(&self, $b: &[u8], $p: usize, $nc: usize) -> Result<Option<(usize, usize, usize)>, $err> {
                let $s1 = self;
                $trl
            }
            #[inline(always)]
            fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize) -> Option<(usize, usize)> {
                $crate::scan_trailers_fast_with(buf, pos, cnt, lim, self.strict_crlf, (self.max_trailers, self.max_trailer_line), $fast_ok)
            }
            #[inline(always)]
            fn scan_trailers_fast_cb<'a>(&self, buf: &'a [u8], pos: usize, cnt: usize, lim: usize, on_trl: &mut dyn FnMut($crate::Trailer<'a>)) -> Option<(usize, usize)> {
                $crate::scan_trailers_fast_cb_with(buf, (pos, cnt, lim), self.strict_crlf, (self.max_trailers, self.max_trailer_line), $fast_ok, on_trl)
            }
            #[inline]
            fn framing_from_request_headers<'a, I: IntoIterator>(&self, $h1: I, $v1: u8) -> Result<$crate::Framing, $err>
            where
                I::Item: $crate::IntoHeaderPair<'a>,
            {
                let $s2 = self;
                $req
            }
            #[inline]
            fn framing_from_response_headers<'a, I: IntoIterator>(&self, $h2: I, $v2: u8, $code: u16, $m: $crate::RequestMethod) -> Result<$crate::Framing, $err>
            where
                I::Item: $crate::IntoHeaderPair<'a>,
            {
                let $s3 = self;
                $resp
            }
        }
    };
}

impl_body_policy!(
    BodyConfig,
    BodyError,
    |s, buf, pos, nc| if nc > s.max_trailers { Err(BE::MalformedTrailer) } else { scan_trailer_line(buf, pos, s.strict_crlf, s.max_trailer_line) },
    |_| true,
    |s, headers, version| framing_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Framing::NoBody, s.allow_te_list, s.max_body),
    |s, headers, version, code, method| wrap_response_framing(code, method, s.max_body, |lim| framing_from_pairs(
        headers.into_iter().map(|h| Ok(h.into_header_pair())),
        version,
        Framing::CloseDelimited,
        s.allow_te_list,
        lim
    ))
);

inline_methods! {
    /// Shared SIMD trailer fast-path wrapper checking `strict_crlf`, `cnt == 0`, and overhead `lim`.
    #[doc(hidden)]
    pub fn scan_trailers_fast_with[F: FnMut(&[u8]) -> bool](buf: &[u8], pos: usize, cnt: usize, lim: usize, strict_crlf: bool, (max_trailers, max_line): (usize, usize), check_name: F) -> Option<(usize, usize)> {
        let s = (strict_crlf && cnt == 0).then(|| buf.get(pos..))??;
        let (end, consumed) = scan_trailers_simd_with(s, max_trailers, max_line, check_name)?;
        (pos + consumed < lim).then_some((pos + end, pos + consumed))
    }
    /// Shared SIMD trailer fast-path wrapper delivering parsed [`Trailer`] items to `on_trl`.
    #[doc(hidden)]
    pub fn scan_trailers_fast_cb_with['a, F: FnMut(&[u8]) -> bool](buf: &'a [u8], (pos, cnt, lim): (usize, usize, usize), strict_crlf: bool, (max_trailers, max_line): (usize, usize), check_name: F, on_trl: &mut dyn FnMut(Trailer<'a>)) -> Option<(usize, usize)> {
        let s = (strict_crlf && cnt == 0).then(|| buf.get(pos..))??;
        let (end, consumed) = scan_trailers_simd_inner::<32, true, _, _>(s, max_trailers, max_line, check_name, on_trl)?;
        (pos + consumed < lim).then_some((pos + end, pos + consumed))
    }
    fn validate_parsed_trailers['a, const HAS_CB: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)](s: &'a [u8], consumed: usize, parsed: &[SpanHeader], max_trailers: usize, max_line: usize, mut check_name: F, mut on_trl: T) -> Option<(usize, usize)> {
        if parsed.len() > max_trailers || consumed < 2 || u16::from_le_bytes([s[consumed - 2], s[consumed - 1]]) != CRLF_U16 { return None; }
        let (end, check_len) = (consumed - 2, consumed - 2 > max_line);
        for (i, h) in parsed.iter().enumerate() {
            let (start, next) = (h.name.off as usize, parsed.get(i + 1).map_or(end, |n| n.name.off as usize));
            if next < start + 2 || (check_len && next - 2 - start > max_line) || u16::from_le_bytes([s[next - 2], s[next - 1]]) != CRLF_U16 || !check_name(&s[start..start + h.name.len as usize]) { return None; }
        }
        if HAS_CB {
            for h in parsed {
                let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
                on_trl(Trailer { name: &s[no..no + nl], value: trim_ows(&s[vo..vo + vl]) });
            }
        }
        Some((end, consumed))
    }
    fn scan_trailers_simd_inner['a, const N: usize, const HAS_CB: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)](s: &'a [u8], max_trailers: usize, max_line: usize, check_name: F, on_trl: T) -> Option<(usize, usize)> {
        if s.len() < 32 { return None; }
        let mut hdrs = [MaybeUninit::<SpanHeader>::uninit(); N];
        match parse_headers_uninit(s, &mut hdrs) {
            Ok((consumed, parsed)) => validate_parsed_trailers::<HAS_CB, _, _>(s, consumed, parsed, max_trailers, max_line, check_name, on_trl),
            Err(marbhttp_header::span::Error::TooManyHeaders) if max_trailers > N => scan_trailers_simd_wide::<HAS_CB, _, _>(s, max_trailers, max_line, check_name, on_trl),
            Err(_) => None,
        }
    }
    /// Safe SIMD fast path for validating a complete trailer block (ending in `\r\n\r\n`) via `marbhttp-header`.
    #[doc(hidden)]
    pub fn scan_trailers_simd_with[F: FnMut(&[u8]) -> bool](s: &[u8], max_trailers: usize, max_line: usize, check_name: F) -> Option<(usize, usize)> {
        scan_trailers_simd_inner::<32, false, _, _>(s, max_trailers, max_line, check_name, |_| {})
    }
}

#[cold]
#[inline(never)]
fn scan_trailers_simd_wide<'a, const HAS_CB: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(s: &'a [u8], max_trailers: usize, max_line: usize, check_name: F, on_trl: T) -> Option<(usize, usize)> {
    let mut hdrs = [MaybeUninit::<SpanHeader>::uninit(); 128];
    let (consumed, parsed) = parse_headers_uninit(s, &mut hdrs).ok()?;
    validate_parsed_trailers::<HAS_CB, _, _>(s, consumed, parsed, max_trailers, max_line, check_name, on_trl)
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
    let ((c16, r16), mut base) = (s.as_chunks::<16>(), 0usize);
    for c in c16 {
        let (m0, m1) = (word_mask(u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])), word_mask(u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]])));
        if (m0 | m1) != 0 {
            return base + if m0 != 0 { (m0.trailing_zeros() >> 3) as usize } else { 8 + (m1.trailing_zeros() >> 3) as usize };
        }
        base += 16;
    }
    for c in r16.as_chunks::<8>().0 {
        let m = word_mask(u64::from_le_bytes(*c));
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
        (if COLON { eol | ((w ^ SWAR_COLON).wrapping_sub(SWAR_LO) & !(w ^ SWAR_COLON)) } else { eol }) & SWAR_HI
    });
    while i < s.len() {
        if (COLON && s[i] == b':') || s[i] == b'\r' || s[i] == b'\n' {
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
        match scan_bytes_swar::<false>(&lim_s[1..]) {
            usize::MAX => return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) },
            rel => 1 + rel,
        }
    } else {
        col
    };
    eol_after(buf, s, er, strict_crlf)?.map_or(Ok(None), |_| Err(BE::MalformedTrailer))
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
    starts_with_crlf(s).then(|| &s[2..]).map_or_else(|| consume_crlf_slow(s, st), Ok)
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
    } else if let Some(a) = eol_after(buf, s, er, strict_crlf)? {
        a
    } else {
        return Ok(None);
    };
    Ok(Some((col, pos + er, after)))
}

#[cold]
#[inline(never)]
fn parse_chunk_size_slow(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    use marbhttp_header::ChunkExtError as CE;
    let d0 = hex_val(*s.first().ok_or(BE::Incomplete)?);
    if d0 == 0xFF {
        return Err(BE::MalformedChunkSize);
    }
    let (mut sz, mut i, lim) = (d0 as u64, 1usize, s.len().min(17));
    while i < lim {
        match hex_val(s[i]) {
            d if d != 0xFF && i < 16 => (sz, i) = ((sz << 4) | d as u64, i + 1),
            d if d != 0xFF => return Err(BE::ChunkSizeOverflow),
            _ if s[i] == b'\r' => {
                return match s.get(i + 1) {
                    Some(&b'\n') => Ok((sz, &s[i + 2..])),
                    None => Err(BE::Incomplete),
                    Some(_) => Err(BE::MalformedChunkSize),
                }
            }
            _ => {
                let eol = marbhttp_header::validate_chunk_ext(s, i, Some(me)).map_err(|e| match e {
                    CE::Incomplete => BE::Incomplete,
                    CE::MalformedSize => BE::MalformedChunkSize,
                    CE::MalformedExt => BE::MalformedChunkExtension,
                })?;
                return consume_crlf(&s[eol..], st).map(|r| (sz, r)).map_err(|e| if e == CrlfError::Incomplete { BE::Incomplete } else { BE::MalformedChunkSize });
            }
        }
    }
    Err(BE::Incomplete)
}

/// Ultra-compact zero-panic fast path for non-zero 1..=4 hex digits (`0-9`, `a-f`, `A-F`) + `\r\n`.
#[inline(always)]
fn parse_chunk_size_hex4(s: &[u8]) -> Option<(usize, usize)> {
    let &[b0, b1, b2, ref rest @ ..] = s else { return None };
    let d0 = HEX_LUT[b0 as usize];
    if d0 == 0 || d0 == 0xFF {
        return None;
    }
    if u16::from_le_bytes([b1, b2]) == CRLF_U16 {
        return Some((d0 as usize, 3));
    }
    let (d1, &[b3, ref r2 @ ..]) = (HEX_LUT[b1 as usize], rest) else { return None };
    if d1 == 0xFF {
        return None;
    }
    let v1 = ((d0 as usize) << 4) | d1 as usize;
    if u16::from_le_bytes([b2, b3]) == CRLF_U16 {
        return Some((v1, 4));
    }
    let (d2, &[b4, ref r3 @ ..]) = (HEX_LUT[b2 as usize], r2) else { return None };
    if d2 == 0xFF {
        return None;
    }
    let v2 = (v1 << 4) | d2 as usize;
    if u16::from_le_bytes([b3, b4]) == CRLF_U16 {
        return Some((v2, 5));
    }
    let (d3, &[b5, ..]) = (HEX_LUT[b3 as usize], r3) else { return None };
    (d3 != 0xFF && u16::from_le_bytes([b4, b5]) == CRLF_U16).then_some(((v2 << 4) | d3 as usize, 6))
}

#[inline(always)]
fn is_zero_chunk_end(s: &[u8]) -> bool {
    let [b'0', b1, b2, b3, b4, ..] = *s else { return false };
    u32::from_le_bytes([b1, b2, b3, b4]) == CRLF2_U32
}

#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    if let Some((sz, hdr)) = parse_chunk_size_hex4(s) {
        return Ok((sz as u64, &s[hdr..]));
    }
    parse_chunk_size_slow(s, me, st)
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
                (self.count, self.pos) = (self.count + 1, np);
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
        let (raw, mut pos, mut count, config) = (self.raw, self.pos, self.count, &self.config);
        while !self.done && pos < raw.len() {
            match config.trailer_iter_line(raw, pos, count + 1) {
                Ok((trl, np)) => {
                    (count, pos) = (count + 1, np);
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
                (cnt, pos) = (cnt + 1, after);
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
fn trailers_slice_cb<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, P::Error> {
    let lim = trailer_overhead_limit(buf.len() as u64, tot, 0);
    if let Some((te, consumed)) = policy.scan_trailers_fast_cb(buf, start, 0, lim, &mut on_trl) {
        return Ok(DecodedChunked { consumed, trailers: &buf[start..te] });
    }
    match scan_trailers(policy, buf, start, 0, lim, on_trl)?.0 {
        Some((_, c)) if c >= lim => Err(P::Error::from(BE::OverheadTooLarge)),
        Some((te, consumed)) => Ok(DecodedChunked { consumed, trailers: &buf[start..te] }),
        None => Err(P::Error::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete })),
    }
}

#[inline(always)]
fn incomplete_err<const CHK: bool, E: From<BE>>(r: u64, d: u64) -> E {
    E::from(if CHK && overhead_exceeded(r, d) { BE::OverheadTooLarge } else { BE::Incomplete })
}

#[inline(always)]
fn decode_chunked_driver<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8], mb: u64, me: usize, st: bool, mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    let (mut rem, mut rem_max) = (buf, mb);
    let unbounded = !CHK && (buf.len() as u64) <= mb;
    loop {
        if unbounded {
            while let Some((sz, hdr)) = parse_chunk_size_hex4(rem) {
                let end = hdr + sz;
                let step = end + 2;
                if step > rem.len() || u16::from_le_bytes([rem[end], rem[end + 1]]) != CRLF_U16 {
                    break;
                }
                if (4..=6).contains(&hdr) && step >= 8 {
                    let mask = (1u64 << (hdr * 8)) - 1;
                    let h = u64::from_le_bytes([rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7]]) & mask;
                    rem_max -= sz as u64;
                    on_data(&rem[hdr..end]);
                    rem = &rem[step..];
                    while rem.len() >= step && (u64::from_le_bytes([rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7]]) & mask) == h && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                        rem_max -= sz as u64;
                        on_data(&rem[hdr..end]);
                        rem = &rem[step..];
                    }
                } else {
                    rem_max -= sz as u64;
                    on_data(&rem[hdr..end]);
                    rem = &rem[step..];
                }
            }
        } else {
            if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) {
                return Err(E::from(BE::OverheadTooLarge));
            }
            if let Some((sz, hdr)) = parse_chunk_size_hex4(rem) {
                let end = hdr + sz;
                if (sz as u64) <= rem_max && end + 2 <= rem.len() && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                    rem_max -= sz as u64;
                    on_data(&rem[hdr..end]);
                    rem = &rem[end + 2..];
                    continue;
                }
            }
        }
        if is_zero_chunk_end(rem) {
            let end = buf.len() - rem.len() + 5;
            if CHK && overhead_exceeded(end as u64, mb - rem_max) {
                return Err(E::from(BE::OverheadTooLarge));
            }
            return Ok(on_empty(end));
        }
        let (sz, after) = match parse_chunk_size_slow(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)),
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
            return Err(incomplete_err::<CHK, E>((buf.len() - rem.len()) as u64, mb - rem_max - sz));
        }
        let (data, after_data) = rem.split_at(sz as usize);
        on_data(data);
        if starts_with_crlf(after_data) {
            rem = &after_data[2..];
        } else {
            match consume_crlf_slow(after_data, st) {
                Ok(next) => rem = next,
                Err(CrlfError::Incomplete) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)),
                Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
            }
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

macro_rules! sz_consts {
    ($($n:ident = $v:expr),*) => { $(const $n: u8 = $v;)* };
}
sz_consts! {
    SZ_HEX = 0, SZ_PRE_SEMI_BWS = 1, SZ_EXT_PRE_NAME = 2, SZ_EXT_NAME = 3, SZ_EXT_POST_NAME_BWS = 4, SZ_EXT_PRE_VAL = 5,
    SZ_EXT_VAL_TOK = 6, SZ_EXT_QUOTED = 7, SZ_EXT_QUOTED_ESC = 8, SZ_EXT_POST_QUOTED = 9, SZ_EXT_POST_VAL_BWS = 10, SZ_CR = 11
}

#[derive(Clone, Debug)]
struct ChunkedPullCore {
    remaining: u64,
    total: u64,
    read: u64,
    trailer_cursor: u32,
    trailer_count: u32,
    state: ChunkPullState,
    scan_phase: u8,
    hex_digits: u8,
}

const BE_TABLE: [BE; 10] = [
    BE::Incomplete,
    BE::MalformedChunkSize,
    BE::ChunkSizeOverflow,
    BE::MalformedChunkExtension,
    BE::MissingChunkTerminator,
    BE::MalformedTrailer,
    BE::BodyTooLarge,
    BE::MalformedContentLength,
    BE::FramingConflict,
    BE::OverheadTooLarge,
];
#[inline(always)]
const fn u8_to_be(v: u8) -> BE {
    if (v as usize) < BE_TABLE.len() {
        BE_TABLE[v as usize]
    } else {
        BE::FramingConflict
    }
}
#[inline(always)]
fn pack_hdr_cache(buf: &[u8], hdr: usize, sz: usize) -> u64 {
    if (4..=6).contains(&hdr) && (0x10..=0xFFFF).contains(&sz) && buf.len() >= 4 {
        (u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64) | (((hdr - 4) as u64) << 32) | ((sz as u64) << 34)
    } else {
        0
    }
}

impl ChunkedPullCore {
    #[inline(always)]
    const fn new() -> Self {
        Self { remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0, state: PS::Size, scan_phase: 0, hex_digits: 0 }
    }
    inline_methods! {
        fn reset(&mut self) { *self = Self::new(); }
        fn is_done(&self) -> bool { self.state == PS::Done }
        fn is_errored(&self) -> bool { self.state == PS::Errored }
        fn latched_error(&self) -> BE { u8_to_be(self.scan_phase) }
        fn pull_trailers['a, P: BodyPolicy](&mut self, policy: &P, buf: &'a [u8], ts: usize) -> Result<Step<'a>, P::Error> { self.pull_trailers_inner::<false, P, _>(policy, buf, ts, |_| {}) }
        fn pull_trailers_in_place[P: BodyPolicy](&mut self, policy: &P, b: &[u8], w: usize, read: usize, ds: usize) -> Result<InPlaceStep, P::Error> {
            Ok(match self.pull_trailers(policy, &b[read..], ds - read)? {
                Step::End { trailers, consumed } => InPlaceStep::End { written: w, consumed: read + consumed, trailers_start: ds, trailers_end: ds + trailers.len() },
                Step::Incomplete { consumed } => InPlaceStep::Incomplete { written: w, consumed: read + consumed },
                Step::Data { .. } => unreachable!(),
            })
        }
        fn step_with['a, P: BodyPolicy](&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
            if let Some(step) = self.step_fast(buf, policy.max_body()) { return Ok(step); }
            self.step_slow_inner::<false, P, _>(buf, policy, |_| {})
        }
        fn step_with_trailers['a, P: BodyPolicy, F: FnMut(Trailer<'a>)](&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            if self.state == PS::Trailers { return self.pull_trailers_inner::<true, P, F>(policy, buf, 0, on_trailer); }
            if let Some(step) = self.step_fast(buf, policy.max_body()) { return Ok(step); }
            self.step_slow_inner::<true, P, F>(buf, policy, on_trailer)
        }
    }
    #[cold]
    #[inline(never)]
    fn latch_be<E: From<BE>>(&mut self, e: BE) -> E {
        (self.state, self.scan_phase) = (PS::Errored, e as u8);
        E::from(e)
    }
    #[cold]
    #[inline(never)]
    fn latch_err<E>(&mut self, e: E, fallback: BE) -> E {
        (self.state, self.scan_phase) = (PS::Errored, fallback as u8);
        e
    }

    /// Strict O(n) incremental chunk-size + chunk-extension scanner for fragmented streaming feeds.
    /// Inspects each byte in `s[cursor..]` at most once while enforcing `me` and `st`.
    /// Reuses `trailer_cursor` (cursor), `trailer_count` (ext/bws len), and `remaining` (partial size),
    /// which are unused outside `PS::Trailers`/`PS::Data`, keeping `ChunkedPullCore` at 40 bytes.
    #[cold]
    #[inline(never)]
    fn scan_size_incremental<'a>(&mut self, s: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
        if self.state != PS::SizeCont {
            (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (PS::SizeCont, 0, 0, SZ_HEX, 0, 0);
        }
        let (mut i, mut phase, mut aux, mut digits, mut sz) = (self.trailer_cursor as usize, self.scan_phase, self.trailer_count as usize, self.hex_digits, self.remaining);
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
            let is_qchar = b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80;
            match phase {
                SZ_HEX => match hex_val(b) {
                    d if d != 0xFF && digits < 16 => (sz, digits) = ((sz << 4) | d as u64, digits + 1),
                    d if d != 0xFF => return Err(BE::ChunkSizeOverflow),
                    _ if digits > 0 && is_bws && me > 0 => (phase, aux) = (SZ_PRE_SEMI_BWS, 1),
                    _ if digits > 0 && b == b';' => (phase, aux) = (SZ_EXT_PRE_NAME, 0),
                    _ => return Err(BE::MalformedChunkSize),
                },
                SZ_PRE_SEMI_BWS if is_bws && aux < me => aux += 1,
                SZ_PRE_SEMI_BWS if b == b';' => (phase, aux) = (SZ_EXT_PRE_NAME, 0),
                SZ_PRE_SEMI_BWS => return Err(BE::MalformedChunkSize),
                SZ_EXT_PRE_NAME if TE_TOKEN_CHARS[b as usize] => phase = SZ_EXT_NAME,
                SZ_EXT_NAME if is_bws => phase = SZ_EXT_POST_NAME_BWS,
                SZ_EXT_NAME | SZ_EXT_POST_NAME_BWS if b == b'=' => phase = SZ_EXT_PRE_VAL,
                SZ_EXT_NAME | SZ_EXT_POST_NAME_BWS | SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED | SZ_EXT_POST_VAL_BWS if b == b';' => phase = SZ_EXT_PRE_NAME,
                SZ_EXT_PRE_NAME | SZ_EXT_POST_NAME_BWS | SZ_EXT_PRE_VAL | SZ_EXT_POST_VAL_BWS if is_bws => {}
                SZ_EXT_PRE_VAL if b == b'"' => phase = SZ_EXT_QUOTED,
                SZ_EXT_PRE_VAL if TE_TOKEN_CHARS[b as usize] => phase = SZ_EXT_VAL_TOK,
                SZ_EXT_NAME | SZ_EXT_VAL_TOK if TE_TOKEN_CHARS[b as usize] => {}
                SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED if is_bws => phase = SZ_EXT_POST_VAL_BWS,
                SZ_EXT_QUOTED if b == b'"' => phase = SZ_EXT_POST_QUOTED,
                SZ_EXT_QUOTED if b == b'\\' => phase = SZ_EXT_QUOTED_ESC,
                SZ_EXT_QUOTED if is_qchar => {}
                SZ_EXT_QUOTED_ESC if is_qchar => phase = SZ_EXT_QUOTED,
                SZ_CR if b == b'\n' => {
                    (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.remaining) = (PS::Size, 0, 0, 0, 0);
                    return Ok((sz, &s[i..]));
                }
                SZ_CR => return Err(BE::MalformedChunkSize),
                _ => return Err(BE::MalformedChunkExtension),
            }
        }
        (self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (i as u32, aux as u32, phase, digits, sz);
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
        (!overhead_exceeded(self.read, self.total)).then_some(adv).ok_or(BE::OverheadTooLarge)
    }

    #[inline(always)]
    fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize {
        let hit = starts_with_crlf(after);
        self.state = if hit { PS::Size } else { PS::DataCrlf };
        base + usize::from(hit) * 2
    }

    #[inline(always)]
    fn crlf_step<'a, P: BodyPolicy>(&mut self, s: &'a [u8], st: bool) -> Result<Option<&'a [u8]>, P::Error> {
        match consume_crlf(s, st) {
            Ok(rest) => {
                self.state = PS::Size;
                Ok(Some(rest))
            }
            Err(CrlfError::Incomplete) if overhead_exceeded(self.read.saturating_add(s.len() as u64), self.total) => Err(P::Error::from(BE::OverheadTooLarge)),
            Err(CrlfError::Incomplete) => Ok(None),
            Err(CrlfError::Invalid) => Err(P::Error::from(BE::MissingChunkTerminator)),
        }
    }

    #[cold]
    #[inline(never)]
    fn pull_trailers_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, mut on_trailer: F) -> Result<Step<'a>, P::Error> {
        let lim = trailer_overhead_limit(self.read.saturating_add(buf.len() as u64), self.total, self.read);
        let done_end = |s: &mut Self, te, consumed| {
            let nr = s.read.saturating_add(consumed as u64);
            if overhead_exceeded(nr, s.total) {
                return Err(s.latch_be(BE::OverheadTooLarge));
            }
            (s.trailer_cursor, s.trailer_count, s.remaining, s.read, s.state) = (0, 0, 0, nr, PS::Done);
            Ok(Step::End { trailers: if STREAM { &[] } else { &buf[ts..te] }, consumed })
        };
        let done_inc = |s: &mut Self, adv: usize, rem: u64, cur: usize, cnt: usize| {
            let nr = s.read.saturating_add(adv as u64);
            if overhead_exceeded(nr.saturating_add((buf.len() - adv) as u64), s.total) {
                return Err(s.latch_be(BE::OverheadTooLarge));
            }
            (s.trailer_cursor, s.trailer_count, s.remaining, s.read) = (cur as u32, cnt as u32, rem, nr);
            Ok(Step::Incomplete { consumed: adv })
        };
        if !STREAM && self.trailer_cursor == 0 && self.remaining == 0 {
            if let Some((te, consumed)) = policy.scan_trailers_fast(buf, ts, self.trailer_count as usize, lim) {
                return done_end(self, te, consumed);
            }
        }
        let (pos, cnt, st, (_, max_line)) = (ts.saturating_add(self.trailer_cursor as usize), self.trailer_count as usize, policy.limits().2, policy.trailer_limits());
        if self.remaining != 0 {
            let s = buf.get(pos..).unwrap_or(&[]);
            let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
            let from = (self.remaining as usize).min(lim_s.len());
            let rel = scan_bytes_swar::<false>(&lim_s[from..]);
            let (adv, cur) = if STREAM { (pos, 0) } else { (ts, self.trailer_cursor as usize) };
            if rel == usize::MAX {
                return if s.len() > max_line { Err(self.latch_be(BE::MalformedTrailer)) } else { done_inc(self, adv, lim_s.len() as u64, cur, cnt) };
            }
            let er = from + rel;
            match consume_crlf(&s[er..], st) {
                Ok(_) => self.remaining = 0,
                Err(CrlfError::Incomplete) => return done_inc(self, adv, er as u64, cur, cnt),
                Err(CrlfError::Invalid) => return Err(self.latch_be(BE::MalformedTrailer)),
            }
        }
        let (done, next_pos, next_cnt) = match scan_trailers(policy, buf, pos, cnt, lim, &mut on_trailer) {
            Ok(v) => v,
            Err(e) => return Err(self.latch_err(e, BE::MalformedTrailer)),
        };
        match done {
            Some((te, consumed)) => done_end(self, te, consumed),
            None => {
                let rem = buf.get(next_pos..).unwrap_or(&[]);
                let scanned = if rem.is_empty() || rem[0] == b'\r' || rem[0] == b'\n' { 0 } else { rem.len().min(max_line.saturating_add(1)) - usize::from(rem.last() == Some(&b'\r')) };
                let (adv, cur) = if STREAM { (next_pos, 0) } else { (ts, next_pos - ts) };
                done_inc(self, adv, scanned as u64, cur, next_cnt)
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn in_place_size_loop_checked<const ONESHOT: bool, P: BodyPolicy>(&mut self, b: &mut [u8], rw: (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
        self.in_place_size_loop::<true, ONESHOT, P>(b, rw, policy)
    }

    #[inline]
    fn in_place_step_with<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> {
        let rw = match self.state {
            PS::Errored => return Err(P::Error::from(self.latched_error())),
            PS::Size | PS::SizeCont => (0usize, 0usize),
            PS::Data | PS::DataCrlf => {
                let take = if self.state == PS::Data {
                    if b.is_empty() {
                        return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 });
                    }
                    let t = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r));
                    (self.remaining, self.total) = (self.remaining - t as u64, self.total + t as u64);
                    if self.remaining != 0 {
                        self.commit_advance(t).map_err(|e| self.latch_be(e))?;
                        return Ok(InPlaceStep::Incomplete { written: t, consumed: t });
                    }
                    t
                } else {
                    0
                };
                match self.crlf_step::<P>(&b[take..], policy.limits().2).map_err(|e| self.latch_err(e, BE::MissingChunkTerminator))? {
                    Some(rest) => {
                        let n = b.len() - rest.len();
                        self.commit_advance(n).map_err(|e| self.latch_be(e))?;
                        (n, take)
                    }
                    None => {
                        self.state = PS::DataCrlf;
                        if take != 0 {
                            self.commit_advance(take).map_err(|e| self.latch_be(e))?;
                        }
                        return Ok(InPlaceStep::Incomplete { written: take, consumed: take });
                    }
                }
            }
            PS::Trailers => return self.pull_trailers_in_place(policy, b, 0, 0, 0),
            PS::Done => return Ok(InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }),
        };
        let res = if (self.read - self.total).saturating_add(b.len() as u64) < 102_400 { self.in_place_size_loop::<false, false, P>(b, rw, policy) } else { self.in_place_size_loop_checked::<false, P>(b, rw, policy) };
        if res.is_err() && self.state != PS::Errored {
            (self.state, self.scan_phase) = (PS::Errored, BE::FramingConflict as u8);
        }
        res
    }

    #[inline(never)]
    fn step_slow_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
        let (mb, me, st) = policy.limits();
        if self.state == PS::Size && self.read - self.total < 102_390 {
            if let Some((sz, hdr)) = parse_chunk_size_hex4(buf) {
                if (sz as u64) <= mb - self.total {
                    let after = &buf[hdr..];
                    if sz <= after.len() {
                        let (data, rest) = after.split_at(sz);
                        self.total += sz as u64;
                        let adv = self.finish_crlf(hdr + sz, rest);
                        self.read += adv as u64;
                        self.remaining = if self.state == PS::Size { pack_hdr_cache(buf, hdr, sz) } else { 0 };
                        return Ok(Step::Data { data, consumed: adv });
                    }
                    self.read += buf.len() as u64;
                    self.state = PS::Data;
                    if !after.is_empty() {
                        (self.remaining, self.total) = ((sz - after.len()) as u64, self.total + after.len() as u64);
                        return Ok(Step::Data { data: after, consumed: buf.len() });
                    }
                    self.remaining = sz as u64;
                    return Ok(Step::Incomplete { consumed: buf.len() });
                }
            }
        }
        let rem = match self.state {
            PS::Errored => return Err(P::Error::from(self.latched_error())),
            PS::Data if buf.is_empty() => return Ok(Step::Incomplete { consumed: 0 }),
            PS::Data => {
                let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                let (data, after) = buf.split_at(take);
                (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                let adv = if self.remaining != 0 { take } else { self.finish_crlf(take, after) };
                return Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(|e| self.latch_be(e))? });
            }
            PS::Size | PS::SizeCont => buf,
            PS::DataCrlf => match self.crlf_step::<P>(buf, st) {
                Ok(Some(rest)) => rest,
                Ok(None) => return Ok(Step::Incomplete { consumed: 0 }),
                Err(e) => return Err(self.latch_err(e, BE::MissingChunkTerminator)),
            },
            PS::Trailers => return self.pull_trailers_inner::<STREAM, P, F>(policy, buf, 0, on_trailer),
            PS::Done => return Ok(Step::End { trailers: &[], consumed: 0 }),
        };
        let (sz, after_hdr) = match self.parse_streaming_size(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                let pos = buf.len() - rem.len();
                self.read += pos as u64;
                if overhead_exceeded(self.read.saturating_add(rem.len() as u64), self.total) {
                    return Err(self.latch_be(BE::OverheadTooLarge));
                }
                return Ok(Step::Incomplete { consumed: pos });
            }
            Err(e) => return Err(self.latch_be(e)),
        };
        if sz > mb - self.total {
            return Err(self.latch_be(BE::BodyTooLarge));
        }
        let hdr = buf.len() - after_hdr.len();
        if sz == 0 {
            (self.trailer_cursor, self.trailer_count, self.remaining) = (0, 0, 0);
            if starts_with_crlf(after_hdr) {
                let consumed = self.commit_advance(hdr + 2).map_err(|e| self.latch_be(e))?;
                self.state = PS::Done;
                return Ok(Step::End { trailers: &[], consumed });
            }
            self.state = PS::Trailers;
            return self.pull_trailers_inner::<STREAM, P, F>(policy, buf, hdr, on_trailer);
        }
        let (data, adv) = if sz > after_hdr.len() as u64 {
            let av = after_hdr.len();
            if av == 0 {
                (self.remaining, self.state) = (sz, PS::Data);
                return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len()).map_err(|e| self.latch_be(e))? });
            }
            (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64);
            (after_hdr, buf.len())
        } else {
            let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
            self.total += rsz as u64;
            (data, self.finish_crlf(hdr + rsz, after_data))
        };
        Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(|e| self.latch_be(e))? })
    }

    #[inline(always)]
    fn step_fast<'a>(&mut self, buf: &'a [u8], mb: u64) -> Option<Step<'a>> {
        let (total, read) = (self.total, self.read);
        if read - total >= 102_390 {
            return None;
        }
        if self.state == PS::Size {
            let c = self.remaining;
            if c != 0 {
                const HDR_TAIL: [(u16, u16); 4] = [(0, 0), (0x00FF, b'\n' as u16), (0xFFFF, CRLF_U16), (0xFFFF, 0xFFFF)];
                let k = ((c >> 32) & 3) as usize;
                let (hdr, sz, (tm, te)) = (4 + k, (c >> 34) as usize, HDR_TAIL[k]);
                let (end, step) = (hdr + sz, hdr + sz + 2);
                if buf.len() >= step
                    && (sz as u64) <= mb - total
                    && u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) == c as u32
                    && (u16::from_le_bytes([buf[4], buf[5]]) & tm) == te
                    && u16::from_le_bytes([buf[end], buf[end + 1]]) == CRLF_U16
                {
                    (self.total, self.read) = (total + sz as u64, read + step as u64);
                    return Some(Step::Data { data: &buf[hdr..end], consumed: step });
                }
            }
            if is_zero_chunk_end(buf) {
                (self.remaining, self.read, self.state) = (0, read + 5, PS::Done);
                return Some(Step::End { trailers: &[], consumed: 5 });
            }
            return None;
        }
        if self.state == PS::Data && !buf.is_empty() {
            let want = self.remaining;
            let (data, consumed, rem_want, ns) = if want <= buf.len() as u64 {
                let (d, rest) = buf.split_at(want as usize);
                let crlf = starts_with_crlf(rest);
                (d, d.len() + usize::from(crlf) * 2, 0, if crlf { PS::Size } else { PS::DataCrlf })
            } else {
                (buf, buf.len(), want - buf.len() as u64, PS::Data)
            };
            (self.remaining, self.total, self.read, self.state) = (rem_want, total + data.len() as u64, read + consumed as u64, ns);
            return Some(Step::Data { data, consumed });
        }
        None
    }

    #[inline(never)]
    fn step_with_body<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
        self.step_with(buf, policy)
    }

    #[inline(always)]
    fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, P: BodyPolicy>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
        let (mb, me, st) = policy.limits();
        let (len, base, mut read, mut w, mut rem_max) = (buf.len(), if ONESHOT { 0 } else { self.read - sr as u64 }, sr, sw, if ONESHOT { mb } else { mb - self.total });
        macro_rules! set {
            ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } };
        }
        macro_rules! chk_ovh {
            ($r:expr, $d:expr) => {
                if CHK && overhead_exceeded($r, $d) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
            };
        }
        let mut cont = !ONESHOT && self.state == PS::SizeCont;
        loop {
            let parsed = if core::mem::take(&mut cont) { self.scan_size_incremental(&buf[read..], me, st) } else { parse_chunk_size_slice(&buf[read..], me, st) };
            let (sz, ds) = match parsed {
                Ok((sz, after)) => (sz, len - after.len()),
                Err(e) => {
                    set!(read = base + read as u64, total = mb - rem_max);
                    if e != BE::Incomplete {
                        return Err(P::Error::from(e));
                    }
                    if !ONESHOT && read < len && self.state != PS::SizeCont {
                        if let Err(se) = self.scan_size_incremental(&buf[read..], me, st) {
                            if se != BE::Incomplete {
                                return Err(self.latch_be(se));
                            }
                        }
                    }
                    chk_ovh!(base + len as u64, mb - rem_max);
                    return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: read }) };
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
                    chk_ovh!(base + end as u64, tot);
                    set!(read = base + end as u64, total = tot, state = PS::Done);
                    return Ok(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds });
                }
                if ONESHOT {
                    let d = trailers_slice(policy, buf, ds, tot)?;
                    return Ok(InPlaceStep::End { written: w, consumed: d.consumed, trailers_start: ds, trailers_end: ds + d.trailers.len() });
                }
                set!(read = base + read as u64, total = tot, trailer_cursor = 0, trailer_count = 0, remaining = 0, state = PS::Trailers);
                return self.pull_trailers_in_place(policy, buf, w, read, ds);
            }
            let av = len - ds;
            if sz > av as u64 {
                if usize::try_from(sz).is_err() {
                    return Err(P::Error::from(BE::ChunkSizeOverflow));
                }
                if ONESHOT {
                    return Err(incomplete_err::<CHK, P::Error>(ds as u64, mb - rem_max));
                }
                if av > 0 && ds != w {
                    buf.copy_within(ds..len, w);
                }
                (w, rem_max) = (w + av, rem_max - av as u64);
                set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data);
                chk_ovh!(self.read, self.total);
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
                    chk_ovh!(base + de as u64, tot);
                    if e != CrlfError::Incomplete {
                        return Err(P::Error::from(BE::MissingChunkTerminator));
                    }
                    chk_ovh!(base + len as u64, tot);
                    return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: de }) };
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
        if *te_seen || version == 0 || !te_chunked(v, false) {
            return Err(BE::FramingConflict);
        }
        (*te_seen, *is_chunked) = (true, true);
        return Ok(());
    }
    *te_seen = true;
    if version == 0 || *is_chunked || v.is_empty() {
        return Err(BE::FramingConflict);
    }
    let (mut last, mut cnt) = (b"".as_slice(), 0usize);
    for t in v.split(|&b| b == b',').map(trim_ows) {
        if t.is_empty() || !t.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
            return Err(BE::FramingConflict);
        }
        (cnt, last) = (cnt + usize::from(is_chunked_7(t)), t);
    }
    let last_chunked = is_chunked_7(last);
    if cnt > 1 || (cnt == 1 && !last_chunked) {
        return Err(BE::FramingConflict);
    }
    *is_chunked |= last_chunked;
    Ok(())
}

#[inline]
fn framing_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, default: Framing, allow_te_list: bool, max_body: u64) -> R<Framing> {
    let (mut cl, mut te_seen, mut is_chunked) = (None, false, false);
    for pair in pairs {
        let (name, val) = pair?;
        if name.len() == 14 && is_content_length_14(name) {
            if cl.is_some() {
                return Err(BE::FramingConflict);
            }
            let n = parse_content_length(trim_ows(val)).ok_or(BE::MalformedContentLength)?;
            if n > max_body {
                return Err(BE::BodyTooLarge);
            }
            cl = Some(n);
        } else if name.len() == 17 && is_transfer_encoding_17(name) {
            let v = trim_ows(val);
            if version == 1 && !te_seen && is_chunked_7(v) {
                (te_seen, is_chunked) = (true, true);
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

const UNBOUNDED_FRAMING_CFG: BodyConfig = BodyConfig::new().with_max_body(u64::MAX);

#[inline(always)]
fn wrap_response_framing(code: u16, method: RequestMethod, max_body: u64, f: impl FnOnce(u64) -> R<Framing>) -> R<Framing> {
    if !(100..=999).contains(&code) {
        return Err(BE::FramingConflict);
    }
    let no_body = response_has_no_body(code, method);
    let res = f(if no_body { u64::MAX } else { max_body })?;
    if (code < 200 || code == 204 || (matches!(method, RequestMethod::Connect) && code < 300)) && res != Framing::CloseDelimited {
        return Err(BE::FramingConflict);
    }
    Ok(if no_body { Framing::NoBody } else { res })
}

macro_rules! define_framing_fns {
    ($($(#[$m:meta])* fn $name:ident $(<const $N:ident: usize>)? ($($p:ident: $pt:ty),*) -> $ret:ty { $($body:tt)* })*) => {
        $($(#[$m])* pub fn $name $(<const $N: usize>)? ($($p: $pt),*) -> $ret { $($body)* })*
    };
}

define_framing_fns! {
    /// Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`].
    fn framing_from_request<const N: usize>(b: &[u8], r: &RequestN<N>) -> R<Framing> { framing_from_request_with_config(b, r, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`] under `cfg`.
    fn framing_from_request_with_config<const N: usize>(b: &[u8], r: &RequestN<N>, cfg: &BodyConfig) -> R<Framing> { framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::NoBody, cfg.allow_te_list, cfg.max_body) }
    /// Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`] and request method.
    fn framing_from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod) -> R<Framing> { framing_from_response_with_config(b, r, m, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`], request method, and `cfg`.
    fn framing_from_response_with_config<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, cfg: &BodyConfig) -> R<Framing> { let hdrs = r.headers.get(..r.count).ok_or(BE::Incomplete)?; wrap_response_framing(r.code, m, cfg.max_body, |lim| framing_from_span_headers_inner(b, hdrs, r.version, Framing::CloseDelimited, cfg.allow_te_list, lim)) }
    /// Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and fallback `default`.
    fn framing_from_headers(headers: &[SliceHeader<'_>], version: u8, default: Framing) -> R<Framing> { framing_from_headers_with_config(headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, fallback `default`, and `cfg`.
    fn framing_from_headers_with_config(headers: &[SliceHeader<'_>], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, default, cfg.allow_te_list, cfg.max_body) }
    /// Determines HTTP request body framing from a dynamic header slice (`&[Header]`) and HTTP minor `version`.
    fn framing_from_request_headers(headers: &[SliceHeader<'_>], version: u8) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP request body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and `cfg`.
    fn framing_from_request_headers_with_config(headers: &[SliceHeader<'_>], version: u8, cfg: &BodyConfig) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, cfg) }
    /// Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, and `method`.
    fn framing_from_response_headers(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod) -> R<Framing> { framing_from_response_headers_with_config(headers, version, code, method, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, `method`, and `cfg`.
    fn framing_from_response_headers_with_config(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { wrap_response_framing(code, method, cfg.max_body, |lim| framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, Framing::CloseDelimited, cfg.allow_te_list, lim)) }
    /// Determines HTTP body framing from a raw buffer and dynamic `&[span::Header]` slice.
    fn framing_from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing) -> R<Framing> { framing_from_span_headers_with_config(buf, headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP body framing from a raw buffer, dynamic `&[span::Header]` slice, and `cfg`.
    fn framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_from_span_headers_inner(buf, headers, version, default, cfg.allow_te_list, cfg.max_body) }
}

macro_rules! pub_policy_fns {
    ($($(#[$m:meta])* $name:ident [$($g:tt)*] ($($p:tt)*) -> $ret:ty => $body:expr;)*) => {
        $($(#[$m])* #[inline(always)] pub fn $name <$($g)*> ($($p)*) -> $ret { $body })*
    };
}

pub_policy_fns!(
    /// Policy-generic buffered Content-Length decode: returns the first `cl` bytes without copying.
    decode_cl_with_policy['a, P: BodyPolicy](buf: &'a [u8], cl: u64, policy: &P) -> Result<&'a [u8], P::Error> => {
        if cl > policy.max_body() { return Err(P::Error::from(BE::BodyTooLarge)); }
        buf.get(..usize::try_from(cl).map_err(|_| P::Error::from(BE::BodyTooLarge))?).ok_or_else(|| P::Error::from(BE::Incomplete))
    };
    /// Policy-generic buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes.
    decode_chunked_with_policy[P: BodyPolicy, F: FnMut(&[u8])](buf: &[u8], policy: &P, f: F) -> Result<usize, P::Error> => dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice(policy, b, pos, tot).map(|d| d.consumed));
    /// Policy-generic buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
    decode_chunked_with_trailers_policy['a, P: BodyPolicy, F: FnMut(&'a [u8])](buf: &'a [u8], policy: &P, f: F) -> Result<DecodedChunked<'a>, P::Error> => dispatch_chunked(buf, policy, f, |e| DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| trailers_slice(policy, b, pos, tot));
    /// Policy-generic single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
    decode_chunked_with_trailer_cb_policy['a, P: BodyPolicy, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)](buf: &'a [u8], policy: &P, f: F, mut on_trailer: T) -> Result<usize, P::Error> => dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_cb(policy, b, pos, tot, &mut on_trailer).map(|d| d.consumed));
    /// Policy-generic one-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`.
    decode_chunked_in_place_policy[P: BodyPolicy](buf: &mut [u8], policy: &P) -> Result<InPlaceDecoded, P::Error> => {
        let mut core = ChunkedPullCore::new();
        let step = if buf.len() < 102_400 { core.in_place_size_loop::<false, true, P>(buf, (0, 0), policy)? } else { core.in_place_size_loop_checked::<true, P>(buf, (0, 0), policy)? };
        match step { InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }), InPlaceStep::Incomplete { .. } => Err(P::Error::from(BE::Incomplete)) }
    };
);

#[doc(hidden)]
#[macro_export]
macro_rules! define_decode_wrappers {
    ($cfg:ty, $err:ty, $cl:ident, $ch:ident, $cht:ident, $chcb:ident, $chip:ident) => {
        /// Buffered Content-Length decode: returns the first `content_length` bytes without copying.
        #[inline(always)]
        pub fn $cl<'a>(buf: &'a [u8], cl: u64, c: &$cfg) -> Result<&'a [u8], $err> {
            $crate::decode_cl_with_policy(buf, cl, c)
        }
        /// Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes.
        #[inline(always)]
        pub fn $ch<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> Result<usize, $err> {
            $crate::decode_chunked_with_policy(buf, c, f)
        }
        /// Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
        #[inline(always)]
        pub fn $cht<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> Result<$crate::DecodedChunked<'a>, $err> {
            $crate::decode_chunked_with_trailers_policy(buf, c, f)
        }
        /// Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
        #[inline(always)]
        pub fn $chcb<'a, F: FnMut(&'a [u8]), T: FnMut($crate::Trailer<'a>)>(buf: &'a [u8], c: &$cfg, f: F, on_trailer: T) -> Result<usize, $err> {
            $crate::decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer)
        }
        /// One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes.
        #[inline(always)]
        pub fn $chip(buf: &mut [u8], c: &$cfg) -> Result<$crate::InPlaceDecoded, $err> {
            $crate::decode_chunked_in_place_policy(buf, c)
        }
    };
}

define_decode_wrappers!(BodyConfig, BodyError, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_with_trailer_cb, decode_chunked_in_place);

/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

macro_rules! define_chunked_wrapper {
    ($(#[$m:meta])* $name:ident { $($step:tt)* }) => {
        $(#[$m])*
        #[derive(Clone, Debug)]
        pub struct $name<P = BodyConfig> { config: P, core: ChunkedPullCore }
        impl<P: BodyPolicy> $name<P> {
            /// Creates a new decoder with the given configuration.
            #[inline(always)] pub const fn new(config: P) -> Self { Self { config, core: ChunkedPullCore::new() } }
            /// Resets the decoder to its initial state while preserving configuration.
            #[inline(always)] pub fn reset(&mut self) { self.core.reset(); }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)] pub fn total_decoded(&self) -> u64 { self.core.total }
            /// Returns total wire bytes consumed so far (including chunked framing overhead).
            #[inline(always)] pub fn wire_read(&self) -> u64 { self.core.read }
            /// Alias for [`Self::wire_read`].
            #[inline(always)] pub fn total_read(&self) -> u64 { self.core.read }
            /// Returns `true` once the complete chunked body and trailers have been decoded.
            #[inline(always)] pub fn is_done(&self) -> bool { self.core.is_done() }
            /// Returns a copy of the decoder's configuration.
            #[inline(always)] pub const fn config(&self) -> P { self.config }
            /// Verifies that the body has reached a valid end-of-stream state on EOF.
            #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> {
                if self.core.is_errored() {
                    return Err(P::Error::from(self.core.latched_error()));
                }
                self.is_done().then_some(()).ok_or_else(|| P::Error::from(BE::Incomplete))
            }
            $($step)*
        }
    };
}

define_chunked_wrapper!(
    /// Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`.
    ChunkedDecoder {
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> { self.core.step_with(buf, &self.config) }
        /// Advances decoding on `buf`, delivering complete trailer lines incrementally to `on_trailer` with constant memory.
        #[inline] pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> { self.core.step_with_trailers(buf, &self.config, on_trailer) }
    }
);

define_chunked_wrapper!(
    /// Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`.
    InPlaceChunkedDecoder {
        /// Decodes chunked bytes in place, compacting payload into `&buf[..written]`.
        #[inline] pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, P::Error> { self.core.in_place_step_with(buf, &self.config) }
    }
);

/// Zero-copy streaming / pull Content-Length decoder.
#[derive(Clone, Debug)]
pub struct ClDecoder<P = BodyConfig> {
    remaining: u64,
    total: u64,
    errored: bool,
    _policy: PhantomData<P>,
}

impl<P: BodyPolicy> ClDecoder<P> {
    inline_methods! {
        /// Creates a new Content-Length decoder for `cl` bytes under `config`.
        pub fn new(cl: u64, config: P) -> Result<Self, P::Error> { if cl > config.max_body() { Err(P::Error::from(BE::BodyTooLarge)) } else { Ok(Self { remaining: cl, total: 0, errored: false, _policy: PhantomData }) } }
        /// Resets the decoder for a new `cl` byte length under `config`.
        pub fn reset(&mut self, cl: u64, config: P) -> Result<(), P::Error> {
            match Self::new(cl, config) {
                Ok(d) => { *self = d; Ok(()) }
                Err(e) => { (self.remaining, self.total, self.errored) = (0, 0, true); Err(e) }
            }
        }
        /// Verifies that all expected Content-Length bytes were received before EOF.
        pub fn finish_eof(&mut self) -> Result<(), P::Error> {
            if self.errored { return Err(P::Error::from(if self.remaining == 0 { BE::BodyTooLarge } else { BE::Incomplete })); }
            if self.remaining == 0 { Ok(()) } else { self.errored = true; Err(P::Error::from(BE::Incomplete)) }
        }
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        pub fn step['a](&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            if self.errored { return Err(P::Error::from(BE::BodyTooLarge)); }
            let take = self.remaining.min(buf.len() as u64) as usize;
            if take == 0 { return Ok(if self.remaining == 0 { Step::End { trailers: &[], consumed: 0 } } else { Step::Incomplete { consumed: 0 } }); }
            (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
            Ok(Step::Data { data: &buf[..take], consumed: take })
        }
    }
    const_getters!(
        /// Returns remaining unread body bytes.
        remaining() -> u64 => |s| s.remaining;
        /// Returns total decoded payload bytes emitted so far.
        total_decoded() -> u64 => |s| s.total;
        /// Returns total wire bytes consumed so far.
        wire_read() -> u64 => |s| s.total;
        /// Returns `true` when all expected bytes have been decoded.
        is_done() -> bool => |s| !s.errored && s.remaining == 0;
    );
}

const CLOSE_ACTIVE: u8 = 0;
const CLOSE_DONE: u8 = 1;
const CLOSE_ERRORED: u8 = 2;

/// Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`]).
#[derive(Clone, Debug)]
pub struct CloseDelimitedDecoder<P = BodyConfig> {
    max_body: u64,
    total: u64,
    state: u8,
    _policy: PhantomData<P>,
}

impl<P: BodyPolicy> CloseDelimitedDecoder<P> {
    inline_methods! {
        /// Creates a new close-delimited decoder under `config`.
        pub fn new(config: P) -> Self { Self { max_body: config.max_body(), total: 0, state: CLOSE_ACTIVE, _policy: PhantomData } }
        /// Resets the decoder to its initial state while preserving `max_body`.
        pub fn reset(&mut self) { (self.total, self.state) = (0, CLOSE_ACTIVE); }
        /// Marks the close-delimited body complete on connection EOF.
        pub fn finish_eof(&mut self) -> Result<(), P::Error> {
            if self.state == CLOSE_ERRORED { return Err(P::Error::from(BE::BodyTooLarge)); }
            self.state = CLOSE_DONE;
            Ok(())
        }
        /// Advances decoding on `buf`, enforcing `max_body`.
        pub fn step['a](&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            if self.state == CLOSE_ACTIVE {
                let len = buf.len() as u64;
                if len <= self.max_body - self.total {
                    self.total += len;
                    return Ok(if len == 0 { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } });
                }
                self.state = CLOSE_ERRORED;
            }
            if self.state == CLOSE_DONE { Ok(Step::End { trailers: &[], consumed: 0 }) } else { Err(P::Error::from(BE::BodyTooLarge)) }
        }
    }
    const_getters!(
        /// Returns total decoded payload bytes emitted so far.
        total_decoded() -> u64 => |s| s.total;
        /// Returns total wire bytes consumed so far.
        wire_read() -> u64 => |s| s.total;
        /// Returns `true` after [`Self::finish_eof`] has been called.
        is_done() -> bool => |s| s.state == CLOSE_DONE;
    );
}

#[inline(always)]
const fn response_disables_keep_alive(code: u16, method: RequestMethod) -> bool {
    code == 101 || (matches!(method, RequestMethod::Connect) && code >= 200 && code < 300)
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
    no_keep_alive: bool,
}

macro_rules! body_inner_getters {
    ($($(#[$m:meta])* $name:ident() -> $t:ty => ($nb:expr, |$c:pat_param| $cl:expr, |$ch:pat_param| $chk:expr, |$cd:pat_param| $cls:expr);)*) => {
        $($(#[$m])* #[inline(always)] pub fn $name(&self) -> $t {
            match &self.inner {
                BodyDecoderInner::NoBody => $nb,
                BodyDecoderInner::ContentLength($c) => $cl,
                BodyDecoderInner::Chunked($ch) => $chk,
                BodyDecoderInner::CloseDelimited($cd) => $cls,
            }
        })*
    };
}

impl<P: BodyPolicy> BodyDecoder<P> {
    /// Creates a new unified body decoder for `framing` and `config`.
    #[inline(always)]
    pub fn new(framing: Framing, config: P) -> Result<Self, P::Error> {
        let inner = match framing {
            Framing::NoBody => BodyDecoderInner::NoBody,
            Framing::ContentLength(r) => BodyDecoderInner::ContentLength(ClDecoder::new(r, config)?),
            Framing::Chunked => BodyDecoderInner::Chunked(ChunkedPullCore::new()),
            Framing::CloseDelimited => BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(config)),
        };
        Ok(Self { config, inner, no_keep_alive: false })
    }

    inline_methods! {
        fn with_response_flags(mut self, code: u16, method: RequestMethod) -> Self { self.no_keep_alive = response_disables_keep_alive(code, method); self }
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        pub fn step['a](&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            match &mut self.inner {
                BodyDecoderInner::ContentLength(c) => c.step(buf),
                BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }),
                BodyDecoderInner::Chunked(c) => c.step_with_body(buf, &self.config),
                BodyDecoderInner::CloseDelimited(c) => c.step(buf),
            }
        }
        /// Advances decoding on `buf`, delivering complete chunked trailer lines incrementally to `on_trailer` with constant memory.
        pub fn step_with_trailers['a, F: FnMut(Trailer<'a>)](&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> {
            match &mut self.inner {
                BodyDecoderInner::ContentLength(c) => c.step(buf),
                BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }),
                BodyDecoderInner::Chunked(c) => c.step_with_trailers(buf, &self.config, on_trailer),
                BodyDecoderInner::CloseDelimited(c) => c.step(buf),
            }
        }
        /// Verifies end-of-stream state on connection EOF (or completes a close-delimited body).
        pub fn finish_eof(&mut self) -> Result<(), P::Error> {
            match &mut self.inner {
                BodyDecoderInner::NoBody => Ok(()),
                BodyDecoderInner::CloseDelimited(c) => c.finish_eof(),
                BodyDecoderInner::ContentLength(c) => c.finish_eof(),
                BodyDecoderInner::Chunked(c) => if c.is_errored() { Err(P::Error::from(c.latched_error())) } else if c.is_done() { Ok(()) } else { Err(c.latch_be(BE::Incomplete)) },
            }
        }
        /// Returns `true` when the connection can safely be kept alive (reused) based on body state:
        /// `false` if errored, close-delimited, protocol upgrade/tunnel (`101` / `2xx CONNECT`), or incomplete;
        /// `true` once `NoBody`, `ContentLength`, or `Chunked` completes cleanly.
        pub fn can_keep_alive(&self) -> bool { !self.no_keep_alive && !self.is_errored() && !matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) && self.is_done() }
    }

    const_getters!(
        /// Returns a copy of the decoder's configuration.
        config() -> P => |s| s.config;
    );

    /// Drains unread body bytes from `buf` up to `max_wire_bytes` without allocating, returning [`DrainStep`].
    ///
    /// Immediately returns [`DrainStep::LimitExceeded`] for close-delimited or errored decoders.
    #[inline]
    pub fn drain(&mut self, buf: &[u8], max_wire_bytes: usize) -> Result<DrainStep, P::Error> {
        if self.is_errored() || matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) {
            return Ok(DrainStep::LimitExceeded { consumed: 0 });
        }
        if self.is_done() {
            return Ok(DrainStep::Done { consumed: 0 });
        }
        let (limit, mut pos) = (buf.len().min(max_wire_bytes), 0usize);
        loop {
            match self.step(&buf[pos..limit])? {
                Step::End { consumed, .. } => return Ok(DrainStep::Done { consumed: pos + consumed }),
                Step::Data { consumed, .. } if consumed != 0 => pos += consumed,
                Step::Data { consumed, .. } | Step::Incomplete { consumed } => {
                    pos += consumed;
                    return Ok(if pos >= max_wire_bytes || buf.len() > max_wire_bytes { DrainStep::LimitExceeded { consumed: pos } } else { DrainStep::Incomplete { consumed: pos } });
                }
            }
        }
    }

    body_inner_getters!(
        /// Returns `true` if a decoding or EOF error has occurred since creation or last [`Self::reset`].
        is_errored() -> bool => (false, |c| c.errored, |c| c.is_errored(), |c| c.state == CLOSE_ERRORED);
        /// Returns `true` when the body has completed cleanly (never `true` after an error).
        is_done() -> bool => (true, |c| c.is_done(), |c| c.is_done(), |c| c.is_done());
        /// Returns `true` when the decoder is close-delimited and awaiting connection EOF.
        needs_eof() -> bool => (false, |_| false, |_| false, |c| !c.is_done());
        /// Returns total decoded payload bytes emitted so far.
        total_decoded() -> u64 => (0, |c| c.total_decoded(), |c| c.total, |c| c.total_decoded());
        /// Returns remaining body bytes if known (`Some(0)` once finished or for no-body, `None` while chunked or close-delimited is active).
        remaining() -> Option<u64> => (Some(0), |c| Some(c.remaining()), |c| c.is_done().then_some(0), |c| c.is_done().then_some(0));
        /// Returns total wire bytes consumed so far (including chunked framing overhead).
        wire_read() -> u64 => (0, |c| c.wire_read(), |c| c.read, |c| c.wire_read());
        /// Returns the active [`Framing`] mode of this decoder.
        framing() -> Framing => (Framing::NoBody, |c| Framing::ContentLength(c.total_decoded() + c.remaining()), |_| Framing::Chunked, |_| Framing::CloseDelimited);
    );

    /// Reinitializes the decoder for a new `framing` mode while preserving configuration.
    ///
    /// On error (e.g. `Content-Length` exceeding `max_body`), the decoder fails closed with
    /// [`Self::is_errored`] set and [`Self::can_keep_alive`] returning `false`.
    #[inline(always)]
    pub fn reset(&mut self, framing: Framing) -> Result<(), P::Error> {
        self.no_keep_alive = false;
        self.inner = match framing {
            Framing::NoBody => BodyDecoderInner::NoBody,
            Framing::ContentLength(r) => match ClDecoder::new(r, self.config) {
                Ok(c) => BodyDecoderInner::ContentLength(c),
                Err(e) => {
                    self.inner = BodyDecoderInner::ContentLength(ClDecoder { remaining: 0, total: 0, errored: true, _policy: PhantomData });
                    return Err(e);
                }
            },
            Framing::Chunked => {
                if let BodyDecoderInner::Chunked(core) = &mut self.inner {
                    core.reset();
                    return Ok(());
                }
                BodyDecoderInner::Chunked(ChunkedPullCore::new())
            }
            Framing::CloseDelimited => BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(self.config)),
        };
        Ok(())
    }
}

impl BodyDecoder<BodyConfig> {
    define_framing_fns! {
        /// Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`RequestN`].
        fn from_request<const N: usize>(buf: &[u8], req: &RequestN<N>, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_request_with_config(buf, req, &cfg)?, cfg) }
        /// Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`ResponseN`] and request method.
        fn from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, c: BodyConfig) -> R<Self> { Ok(Self::new(framing_from_response_with_config(b, r, m, &c)?, c)?.with_response_flags(r.code, m)) }
        /// Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[span::Header]` slice.
        fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_span_headers_with_config(buf, headers, version, default, &cfg)?, cfg) }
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

#[doc(hidden)]
#[inline]
pub fn decide_response_framing<E: From<BE>>(cl: Option<u64>, ch: bool, st: u16, m: RequestMethod) -> Result<Framing, E> {
    if !(100..=999).contains(&st) {
        return Err(E::from(BE::FramingConflict));
    }
    let f = decide_framing(cl, ch, Framing::CloseDelimited)?;
    if matches!(m, RequestMethod::Connect) && (200..300).contains(&st) && (cl.is_some() || ch) {
        return Err(E::from(BE::FramingConflict));
    }
    Ok(if response_has_no_body(st, m) { Framing::NoBody } else { f })
}

impl<P: BodyPolicy> BodyDecoder<P> {
    inline_methods! {
        /// Constructs a [`BodyDecoder`] from a validated [`SecureOutcome`].
        pub fn from_secure_outcome(o: &SecureOutcome, cfg: P) -> Result<Self, P::Error> { Self::new(decide_framing(o.content_length, o.is_chunked, Framing::NoBody)?, cfg) }
        /// Constructs a [`BodyDecoder`] from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`].
        pub fn from_secure_response_outcome(o: &SecureResponseOutcome, m: RequestMethod, cfg: P) -> Result<Self, P::Error> { Ok(Self::new(decide_response_framing(o.content_length, o.is_chunked, o.code, m)?, cfg)?.with_response_flags(o.code, m)) }
        /// Constructs a [`BodyDecoder`] from request headers (`&[Header]` or raw `(name, value)` pairs) under `cfg`.
        pub fn from_request_headers['a, I: IntoIterator](headers: I, version: u8, cfg: P) -> Result<Self, P::Error> where [I::Item: IntoHeaderPair<'a>] { Self::new(cfg.framing_from_request_headers(headers, version)?, cfg) }
        /// Constructs a [`BodyDecoder`] from response headers (`&[Header]` or raw `(name, value)` pairs), `version`, status `code`, and `method` under `cfg`.
        pub fn from_response_headers['a, I: IntoIterator](headers: I, version: u8, code: u16, method: RequestMethod, cfg: P) -> Result<Self, P::Error> where [I::Item: IntoHeaderPair<'a>] { Ok(Self::new(cfg.framing_from_response_headers(headers, version, code, method)?, cfg)?.with_response_flags(code, method)) }
    }
}
