//! marbhttp-body: zero-copy, pure-safe, zero-external-dependency, `no_std`-capable syntax-level HTTP/1.1
//! body decoder and encoder backed only by `marbhttp-header-secure` (CL slices, chunked pull/buffered/in-place,
//! close-delimited, and outbound chunked/CL/resumable-trailer encoding). Secure policy checks live exclusively in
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
//! # Header-pair framing and authoritative `can_keep_alive`
//! ```
//! use marbhttp_body::{BodyConfig, BodyDecoder, Framing, Step, framing_from_request_headers};
//! let hdrs: [(&[u8], &[u8]); 1] = [(b"Content-Length", b"5")];
//! assert_eq!(framing_from_request_headers(hdrs, 1), Ok(Framing::ContentLength(5)));
//! let mut dec = BodyDecoder::from_request_headers(hdrs, 1, BodyConfig::new()).unwrap();
//! assert_eq!(dec.step(b"hello"), Ok(Step::Data { data: b"hello", consumed: 5 }));
//! assert!(dec.can_keep_alive());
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
//! let hdrs: [(&str, &[u8]); 1] = [("Content-Length", b"1024")];
//! assert_eq!(framing_from_response_headers(hdrs, 1, 200, RequestMethod::Head), Ok(Framing::NoBody));
//! assert_eq!(framing_from_response_headers(hdrs, 1, 200, RequestMethod::Other), Ok(Framing::ContentLength(1024)));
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

use core::marker::PhantomData;

use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};
use marbhttp_header_secure::{
    bail_if, compact_items, doc_enum, doc_struct, doc_struct_enum, trim_ows, FramingState, Header as SpanHeader, SecureConfig, SecureError, SecureOutcome, SecureResponseOutcome, Span, HEX_LUT, TE_TOKEN_CHARS,
};

pub use crate::encode::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyEncoder, ChunkedEncoder,
    ClEncoder, EncodeError, EncodePolicy, ResumableTrailerEncoder, VectoredChunk, VectoredTrailer,
};
pub use marbhttp_header_secure::{ByteSink, RequestMethod, SinkOverflow, SliceSink};

compact_items! {
    #[doc(hidden)] #[macro_export] macro_rules! define_body_error {
        ($(#[$em:meta])* $name:ident { $($(#[$vm:meta])* $v:ident => $msg:literal),* $(,)? }) => {
            $(#[$em])* #[repr(u8)] #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $name { $($(#[$vm])* $v),* }
            impl $name {
                #[doc(hidden)] #[inline(always)] pub const fn _to_u8(self) -> u8 { self as u8 }
                #[doc(hidden)] #[inline(always)] pub const fn _from_u8(v: u8) -> Option<Self> { const T: &[$name] = &[$($name::$v),*]; if (v as usize) < T.len() { Some(T[v as usize]) } else { None } }
            }
            impl core::fmt::Display for $name { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { $(Self::$v => $msg),* }) } }
            impl core::error::Error for $name {}
        };
    }
    #[doc(hidden)] #[macro_export] macro_rules! define_config_builders {
        ($(#[$sm:meta])* $name:ident { $($(#[$m:meta])* $f:ident : $t:ty = $d:expr => $w:ident),* $(,)? }) => {
            $(#[$sm])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name { $($(#[$m])* pub $f: $t),* }
            impl $name {
                /// Creates a new configuration with secure defaults.
                #[inline(always)] pub const fn new() -> Self { Self { $($f: $d),* } }
                $($(#[$m])* #[inline(always)] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })*
            }
            impl Default for $name { #[inline(always)] fn default() -> Self { Self::new() } }
        };
    }
    #[doc(hidden)] #[macro_export] macro_rules! impl_body_policy {
        ($cfg:ty, $err:ty, |$s1:ident, $b:ident, $p:ident, $nc:ident| $trl:expr, |$s4:ident, $nm:ident| $fast_ok:expr, |$s2:ident, $h1:ident, $v1:ident| $req:expr, |$s3:ident, $h2:ident, $v2:ident, $code:ident, $m:ident| $resp:expr $(, ctl: $ctl:expr)? $(, crlf_line: |$sc:ident| $crlf_lim:expr)?) => {
            impl $crate::BodyPolicy for $cfg {
                type Error = $err;
                $(const CHECK_TRAILER_CTL: bool = $ctl;)?
                #[inline(always)] fn limits(&self) -> (u64, usize, bool) { (self.max_body, self.max_extension, self.strict_crlf) }
                #[inline(always)] fn total_budgets(&self) -> (usize, usize) { (self.max_total_ext_bytes, self.max_total_trailer_bytes) }
                #[inline(always)] fn encode_error(err: &$err) -> u8 { err._to_u8() }
                #[inline(always)] fn decode_error(code: u8) -> $err { <$err>::_from_u8(code).unwrap_or_else(|| <$err>::from($crate::BodyError::FramingConflict)) }
                #[inline(always)] fn trailer_limits(&self) -> (usize, usize) { (self.max_trailers, self.max_trailer_line) }
                $(#[inline(always)] fn trailer_crlf_content_limit(&self) -> Option<usize> { let $sc = self; $crlf_lim })?
                #[inline(always)] fn trailer_line(&self, $b: &[u8], $p: usize, $nc: usize) -> Result<Option<(usize, usize, usize)>, $err> { let $s1 = self; $trl }
                #[inline(always)] fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize) -> $crate::FastTrailerScan {
                    let Some(max_line) = self.trailer_crlf_content_limit() else { return $crate::FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }; };
                    $crate::scan_trailers_fast_with::<false, { Self::CHECK_TRAILER_CTL }, _, _>(buf, (pos, cnt, lim, rem_bytes), self.strict_crlf, (self.max_trailers, max_line), |$nm| { let $s4 = self; $fast_ok }, |_| {})
                }
                #[inline(always)] fn scan_trailers_fast_cb<'a>(&self, buf: &'a [u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize, on_trl: &mut dyn FnMut($crate::Trailer<'a>)) -> $crate::FastTrailerScan {
                    let Some(max_line) = self.trailer_crlf_content_limit() else { return $crate::FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }; };
                    $crate::scan_trailers_fast_with::<true, { Self::CHECK_TRAILER_CTL }, _, _>(buf, (pos, cnt, lim, rem_bytes), self.strict_crlf, (self.max_trailers, max_line), |$nm| { let $s4 = self; $fast_ok }, on_trl)
                }
                #[inline(always)] fn scan_standalone_trailers_cb<'a>(&self, raw: &'a [u8], on_trl: &mut dyn FnMut($crate::Trailer<'a>)) -> (usize, usize) {
                    let Some(max_line) = self.trailer_crlf_content_limit() else { return (0, 0); };
                    $crate::scan_standalone_trailers_fast::<true, { Self::CHECK_TRAILER_CTL }, _, _>(raw, self.strict_crlf, (self.max_trailers, max_line, self.max_total_trailer_bytes), |$nm| { let $s4 = self; $fast_ok }, on_trl)
                }
                #[inline] fn framing_and_keep_alive_from_request_headers<'a, I: IntoIterator>(&self, $h1: I, $v1: u8) -> Result<($crate::Framing, bool), $err> where I::Item: $crate::IntoHeaderPair<'a> { let $s2 = self; $req }
                #[inline] fn framing_and_keep_alive_from_response_headers<'a, I: IntoIterator>(&self, $h2: I, $v2: u8, $code: u16, $m: $crate::RequestMethod) -> Result<($crate::Framing, bool), $err> where I::Item: $crate::IntoHeaderPair<'a> { let $s3 = self; $resp }
            }
        };
    }
    #[doc(hidden)] #[macro_export] macro_rules! define_decode_wrappers {
        ($cfg:ty, $err:ty, $cl:ident, $ch:ident, $cht:ident, $chcb:ident, $chip:ident) => {
            /// Buffered Content-Length decode: returns the first `content_length` bytes without copying.
            #[inline(always)] pub fn $cl<'a>(buf: &'a [u8], cl: u64, c: &$cfg) -> Result<&'a [u8], $err> { $crate::decode_cl_with_policy(buf, cl, c) }
            /// Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes.
            #[inline(always)] pub fn $ch<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> Result<usize, $err> { $crate::decode_chunked_with_policy(buf, c, f) }
            /// Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
            #[inline(always)] pub fn $cht<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> Result<$crate::DecodedChunked<'a>, $err> { $crate::decode_chunked_with_trailers_policy(buf, c, f) }
            /// Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
            #[inline(always)] pub fn $chcb<'a, F: FnMut(&'a [u8]), T: FnMut($crate::Trailer<'a>)>(buf: &'a [u8], c: &$cfg, f: F, on_trailer: T) -> Result<usize, $err> { $crate::decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer) }
            /// One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes.
            #[inline(always)] pub fn $chip(buf: &mut [u8], c: &$cfg) -> Result<$crate::InPlaceDecoded, $err> { $crate::decode_chunked_in_place_policy(buf, c) }
        };
    }
}

/// Zero-copy, `no_std`, safe outbound HTTP/1.1 body encoders (chunked transfer-encoding,
/// Content-Length framing, and unified [`BodyEncoder`]) targeting any [`ByteSink`].
pub mod encode {
    use marbhttp_header_secure::{bail_if, compact_items, value_control_free, ByteSink, SinkOverflow};

    use crate::{response_has_no_body, Framing, RequestMethod, SizeHint};

    define_body_error!(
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
            /// Outbound framing parameters violate RFC 9112 (e.g., invalid HTTP version/status, HTTP/1.0 chunked, CL+chunked conflict, or trailers on non-chunked framing).
            InvalidFraming => "invalid outbound HTTP body framing",
        }
    );

    compact_items! {
        macro_rules! impl_encoder_policy {
            () => {
                /// Returns a copy of the encoder's policy.
                #[inline(always)] pub const fn policy(&self) -> P { self.policy }
                /// Replaces the encoder's policy and returns `self`.
                #[inline(always)] pub const fn set_policy(mut self, policy: P) -> Self { (self.policy = policy, self).1 }
                /// Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes.
                #[inline] pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.frame_inner(payload, false) }
                /// Frames the final `payload` coalesced with `0\r\n\r\n` (when chunked) as a zero-copy [`VectoredChunk`], marking the encoder finished.
                #[inline] pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.frame_inner(payload, true) }
                /// Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished.
                #[inline] pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
                    let p = self.policy;
                    self.finish_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| p.check_trailer(n, tb, name, val, has_us))
                }
            };
        }
        impl From<SinkOverflow> for EncodeError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }

        const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
        const SUFFIX_NONE: u8 = 0;
        const SUFFIX_CRLF: u8 = 1;
        const SUFFIX_FINAL_CHUNK: u8 = 2;
        const SUFFIX_EMPTY_FINAL: u8 = 3;

        #[inline(always)] const fn format_chunk_header(mut n: usize) -> ([u8; 18], u8) {
            let mut hdr = [0u8; 18];
            if n == 0 { return (hdr, 18); }
            let mut pos = 16usize;
            while n != 0 { pos -= 1; hdr[pos] = HEX_LOWER[n & 0xF]; n >>= 4; }
            (hdr[16], hdr[17]) = (b'\r', b'\n');
            (hdr, pos as u8)
        }

        /// Returns the exact wire byte length of a single chunk frame for `payload_len` bytes, or `0` when `payload_len == 0`.
        #[inline(always)] pub const fn chunk_encoded_len(payload_len: usize) -> usize {
            if payload_len == 0 { 0 } else { ((usize::BITS - payload_len.leading_zeros()).div_ceil(4) as usize).saturating_add(4).saturating_add(payload_len) }
        }

        /// Stack-allocated, zero-copy HTTP/1.1 vectored body frame (`prefix` + `payload` + `suffix`) suitable for `write_vectored` without copying payload bytes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct VectoredChunk<'a> { hdr: [u8; 18], hdr_start: u8, suffix_kind: u8, payload: &'a [u8] }

        impl<'a> VectoredChunk<'a> {
            #[inline(always)] const fn build(payload: &'a [u8], empty_suf: u8, non_empty_suf: u8) -> Self {
                let (hdr, hdr_start) = format_chunk_header(payload.len());
                Self { hdr, hdr_start, suffix_kind: if payload.is_empty() { empty_suf } else { non_empty_suf }, payload }
            }
            /// Frames `payload` into stack-formatted prefix + borrowed payload + CRLF suffix slices.
            #[inline(always)] pub const fn new(payload: &'a [u8]) -> Self { Self::build(payload, SUFFIX_NONE, SUFFIX_CRLF) }
            /// Frames the final `payload` coalesced with the terminating `0\r\n\r\n` chunk in one vectored write.
            #[inline(always)] pub const fn new_final(payload: &'a [u8]) -> Self { Self::build(payload, SUFFIX_EMPTY_FINAL, SUFFIX_FINAL_CHUNK) }
            #[inline(always)] pub(crate) const fn raw(payload: &'a [u8]) -> Self { Self { hdr: [0u8; 18], hdr_start: 18, suffix_kind: SUFFIX_NONE, payload } }
            /// Returns the borrowed payload slice without copying.
            #[inline(always)] pub const fn payload(&self) -> &'a [u8] { self.payload }
            /// Returns the trailing frame suffix slice (`""`, `"\r\n"`, `"\r\n0\r\n\r\n"`, or `"0\r\n\r\n"`), respecting any prior [`Self::advance`].
            #[inline(always)] pub const fn suffix(&self) -> &'static [u8] {
                let raw: &'static [u8] = match self.suffix_kind & 0x03 { SUFFIX_CRLF => b"\r\n", SUFFIX_FINAL_CHUNK => b"\r\n0\r\n\r\n", SUFFIX_EMPTY_FINAL => b"0\r\n\r\n", _ => b"" };
                let off = (self.suffix_kind >> 2) as usize;
                if off >= raw.len() { b"" } else { raw.split_at(off).1 }
            }
            /// Returns `true` if this frame includes the terminating `0\r\n\r\n` chunk.
            #[inline(always)] pub const fn is_final(&self) -> bool { (self.suffix_kind & 0x03) >= SUFFIX_FINAL_CHUNK }
            /// Returns `true` if this frame emits zero wire bytes.
            #[inline(always)] pub const fn is_empty(&self) -> bool { self.wire_len() == 0 }
            /// Returns the total framed wire length in bytes (`0` when empty).
            #[inline(always)] pub const fn wire_len(&self) -> usize { (18 - self.hdr_start as usize).saturating_add(self.payload.len()).saturating_add(self.suffix().len()) }
            /// Advances this frame's cursor by `n` written bytes in O(1) for zero-copy resumption across short `write_vectored` calls.
            #[inline(always)] pub const fn advance(&mut self, mut n: usize) {
                let p = 18 - self.hdr_start as usize;
                let tp = if n < p { n } else { p };
                self.hdr_start += tp as u8;
                n -= tp;
                if n > 0 { let b = self.payload.len(); let tb = if n < b { n } else { b }; self.payload = self.payload.split_at(tb).1; n -= tb; }
                if n > 0 { let s = self.suffix().len(); self.suffix_kind += (if n < s { n } else { s } as u8) << 2; }
            }
            /// Returns the stack-formatted `<hex-len>\r\n` prefix slice (empty for raw or empty frames).
            #[inline(always)] pub fn prefix(&self) -> &[u8] { &self.hdr[self.hdr_start as usize..] }
            /// Returns `[prefix, payload, suffix]` slices for zero-copy vectored writes.
            #[inline(always)] pub fn slices(&self) -> [&[u8]; 3] { [self.prefix(), self.payload, self.suffix()] }
            /// Returns `[IoSlice; 3]` ready for `std::io::Write::write_vectored`.
            #[cfg(feature = "std")] #[inline(always)] pub fn io_slices(&self) -> [std::io::IoSlice<'_>; 3] { [std::io::IoSlice::new(self.prefix()), std::io::IoSlice::new(self.payload), std::io::IoSlice::new(self.suffix())] }
        }

        /// Creates a zero-copy [`VectoredChunk`] frame for `payload` without copying payload bytes.
        #[inline(always)] pub const fn frame_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> { VectoredChunk::new(payload) }
        /// Creates a zero-copy [`VectoredChunk`] coalescing `payload` with the terminating `0\r\n\r\n` chunk.
        #[inline(always)] pub const fn frame_final_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> { VectoredChunk::new_final(payload) }
        /// Derives RFC 9112 outbound response [`Framing`] from HTTP minor `version`, `status` code, originating `method`, and optional `content_length`.
        #[inline(always)] pub const fn outbound_response_framing(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Framing, EncodeError> {
            bail_if!(version > 1 || status < 100 || status > 999 || ((status < 200 || status == 204 || (matches!(method, RequestMethod::Connect) && status < 300)) && content_length.is_some()), EncodeError::InvalidFraming);
            if response_has_no_body(status, method) { return Ok(Framing::NoBody); }
            Ok(match content_length { Some(n) => Framing::ContentLength(n), None if version == 1 => Framing::Chunked, None => Framing::CloseDelimited })
        }
        /// Derives RFC 9112 outbound request [`Framing`] from HTTP minor `version`, optional `content_length`, and `chunked` flag.
        #[inline(always)] pub const fn outbound_request_framing(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Framing, EncodeError> {
            bail_if!(version > 1 || (chunked && (version == 0 || content_length.is_some())), EncodeError::InvalidFraming);
            Ok(if chunked { Framing::Chunked } else if let Some(n) = content_length { Framing::ContentLength(n) } else { Framing::NoBody })
        }

        #[inline(always)] fn write_atomic<S: ByteSink + ?Sized, T, E>(out: &mut S, f: impl FnOnce(&mut S) -> Result<T, E>) -> Result<T, E> {
            let start = out.len();
            let res = f(out);
            if res.is_err() { out.truncate(start); }
            res
        }

        /// Writes a single HTTP/1.1 chunk (`<hex-len>\r\n<data>\r\n`) into `out` (empty `data` is a no-op returning `Ok(0)`).
        #[inline] pub fn encode_chunk<S: ByteSink + ?Sized>(data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
            let len = data.len();
            if len == 0 { return Ok(0); }
            let (hdr, pos) = format_chunk_header(len);
            let hs = &hdr[pos as usize..];
            let total = hs.len().checked_add(len).and_then(|n| n.checked_add(2)).ok_or(EncodeError::SinkOverflow)?;
            if let Some(dst) = out.try_claim_slice(total) {
                dst[..hs.len()].copy_from_slice(hs);
                dst[hs.len()..hs.len() + len].copy_from_slice(data);
                (dst[total - 2], dst[total - 1]) = (b'\r', b'\n');
                return Ok(total);
            }
            write_atomic(out, |out| { out.reserve(total); for s in [hs, data, b"\r\n"] { out.try_extend_from_slice(s)?; } Ok(total) })
        }

        /// Writes the terminating empty chunk (`0\r\n\r\n`) with no trailers into `out`.
        #[inline] pub fn encode_chunk_end<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, EncodeError> { out.try_extend_from_slice(b"0\r\n\r\n")?; Ok(5) }

        /// Policy-checked terminating chunk (`0\r\n`) + trailers + final `\r\n` writer with atomic rollback.
        #[doc(hidden)] #[inline] pub fn encode_chunk_end_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EncodeError>>(
            trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F,
        ) -> Result<usize, EncodeError> {
            let mut iter = trailers.into_iter();
            let Some(first) = iter.next() else { return encode_chunk_end(out) };
            let start = out.len();
            write_atomic(out, |out| {
                out.reserve(32);
                out.try_extend_from_slice(b"0\r\n")?;
                let mut total_bytes = 0usize;
                for (i, (name, value)) in core::iter::once(first).chain(iter).enumerate() {
                    let has_us = crate::validate_token_name(name).ok_or(EncodeError::InvalidTrailerName)?;
                    bail_if!(!value_control_free(value), EncodeError::InvalidTrailerValue);
                    let line_len = name.len().checked_add(value.len()).and_then(|n| n.checked_add(4)).ok_or(EncodeError::SinkOverflow)?;
                    total_bytes = total_bytes.checked_add(line_len).ok_or(EncodeError::SinkOverflow)?;
                    check(i + 1, total_bytes, name, value, has_us)?;
                    if let Some(dst) = out.try_claim_slice(line_len) {
                        let nl = name.len();
                        dst[..nl].copy_from_slice(name);
                        dst[nl + 2..nl + 2 + value.len()].copy_from_slice(value);
                        (dst[nl], dst[nl + 1], dst[line_len - 2], dst[line_len - 1]) = (b':', b' ', b'\r', b'\n');
                    } else {
                        out.reserve(line_len.saturating_add(2));
                        for s in [name, b": ".as_slice(), value, b"\r\n".as_slice()] { out.try_extend_from_slice(s)?; }
                    }
                }
                out.try_extend_from_slice(b"\r\n")?;
                Ok(out.len() - start)
            })
        }

        /// Writes the terminating chunk (`0\r\n`), validated RFC 9110 trailer lines, and final `\r\n` into `out`.
        #[inline] pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
            encode_chunk_end_with_trailers_checked(trailers, out, |_, _, _, _, _| Ok(()))
        }

        /// Zero-copy, stack-allocated vectored HTTP/1.1 trailer frame (`[prefix, name, sep, value, suffix]`) with O(1) cursor advancement for short writes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct VectoredTrailer<'a> { parts: [&'a [u8]; 5] }
        impl<'a> VectoredTrailer<'a> {
            #[inline(always)] const fn empty() -> Self { Self { parts: [b""; 5] } }
            #[inline(always)] const fn literal(lit: &'static [u8]) -> Self { Self { parts: [lit, b"", b"", b"", b""] } }
            #[inline(always)] const fn line(prefix: &'static [u8], name: &'a [u8], value: &'a [u8], suffix: &'static [u8]) -> Self { Self { parts: [prefix, name, b": ", value, suffix] } }
            /// Returns the 5 borrowed byte slices (`[prefix, name, sep, value, suffix]`) for zero-copy vectored I/O.
            #[inline(always)] pub const fn slices(&self) -> [&'a [u8]; 5] { self.parts }
            /// Returns `[IoSlice; 5]` ready for `std::io::Write::write_vectored`.
            #[cfg(feature = "std")] #[inline(always)] pub fn io_slices(&self) -> [std::io::IoSlice<'a>; 5] {
                [std::io::IoSlice::new(self.parts[0]), std::io::IoSlice::new(self.parts[1]), std::io::IoSlice::new(self.parts[2]), std::io::IoSlice::new(self.parts[3]), std::io::IoSlice::new(self.parts[4])]
            }
            /// Returns remaining unconsumed wire byte length in this frame.
            #[inline(always)] pub const fn wire_len(&self) -> usize { self.parts[0].len() + self.parts[1].len() + self.parts[2].len() + self.parts[3].len() + self.parts[4].len() }
            /// Returns `true` when all bytes in this frame have been consumed.
            #[inline(always)] pub const fn is_empty(&self) -> bool { self.wire_len() == 0 }
            /// Advances this frame's cursor by `n` written bytes in O(1) for zero-copy resumption across short writes.
            #[inline(always)] pub const fn advance(&mut self, mut n: usize) {
                let mut i = 0;
                while i < 5 && n > 0 {
                    let len = self.parts[i].len();
                    if n >= len { self.parts[i] = b""; n -= len; } else { self.parts[i] = self.parts[i].split_at(n).1; n = 0; }
                    i += 1;
                }
            }
            /// Writes as many remaining bytes as fit into `dst`, advancing the cursor, and returns bytes written.
            #[inline] pub fn write_to(&mut self, mut dst: &mut [u8]) -> usize {
                let mut written = 0usize;
                for p in &mut self.parts {
                    if dst.is_empty() { break; }
                    if p.is_empty() { continue; }
                    let take = p.len().min(dst.len());
                    dst[..take].copy_from_slice(&p[..take]);
                    *p = &p[take..];
                    dst = &mut dst[take..];
                    written += take;
                }
                written
            }
            /// Writes as many remaining bytes as fit into `out` without failing on small sinks, advancing the cursor, and returns bytes written.
            #[inline] pub fn write_partial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> usize {
                let mut written = 0usize;
                for p in &mut self.parts {
                    if p.is_empty() { continue; }
                    if out.try_extend_from_slice(p).is_ok() { written += p.len(); *p = b""; continue; }
                    let mut pushed = 0usize;
                    for &b in *p {
                        if out.try_push(b).is_err() { break; }
                        pushed += 1;
                    }
                    *p = &p[pushed..];
                    return written + pushed;
                }
                written
            }
        }

        /// Resumable, zero-allocation outbound chunked trailer encoder for fixed/small-buffer sinks and vectored I/O.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ResumableTrailerEncoder<'a, P = ()> {
            trailers: &'a [(&'a [u8], &'a [u8])],
            index: usize,
            total_bytes: usize,
            wire_written: u64,
            current: VectoredTrailer<'a>,
            finished: bool,
            policy: P,
        }
        impl<'a> ResumableTrailerEncoder<'a, ()> {
            /// Creates a new resumable outbound trailer encoder over `trailers` with default syntax validation.
            #[inline(always)] pub const fn new(trailers: &'a [(&'a [u8], &'a [u8])]) -> Self { Self::with_policy(trailers, ()) }
        }
        impl<'a, P: EncodePolicy> ResumableTrailerEncoder<'a, P> {
            /// Creates a new resumable outbound trailer encoder over `trailers` enforcing `policy`.
            #[inline(always)] pub const fn with_policy(trailers: &'a [(&'a [u8], &'a [u8])], policy: P) -> Self {
                Self { trailers, index: 0, total_bytes: 0, wire_written: 0, current: VectoredTrailer::empty(), finished: false, policy }
            }
            /// Returns `true` once the terminating `0\r\n...\r\n` trailer block has been fully emitted.
            #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished }
            /// Returns total wire bytes written so far by [`Self::step`] / [`Self::write_to`].
            #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
            #[inline] fn load_next(&mut self) -> Result<bool, EncodeError> {
                if !self.current.is_empty() { return Ok(true); }
                if self.finished { return Ok(false); }
                if self.trailers.is_empty() {
                    self.current = VectoredTrailer::literal(b"0\r\n\r\n");
                    self.index = 1;
                    return Ok(true);
                }
                if self.index >= self.trailers.len() { self.finished = true; return Ok(false); }
                let (name, value) = self.trailers[self.index];
                let has_us = crate::validate_token_name(name).ok_or(EncodeError::InvalidTrailerName)?;
                bail_if!(!value_control_free(value), EncodeError::InvalidTrailerValue);
                let line_len = name.len().checked_add(value.len()).and_then(|n| n.checked_add(4)).ok_or(EncodeError::SinkOverflow)?;
                self.total_bytes = self.total_bytes.checked_add(line_len).ok_or(EncodeError::SinkOverflow)?;
                self.policy.check_trailer(self.index + 1, self.total_bytes, name, value, has_us)?;
                let prefix = if self.index == 0 { b"0\r\n".as_slice() } else { b"".as_slice() };
                let suffix = if self.index + 1 == self.trailers.len() { b"\r\n\r\n".as_slice() } else { b"\r\n".as_slice() };
                self.index += 1;
                self.current = VectoredTrailer::line(prefix, name, value, suffix);
                Ok(true)
            }
            /// Returns the next validated [`VectoredTrailer`] frame for zero-copy vectored writes, or `Ok(None)` when finished.
            #[inline] pub fn next_vectored(&mut self) -> Result<Option<VectoredTrailer<'a>>, EncodeError> {
                if !self.load_next()? { return Ok(None); }
                let frame = self.current;
                self.current = VectoredTrailer::empty();
                self.wire_written = self.wire_written.saturating_add(frame.wire_len() as u64);
                if self.index >= self.trailers.len() { self.finished = true; }
                Ok(Some(frame))
            }
            /// Streams validated trailer bytes incrementally into `out` without failing on small sinks, returning bytes written.
            #[inline] pub fn step<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> {
                let mut total = 0usize;
                while self.load_next()? {
                    let n = self.current.write_partial(out);
                    total += n;
                    self.wire_written = self.wire_written.saturating_add(n as u64);
                    if !self.current.is_empty() { return Ok(total); }
                    if self.index >= self.trailers.len() { self.finished = true; return Ok(total); }
                }
                Ok(total)
            }
            /// Streams validated trailer bytes incrementally into `dst`, returning bytes written.
            #[inline] pub fn write_to(&mut self, mut dst: &mut [u8]) -> Result<usize, EncodeError> {
                let mut total = 0usize;
                while !dst.is_empty() && self.load_next()? {
                    let n = self.current.write_to(dst);
                    total += n;
                    self.wire_written = self.wire_written.saturating_add(n as u64);
                    dst = &mut dst[n..];
                    if self.current.is_empty() && self.index >= self.trailers.len() { self.finished = true; return Ok(total); }
                }
                Ok(total)
            }
        }

        /// Policy hook validating outbound HTTP trailer headers.
        #[doc(hidden)] pub trait EncodePolicy: Copy {
            /// Validates one outbound trailer `(count, total_bytes, name, value, has_underscore)` after basic syntax checks.
            fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError>;
        }
        impl EncodePolicy for () { #[inline(always)] fn check_trailer(&self, _: usize, _: usize, _: &[u8], _: &[u8], _: bool) -> Result<(), EncodeError> { Ok(()) } }

        /// Stateful, zero-allocation HTTP/1.1 chunked transfer-encoding writer parameterized by [`EncodePolicy`].
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ChunkedEncoder<P = ()> { payload_written: u64, wire_written: u64, finished: bool, policy: P }
        impl ChunkedEncoder<()> {
            /// Creates a new chunked encoder.
            #[inline(always)] pub const fn new() -> Self { Self::with_policy(()) }
        }
        impl<P: EncodePolicy> ChunkedEncoder<P> {
            /// Creates a new chunked encoder with the given trailer [`EncodePolicy`].
            #[inline(always)] pub const fn with_policy(policy: P) -> Self { Self { payload_written: 0, wire_written: 0, finished: false, policy } }
            impl_encoder_policy!();
            /// Resets the encoder for reuse on a new message while preserving policy.
            #[inline(always)] pub fn reset(&mut self) { (self.payload_written, self.wire_written, self.finished) = (0, 0, false); }
            /// Writes the terminating `0\r\n\r\n` frame into `out`, marking the encoder finished.
            #[inline(always)] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> { if self.finished { Err(EncodeError::AlreadyFinished) } else { self.commit_finish(encode_chunk_end(out)) } }
            /// Writes the terminating chunk and policy-checked trailer lines into `out`, marking the encoder finished.
            #[doc(hidden)] #[inline(always)] pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EncodeError>>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EncodeError> {
                if self.finished { Err(EncodeError::AlreadyFinished) } else { self.commit_finish(encode_chunk_end_with_trailers_checked(trailers, out, check)) }
            }
            /// Transitions this encoder into finished state and returns a [`ResumableTrailerEncoder`] for streaming or vectored trailer emission.
            #[inline(always)] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EncodeError> {
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                self.finished = true;
                Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy))
            }
            /// Returns remaining payload size bounds (`0..=0` once finished, otherwise `0..`).
            #[inline(always)] pub const fn size_hint(&self) -> SizeHint { if self.finished { SizeHint::with_exact(0) } else { SizeHint::new(0, None) } }
            /// Encodes `data` as one chunk frame into `out`, returning wire bytes written.
            #[inline(always)] pub fn write_chunk<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                let n = encode_chunk(data, out)?;
                (self.payload_written, self.wire_written) = (self.payload_written + data.len() as u64, self.wire_written + n as u64);
                Ok(n)
            }
            #[inline(always)] fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EncodeError> {
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                let frame = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) };
                (self.payload_written, self.wire_written, self.finished) = (self.payload_written + payload.len() as u64, self.wire_written + frame.wire_len() as u64, self.finished | is_final);
                Ok(frame)
            }
            #[inline(always)] fn commit_finish(&mut self, n: Result<usize, EncodeError>) -> Result<usize, EncodeError> { let n = n?; (self.wire_written, self.finished) = (self.wire_written + n as u64, true); Ok(n) }
            /// Returns total unframed payload bytes written so far.
            #[inline(always)] pub const fn total_payload(&self) -> u64 { self.payload_written }
            /// Returns total framed wire bytes written so far.
            #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
            /// Returns `true` once the terminating `0\r\n...\r\n` block has been written.
            #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished }
        }

        /// Stateful, zero-allocation HTTP/1.1 `Content-Length` body framing helper.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ClEncoder { remaining: u64, written: u64 }
        impl ClEncoder {
            /// Creates a new `Content-Length` encoder expecting exactly `content_length` bytes.
            #[inline(always)] pub const fn new(content_length: u64) -> Self { Self { remaining: content_length, written: 0 } }
            /// Resets the encoder for a new `content_length` byte body.
            #[inline(always)] pub fn reset(&mut self, content_length: u64) { *self = Self::new(content_length); }
            /// Writes `data` into `out`, rejecting writes that would exceed `Content-Length`.
            #[inline(always)] pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                let len = data.len() as u64;
                bail_if!(len > self.remaining, EncodeError::LengthOverflow);
                if !data.is_empty() { out.try_extend_from_slice(data)?; (self.remaining, self.written) = (self.remaining - len, self.written + len); }
                Ok(data.len())
            }
            /// Returns the number of payload bytes still expected.
            #[inline(always)] pub const fn remaining(&self) -> u64 { self.remaining }
            /// Returns total payload bytes written so far.
            #[inline(always)] pub const fn total_written(&self) -> u64 { self.written }
            /// Returns `true` when all declared `Content-Length` bytes have been written.
            #[inline(always)] pub const fn is_finished(&self) -> bool { self.remaining == 0 }
            /// Verifies that all declared `Content-Length` bytes have been written.
            #[inline(always)] pub const fn finish(&self) -> Result<(), EncodeError> { if self.remaining == 0 { Ok(()) } else { Err(EncodeError::IncompleteBody) } }
            /// Returns exact remaining payload size bounds.
            #[inline(always)] pub const fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.remaining) }
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum BodyEncoderInner { NoBody, ContentLength(ClEncoder), Chunked(ChunkedEncoder<()>), CloseDelimited(u64) }

        /// Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`] parameterized by [`EncodePolicy`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BodyEncoder<P = ()> { inner: BodyEncoderInner, finished: bool, policy: P }
        impl BodyEncoder<()> {
            /// Creates a new unified body encoder for `framing`.
            #[inline(always)] pub const fn new(framing: Framing) -> Self { Self::with_policy(framing, ()) }
            /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`].
            #[inline(always)] pub const fn for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> { Self::for_response_with_policy(version, status, method, content_length, ()) }
            /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`].
            #[inline(always)] pub const fn for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> { Self::for_request_with_policy(version, content_length, chunked, ()) }
        }
        impl<P: EncodePolicy> BodyEncoder<P> {
            /// Creates a new unified body encoder for `framing` and trailer [`EncodePolicy`].
            #[inline(always)] pub const fn with_policy(framing: Framing, policy: P) -> Self {
                use BodyEncoderInner as I;
                let inner = match framing { Framing::NoBody => I::NoBody, Framing::ContentLength(n) => I::ContentLength(ClEncoder::new(n)), Framing::Chunked => I::Chunked(ChunkedEncoder::new()), Framing::CloseDelimited => I::CloseDelimited(0) };
                Self { inner, finished: false, policy }
            }
            /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`] with `policy`.
            #[inline(always)] pub const fn for_response_with_policy(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, policy: P) -> Result<Self, EncodeError> {
                match outbound_response_framing(version, status, method, content_length) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) }
            }
            /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`] with `policy`.
            #[inline(always)] pub const fn for_request_with_policy(version: u8, content_length: Option<u64>, chunked: bool, policy: P) -> Result<Self, EncodeError> {
                match outbound_request_framing(version, content_length, chunked) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) }
            }
            impl_encoder_policy!();
            /// Resets the encoder for a new `framing` mode while preserving policy.
            #[inline(always)] pub fn reset(&mut self, framing: Framing) { *self = Self::with_policy(framing, self.policy); }
            #[inline(always)] fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EncodeError> {
                use BodyEncoderInner as I;
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                let frame = match &mut self.inner {
                    I::Chunked(c) => c.frame_inner(payload, is_final)?,
                    I::NoBody if !payload.is_empty() => return Err(EncodeError::LengthOverflow),
                    I::NoBody => VectoredChunk::raw(b""),
                    I::ContentLength(enc) => {
                        let len = payload.len() as u64;
                        bail_if!(len > enc.remaining, EncodeError::LengthOverflow);
                        bail_if!(is_final && len < enc.remaining, EncodeError::IncompleteBody);
                        (enc.remaining, enc.written) = (enc.remaining - len, enc.written + len);
                        VectoredChunk::raw(payload)
                    }
                    I::CloseDelimited(w) => { *w += payload.len() as u64; VectoredChunk::raw(payload) }
                };
                self.finished |= is_final;
                Ok(frame)
            }
            /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
            #[inline(always)] pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
                use BodyEncoderInner as I;
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                match &mut self.inner {
                    I::NoBody if !data.is_empty() => Err(EncodeError::LengthOverflow),
                    I::NoBody => Ok(0),
                    I::ContentLength(enc) => enc.write(data, out),
                    I::Chunked(c) => c.write_chunk(data, out),
                    I::CloseDelimited(w) => { if !data.is_empty() { out.try_extend_from_slice(data)?; *w += data.len() as u64; } Ok(data.len()) }
                }
            }
            /// Finishes the body (writing `0\r\n\r\n` for chunked, or checking `Content-Length` completion).
            #[inline(always)] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> {
                use BodyEncoderInner as I;
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                let n = match &mut self.inner { I::Chunked(c) => c.finish(out)?, I::ContentLength(enc) => enc.finish().map(|()| 0)?, I::NoBody | I::CloseDelimited(_) => 0 };
                self.finished = true;
                Ok(n)
            }
            /// Finishes a chunked body with policy-checked trailers (or behaves like [`Self::finish`] when `trailers` is empty for non-chunked modes).
            #[doc(hidden)] #[inline(always)] pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EncodeError>>(
                &mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F,
            ) -> Result<usize, EncodeError> {
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                match &mut self.inner {
                    BodyEncoderInner::Chunked(c) => { let n = c.finish_with_trailers_checked(trailers, out, check)?; self.finished = true; Ok(n) }
                    _ if trailers.into_iter().next().is_some() => Err(EncodeError::InvalidFraming),
                    _ => self.finish(out),
                }
            }
            /// Transitions a chunked [`BodyEncoder`] into finished state and returns a [`ResumableTrailerEncoder`] for streaming or vectored trailer emission.
            #[inline(always)] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EncodeError> {
                bail_if!(self.finished, EncodeError::AlreadyFinished);
                match &mut self.inner {
                    BodyEncoderInner::Chunked(c) => { c.finished = true; self.finished = true; Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy)) }
                    _ => Err(EncodeError::InvalidFraming),
                }
            }
            /// Returns remaining payload size bounds (`exact` for `NoBody`, `ContentLength`, and finished encoders; unbounded upper for active `Chunked`/`CloseDelimited`).
            #[inline(always)] pub const fn size_hint(&self) -> SizeHint {
                if self.finished { return SizeHint::with_exact(0); }
                match self.inner {
                    BodyEncoderInner::NoBody => SizeHint::with_exact(0),
                    BodyEncoderInner::ContentLength(c) => c.size_hint(),
                    BodyEncoderInner::Chunked(_) | BodyEncoderInner::CloseDelimited(_) => SizeHint::new(0, None),
                }
            }
            /// Returns the active [`Framing`] mode of this encoder.
            #[inline(always)] pub const fn framing(&self) -> Framing { match self.inner { BodyEncoderInner::NoBody => Framing::NoBody, BodyEncoderInner::ContentLength(c) => Framing::ContentLength(c.written + c.remaining), BodyEncoderInner::Chunked(_) => Framing::Chunked, BodyEncoderInner::CloseDelimited(_) => Framing::CloseDelimited } }
            /// Returns total unframed payload bytes written so far.
            #[inline(always)] pub const fn total_payload(&self) -> u64 { match self.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.total_payload(), BodyEncoderInner::CloseDelimited(w) => w } }
            /// Returns total wire bytes written so far (including chunked framing overhead).
            #[inline(always)] pub const fn wire_written(&self) -> u64 { match self.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.wire_written(), BodyEncoderInner::CloseDelimited(w) => w } }
            /// Returns `true` when the outbound body has been explicitly finished.
            #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished }
        }
    }
}

use {BodyError as BE, ChunkPullState as PS};

type R<T> = Result<T, BodyError>;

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

define_config_builders!(
    /// Secure-by-default limits for body decoding.
    BodyConfig {
        /// Maximum decoded body size in bytes (default: 16 MiB).
        max_body: u64 = 16 * 1024 * 1024 => with_max_body,
        /// Maximum chunk-extension byte length per chunk (default: 1024).
        max_extension: usize = 1024 => with_max_extension,
        /// Maximum cumulative chunk-extension bytes across an entire chunked body (default: 16 KiB).
        max_total_ext_bytes: usize = 16 * 1024 => with_max_total_ext_bytes,
        /// Require strict `\r\n` line terminators (default: `true`).
        strict_crlf: bool = true => with_strict_crlf,
        /// Maximum number of trailer header lines (default: 64).
        max_trailers: usize = 64 => with_max_trailers,
        /// Maximum byte length of a single trailer line excluding the trailing `\r\n` (or `\n` when `!strict_crlf`) terminator (default: 8192).
        max_trailer_line: usize = 8192 => with_max_trailer_line,
        /// Maximum cumulative byte length of all trailer lines across a chunked body (default: 16 KiB).
        max_total_trailer_bytes: usize = 16 * 1024 => with_max_total_trailer_bytes,
        /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
        allow_te_list: bool = false => with_allow_te_list,
    }
);

/// Remaining decoded/outbound body payload size bounds (`lower`..=`upper`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SizeHint {
    /// Guaranteed minimum number of remaining payload bytes.
    pub lower: u64,
    /// Optional guaranteed maximum number of remaining payload bytes.
    pub upper: Option<u64>,
}
impl SizeHint {
    /// Creates a new [`SizeHint`] with explicit `lower` and optional `upper` bounds.
    #[inline(always)]
    pub const fn new(lower: u64, upper: Option<u64>) -> Self {
        Self { lower, upper }
    }
    /// Creates an exact [`SizeHint`] where `lower == upper == Some(exact)`.
    #[inline(always)]
    pub const fn with_exact(exact: u64) -> Self {
        Self { lower: exact, upper: Some(exact) }
    }
    /// Returns the lower bound of remaining payload bytes.
    #[inline(always)]
    pub const fn lower(&self) -> u64 {
        self.lower
    }
    /// Returns the optional upper bound of remaining payload bytes.
    #[inline(always)]
    pub const fn upper(&self) -> Option<u64> {
        self.upper
    }
    /// Returns `Some(n)` if `lower == upper == Some(n)`, otherwise `None`.
    #[inline(always)]
    pub const fn exact(&self) -> Option<u64> {
        match self.upper {
            Some(u) if u == self.lower => Some(u),
            _ => None,
        }
    }
}

doc_enum!(
    /// Framing decided from an already-parsed HTTP head without re-parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Framing {
        NoBody => "Message carries no body.";
        ContentLength(u64) => "Fixed-length body delimited by `Content-Length`.";
        Chunked => "Chunked transfer-coding body.";
        CloseDelimited => "Response body terminated by connection EOF.";
    }
);

doc_struct_enum!(
    /// One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes.
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Step<'a> {
        Data => "Decoded payload slice and total wire bytes consumed." { data: &'a [u8] => "Zero-copy slice of decoded body bytes.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        End => "Body finished; carries raw trailer block slice and total wire bytes consumed." { trailers: &'a [u8] => "Raw validated trailer block slice (empty if none).", consumed: usize => "Number of input bytes to advance past the body terminator.", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input bytes already consumed before stalling.", }
    }
);

doc_struct_enum!(
    /// Outcome of a bounded [`BodyDecoder::drain`] call.
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DrainStep {
        Done => "Body finished cleanly within the drain budget; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
        Incomplete => "More input bytes are needed to finish draining; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
        LimitExceeded => "Drain budget was exhausted (or body is close-delimited / errored) before completion; close the connection." { consumed: usize => "Total input wire bytes consumed from `buf` before stopping.", }
    }
);

doc_struct_enum!(
    /// One step from [`InPlaceChunkedDecoder::step`].
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InPlaceStep {
        Incomplete => "Need more input bytes; decoded payload is compacted into `&buf[..written]`." { written: usize => "Decoded payload bytes compacted at the start of the buffer.", consumed: usize => "Input wire bytes consumed from the start of the buffer.", }
        End => "Body finished; payload is in `&buf[..written]` and raw trailers in `&buf[trailers_start..trailers_end]`." { written: usize => "Decoded payload bytes compacted at the start of the buffer.", consumed: usize => "Total input wire bytes consumed from the buffer.", trailers_start: usize => "Start byte offset of raw trailers in the buffer.", trailers_end: usize => "End byte offset of raw trailers in the buffer.", }
    }
);

compact_items! {
    /// Result of buffered chunked decoding with `consumed` bytes and raw `trailers` slice.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct DecodedChunked<'a> {
        /// Total wire bytes consumed from the input buffer.
        pub consumed: usize,
        /// Raw validated trailer block slice (empty if none).
        pub trailers: &'a [u8],
    }
    /// One parsed HTTP trailer header (`name` and OWS-trimmed `value`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Trailer<'a> {
        /// Trailer field name bytes.
        pub name: &'a [u8],
        /// OWS-trimmed trailer field value bytes.
        pub value: &'a [u8],
    }
}

doc_struct!(
    /// Result of one-shot in-place chunked decoding with decoded body, consumed, and trailer offsets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct InPlaceDecoded {
        decoded_len: usize => "Number of decoded body bytes compacted at `&buf[..decoded_len]`.";
        consumed: usize => "Total input wire bytes consumed from the buffer.";
        trailers_start: usize => "Start byte offset of raw trailers in the buffer.";
        trailers_end: usize => "End byte offset of raw trailers in the buffer.";
    }
);

impl_body_policy!(
    BodyConfig,
    BodyError,
    |s, buf, pos, nc| if nc > s.max_trailers { Err(BE::MalformedTrailer) } else { scan_trailer_line(buf, pos, s.strict_crlf, s.max_trailer_line) },
    |_s, _n| true,
    |s, headers, version| framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, None, Framing::NoBody, s.allow_te_list, s.max_body),
    |s, headers, version, code, method| wrap_response_framing_ka(code, method, s.max_body, |lim| framing_and_keep_alive_from_pairs(
        headers.into_iter().map(|h| Ok(h.into_header_pair())),
        version,
        Some(code),
        Framing::CloseDelimited,
        s.allow_te_list,
        lim
    ))
);

define_decode_wrappers!(BodyConfig, BodyError, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_with_trailer_cb, decode_chunked_in_place);

/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

macro_rules! define_chunked_wrapper {
    ($(#[$m:meta])* $name:ident { $($step:tt)* }) => {
        $(#[$m])* #[derive(Clone, Debug)] pub struct $name<P = BodyConfig> { config: P, core: ChunkedPullCore }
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
            /// Returns remaining decoded payload size bounds (`lower`..=`upper`).
            #[inline(always)] pub fn size_hint(&self) -> SizeHint { self.core.size_hint(self.config.max_body()) }
            /// Verifies that the body has reached a valid end-of-stream state on EOF.
            #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { self.core.finish_eof::<P>() }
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

macro_rules! body_inner_getters {
    ($($(#[$m:meta])* $name:ident() -> $t:ty => ($nb:expr, |$c:pat_param| $cl:expr, |$ch:pat_param| $chk:expr, |$cd:pat_param| $cls:expr);)*) => {
        $($(#[$m])* #[inline(always)] pub fn $name(&self) -> $t {
            match &self.inner { BodyDecoderInner::NoBody => $nb, BodyDecoderInner::ContentLength($c) => $cl, BodyDecoderInner::Chunked($ch) => $chk, BodyDecoderInner::CloseDelimited($cd) => $cls }
        })*
    };
}

compact_items! {
    /// Shared SWAR low-bit lane constant (`0x01` per byte).
    #[doc(hidden)] pub const SWAR_LO: u64 = 0x0101_0101_0101_0101;
    const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
    /// Shared SWAR high-bit lane constant (`0x80` per byte).
    #[doc(hidden)] pub const SWAR_HI: u64 = 0x8080_8080_8080_8080;
    const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
    const CRLF_U16: u16 = u16::from_le_bytes(*b"\r\n");
    const CRLF2_U32: u32 = u32::from_le_bytes(*b"\r\n\r\n");
    const UNBOUNDED_FRAMING_CFG: BodyConfig = BodyConfig::new().with_max_body(u64::MAX);
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum ClState { Active, ErroredTooLarge, ErroredIncomplete }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum CloseState { Active, Done, Errored }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum SizePhase { Hex, PreSemiBws, ExtPreName, ExtName, ExtPostNameBws, ExtPreVal, ExtValTok, ExtQuoted, ExtQuotedEsc, ExtPostQuoted, ExtPostValBws, Cr }
    impl SizePhase {
        #[inline(always)] const fn from_u8(v: u8) -> Self {
            const T: [SizePhase; 12] = [
                SizePhase::Hex, SizePhase::PreSemiBws, SizePhase::ExtPreName, SizePhase::ExtName,
                SizePhase::ExtPostNameBws, SizePhase::ExtPreVal, SizePhase::ExtValTok, SizePhase::ExtQuoted,
                SizePhase::ExtQuotedEsc, SizePhase::ExtPostQuoted, SizePhase::ExtPostValBws, SizePhase::Cr,
            ];
            if (v as usize) < T.len() { T[v as usize] } else { SizePhase::Hex }
        }
    }

    #[doc(hidden)] #[inline(always)] pub const fn starts_with_crlf(s: &[u8]) -> bool {
        match s { [b0, b1, ..] => u16::from_le_bytes([*b0, *b1]) == CRLF_U16, _ => false }
    }
    /// Returns a bitmask with `0x80` in each byte lane that is NOT in `[A-Za-z0-9-]`.
    #[doc(hidden)] #[inline(always)] pub const fn swar_not_alnum_hyphen(w: u64) -> u64 {
        let (hi, x) = (w & SWAR_HI, w & !SWAR_HI);
        let lo = x | 0x2020_2020_2020_2020;
        let is_alpha = (lo | SWAR_HI).wrapping_sub(0x6161_6161_6161_6161) & !lo.wrapping_add(0x0505_0505_0505_0505);
        let is_digit = (x | SWAR_HI).wrapping_sub(0x3030_3030_3030_3030) & !x.wrapping_add(0x4646_4646_4646_4646);
        let is_hyphen = !(x ^ 0x2D2D_2D2D_2D2D_2D2D).wrapping_add(0x7F7F_7F7F_7F7F_7F7F);
        (hi | !(is_alpha | is_digit | is_hyphen)) & SWAR_HI
    }
    #[cold] #[inline(never)] fn validate_token_name_slow(name: &[u8]) -> Option<bool> {
        name.iter().try_fold(false, |u, &b| TE_TOKEN_CHARS[b as usize].then_some(u | (b == b'_')))
    }
    #[cold] #[inline(never)] fn validate_token_name_long(name: &[u8]) -> Option<bool> {
        let e = name.len() - 8;
        let mut bad = swar_not_alnum_hyphen(u64::from_le_bytes([name[e], name[e + 1], name[e + 2], name[e + 3], name[e + 4], name[e + 5], name[e + 6], name[e + 7]]));
        for c in name.as_chunks::<8>().0 { bad |= swar_not_alnum_hyphen(u64::from_le_bytes(*c)); }
        if bad == 0 { Some(false) } else { validate_token_name_slow(name) }
    }
    /// Validates a non-empty RFC 9110 `tchar` header/trailer name, returning `Some(has_underscore)`.
    #[doc(hidden)] #[inline(always)] pub fn validate_token_name(name: &[u8]) -> Option<bool> {
        let len = name.len();
        if len == 0 { return None; }
        if len >= 8 {
            if len > 16 { return validate_token_name_long(name); }
            let e = len - 8;
            let bad = swar_not_alnum_hyphen(u64::from_le_bytes([name[0], name[1], name[2], name[3], name[4], name[5], name[6], name[7]]))
                | swar_not_alnum_hyphen(u64::from_le_bytes([name[e], name[e + 1], name[e + 2], name[e + 3], name[e + 4], name[e + 5], name[e + 6], name[e + 7]]));
            return if bad == 0 { Some(false) } else { validate_token_name_slow(name) };
        }
        if len >= 4 {
            let e = len - 4;
            let w = u64::from_le_bytes([name[0], name[1], name[2], name[3], name[e], name[e + 1], name[e + 2], name[e + 3]]);
            return if swar_not_alnum_hyphen(w) == 0 { Some(false) } else { validate_token_name_slow(name) };
        }
        validate_token_name_slow(name)
    }

    impl InPlaceDecoded {
        /// Returns the byte range of the raw trailer block within the input buffer.
        #[inline(always)] pub const fn trailers_range(&self) -> core::ops::Range<usize> { self.trailers_start..self.trailers_end }
        /// Returns the compacted decoded body slice from `b`.
        #[inline(always)] pub fn body<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[..self.decoded_len] }
        /// Returns the raw validated trailer block slice from `b`.
        #[inline(always)] pub fn trailers<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[self.trailers_start..self.trailers_end] }
        /// Returns any unconsumed pipelined bytes following the decoded body in `b`.
        #[inline(always)] pub fn remaining<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[self.consumed..] }
    }

    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum ChunkPullState { Size, SizeCont, Data, DataCrlf, Trailers, Done, Errored }

    /// Converts a header item (`(&[u8], &[u8])`, `&(&[u8], &[u8])`, `(&str, &[u8])`, or `&(&str, &[u8])`) into a raw `(name, value)` byte-slice pair.
    pub trait IntoHeaderPair<'a> {
        /// Returns the `(name, value)` byte slices for this header.
        fn into_header_pair(self) -> (&'a [u8], &'a [u8]);
    }
    impl<'a> IntoHeaderPair<'a> for (&'a [u8], &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { self } }
    impl<'a> IntoHeaderPair<'a> for &(&'a [u8], &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { *self } }
    impl<'a> IntoHeaderPair<'a> for (&'a str, &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { (self.0.as_bytes(), self.1) } }
    impl<'a> IntoHeaderPair<'a> for &(&'a str, &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { (self.0.as_bytes(), self.1) } }

    /// Outcome of a pure-safe SWAR / leaf-vectorized trailer fast scan.
    #[doc(hidden)] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FastTrailerScan {
        /// Complete trailer block terminated by blank `\r\n`.
        Complete {
            /// End offset of raw trailer lines (excluding terminating `\r\n`).
            end: usize,
            /// Total offset after terminating `\r\n`.
            consumed: usize,
            /// Total trailer count after this scan.
            count: usize,
            /// Total trailer line bytes scanned in this call.
            bytes: usize,
        },
        /// Partial progress before hitting an incomplete line, slow-path syntax, or limit.
        Partial {
            /// Next buffer offset to resume scalar scanning from.
            pos: usize,
            /// Cumulative trailer count validated so far.
            count: usize,
            /// Cumulative trailer line bytes validated in this call.
            bytes: usize,
        },
    }

    /// Zero-cost policy trait parameterizing body decoding limits, error type, framing, and trailer validation.
    pub trait BodyPolicy: Copy {
        /// Error type returned by decoders and iterators using this policy.
        type Error: From<BodyError>;
        /// Maximum decoded body size in bytes.
        #[inline(always)] fn max_body(&self) -> u64 { self.limits().0 }
        /// Returns `(max_body, max_extension, strict_crlf)` limits for chunk decoding.
        fn limits(&self) -> (u64, usize, bool);
        /// Returns `(max_total_ext_bytes, max_total_trailer_bytes)` cumulative body budgets.
        #[inline(always)] fn total_budgets(&self) -> (usize, usize) { (usize::MAX, usize::MAX) }
        /// Returns `(max_trailers, max_trailer_line)` limits for incremental trailer scanning.
        #[inline(always)] fn trailer_limits(&self) -> (usize, usize) { (usize::MAX, usize::MAX) }
        /// Returns maximum trailer content length (excluding `\r\n`) for strict-CRLF fast paths, or `None` if no valid line fits.
        #[doc(hidden)] #[inline(always)] fn trailer_crlf_content_limit(&self) -> Option<usize> { Some(self.trailer_limits().1) }
        /// Scans and validates one trailer line starting at `buf[pos..]` with 1-based trailer index `next_count`.
        fn trailer_line(&self, buf: &[u8], pos: usize, next_count: usize) -> Result<Option<(usize, usize, usize)>, Self::Error>;
        /// Decides request body framing and authoritative RFC 9112 keep-alive from header pairs under this policy.
        #[inline] fn framing_and_keep_alive_from_request_headers<'a, I>(&self, headers: I, version: u8) -> Result<(Framing, bool), Self::Error> where I: IntoIterator, I::Item: IntoHeaderPair<'a> {
            Ok((self.framing_from_request_headers(headers, version)?, version >= 1))
        }
        /// Decides response body framing and authoritative RFC 9112 keep-alive from header pairs, status `code`, and originating `method` under this policy.
        #[inline] fn framing_and_keep_alive_from_response_headers<'a, I>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<(Framing, bool), Self::Error> where I: IntoIterator, I::Item: IntoHeaderPair<'a> {
            let f = self.framing_from_response_headers(headers, version, code, method)?;
            Ok((f, version >= 1 && !response_disables_keep_alive(code, method) && f != Framing::CloseDelimited))
        }
        /// Decides request body framing from header pairs under this policy.
        #[inline] fn framing_from_request_headers<'a, I>(&self, headers: I, version: u8) -> Result<Framing, Self::Error> where I: IntoIterator, I::Item: IntoHeaderPair<'a> {
            self.framing_and_keep_alive_from_request_headers(headers, version).map(|(f, _)| f)
        }
        /// Decides response body framing from header pairs, status `code`, and originating `method` under this policy.
        #[inline] fn framing_from_response_headers<'a, I>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<Framing, Self::Error> where I: IntoIterator, I::Item: IntoHeaderPair<'a> {
            self.framing_and_keep_alive_from_response_headers(headers, version, code, method).map(|(f, _)| f)
        }
        /// Parses one trailer line from a standalone raw trailer block where incomplete input is malformed.
        #[inline(always)] fn trailer_iter_line<'a>(&self, raw: &'a [u8], pos: usize, next_count: usize) -> Result<(Trailer<'a>, usize), Self::Error> {
            match self.trailer_line(raw, pos, next_count)? {
                Some((colon, eol, after)) => Ok((Trailer { name: &raw[pos..pos + colon], value: trim_ows(&raw[pos + colon + 1..eol]) }, after)),
                None => Err(Self::Error::from(BE::MalformedTrailer)),
            }
        }
        /// Optional pure-safe SWAR fast path to validate a trailer block starting at `buf[pos..]`.
        #[inline(always)] fn scan_trailers_fast(&self, _buf: &[u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize) -> FastTrailerScan { FastTrailerScan::Partial { pos, count: cnt, bytes: 0 } }
        /// Optional pure-safe SWAR fast path validating a trailer block and delivering parsed trailers to `on_trl`.
        #[inline(always)] fn scan_trailers_fast_cb<'a>(&self, _buf: &'a [u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize, _on_trl: &mut dyn FnMut(Trailer<'a>)) -> FastTrailerScan { FastTrailerScan::Partial { pos, count: cnt, bytes: 0 } }
        /// Whether standalone trailer iteration requires strict RFC 9110 token-name and CTL-free value validation.
        #[doc(hidden)] const CHECK_TRAILER_CTL: bool = false;
        /// Optional pure-safe SWAR fast path iterating a standalone raw trailer block without trailing blank CRLF.
        #[doc(hidden)] #[inline(always)] fn scan_standalone_trailers_cb<'a>(&self, _raw: &'a [u8], _on_trl: &mut dyn FnMut(Trailer<'a>)) -> (usize, usize) { (0, 0) }
        /// Encodes a policy error as a compact `u8` tag for terminal latching.
        #[doc(hidden)] #[inline(always)] fn encode_error(_err: &Self::Error) -> u8 { BE::MalformedTrailer as u8 }
        /// Decodes a latched `u8` tag back into `Self::Error`.
        #[doc(hidden)] #[inline(always)] fn decode_error(code: u8) -> Self::Error { Self::Error::from(BE::_from_u8(code).unwrap_or(BE::FramingConflict)) }
    }

    /// Pure-safe SWAR / leaf-vectorized trailer fast-path returning either complete block or partial progress without rescanning.
    #[doc(hidden)] #[inline(always)] pub fn scan_trailers_fast_with<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
        buf: &'a [u8], (pos, cnt, lim, rem_bytes): (usize, usize, usize, usize), strict_crlf: bool, (max_trailers, max_line): (usize, usize), mut check_name: F, mut on_trl: T,
    ) -> FastTrailerScan {
        let Some(s) = strict_crlf.then(|| buf.get(pos..)).flatten() else { return FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }; };
        let max_consumed = lim.saturating_sub(pos);
        let (mut cur, mut count) = (0usize, cnt);
        while cur < s.len() {
            let rem = &s[cur..];
            if starts_with_crlf(rem) {
                let c = cur + 2;
                if c < max_consumed {
                    if CHECK_CTL && !HAS_CB && !all_trailer_bytes_ctl_free(&s[..cur]) {
                        return FastTrailerScan::Partial { pos, count: cnt, bytes: 0 };
                    }
                    return FastTrailerScan::Complete { end: pos + cur, consumed: pos + c, count, bytes: cur };
                }
                break;
            }
            let eol = find_eol_simd(rem);
            if eol == usize::MAX || eol > max_line || !starts_with_crlf(&rem[eol..]) { break; }
            let line_len = eol + 2;
            if cur + line_len >= max_consumed || cur + line_len > rem_bytes || count >= max_trailers { break; }
            let col = find_colon_simd(&rem[..eol]);
            if col == usize::MAX || col == 0 { break; }
            let (name, val) = (&rem[..col], &rem[col + 1..eol]);
            if (CHECK_CTL && (validate_token_name(name) != Some(false) || (HAS_CB && !all_trailer_bytes_ctl_free(val)))) || !check_name(name) { break; }
            count += 1;
            if HAS_CB { on_trl(Trailer { name, value: trim_ows(val) }); }
            cur += line_len;
        }
        if CHECK_CTL && !HAS_CB && cur > 0 && !all_trailer_bytes_ctl_free(&s[..cur]) {
            return FastTrailerScan::Partial { pos, count: cnt, bytes: 0 };
        }
        FastTrailerScan::Partial { pos: pos + cur, count, bytes: cur }
    }
    #[inline(always)] fn mask_eol32(c: &[u8; 32]) -> u32 {
        let (mut m, mut i) = (0u32, 0usize);
        while i < 32 { m |= u32::from((c[i] == b'\r') | (c[i] == b'\n')) << i; i += 1; }
        m
    }
    #[inline(always)] fn mask_eol16(c: &[u8; 16]) -> u16 {
        let (mut m, mut i) = (0u16, 0usize);
        while i < 16 { m |= u16::from((c[i] == b'\r') | (c[i] == b'\n')) << i; i += 1; }
        m
    }
    #[inline(always)] fn mask_eq16(c: &[u8; 16], needle: u8) -> u16 {
        let (mut m, mut i) = (0u16, 0usize);
        while i < 16 { m |= u16::from(c[i] == needle) << i; i += 1; }
        m
    }
    #[inline(always)] fn find_colon_simd(s: &[u8]) -> usize {
        let ((chunks, rem), mut base) = (s.as_chunks::<16>(), 0usize);
        for c in chunks { let m = mask_eq16(c, b':'); if m != 0 { return base + m.trailing_zeros() as usize; } base += 16; }
        for (j, &b) in rem.iter().enumerate() { if b == b':' { return base + j; } }
        usize::MAX
    }
    #[inline(always)] fn find_eol_simd(s: &[u8]) -> usize {
        let ((c32, r32), mut base) = (s.as_chunks::<32>(), 0usize);
        for c in c32 { let m = mask_eol32(c); if m != 0 { return base + m.trailing_zeros() as usize; } base += 32; }
        let (c16, rem) = r32.as_chunks::<16>();
        for c in c16 { let m = mask_eol16(c); if m != 0 { return base + m.trailing_zeros() as usize; } base += 16; }
        for (j, &b) in rem.iter().enumerate() { if b == b'\r' || b == b'\n' { return base + j; } }
        usize::MAX
    }
    #[inline(always)] fn chunk32_ctl_free(c: &[u8; 32]) -> bool {
        let mut v = 0u8;
        for &b in c { v |= u8::from(((b < 0x20) & (b != b'\r') & (b != b'\n') & (b != b'\t')) | (b == 0x7F)); }
        v == 0
    }
    #[inline(always)] fn all_trailer_bytes_ctl_free(s: &[u8]) -> bool {
        if let Some(tail) = s.last_chunk::<32>() {
            for c in s.as_chunks::<32>().0 { if !chunk32_ctl_free(c) { return false; } }
            return chunk32_ctl_free(tail);
        }
        let mut bad = 0u8;
        for &b in s { bad |= u8::from(((b < 0x20) & (b != b'\r') & (b != b'\n') & (b != b'\t')) | (b == 0x7F)); }
        bad == 0
    }
    /// Leaf-vectorized fast path for standalone trailer blocks (without trailing blank `\r\n`).
    /// Returns `(consumed_pos, trailer_count)`; when `consumed_pos < raw.len()`, caller resumes scalar validation from `(consumed_pos, trailer_count)`.
    #[doc(hidden)] #[inline] pub fn scan_standalone_trailers_fast<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
        raw: &'a [u8], strict_crlf: bool, (max_trailers, max_line, max_total_bytes): (usize, usize, usize), mut check_name: F, mut on_trl: T,
    ) -> (usize, usize) {
        if !strict_crlf || raw.is_empty() || raw.len() > max_total_bytes || (CHECK_CTL && !all_trailer_bytes_ctl_free(raw)) { return (0, 0); }
        let (mut pos, mut count) = (0usize, 0usize);
        while pos < raw.len() {
            let rem = &raw[pos..];
            let eol = find_eol_simd(rem);
            if eol == usize::MAX || eol > max_line || !starts_with_crlf(&rem[eol..]) { break; }
            let col = find_colon_simd(&rem[..eol]);
            if col == usize::MAX || col == 0 { break; }
            let name = &rem[..col];
            if (CHECK_CTL && validate_token_name(name) != Some(false)) || !check_name(name) || count >= max_trailers { break; }
            count += 1;
            if HAS_CB { on_trl(Trailer { name, value: trim_ows(&rem[col + 1..eol]) }); }
            pos += eol + 2;
        }
        (pos, count)
    }

    /// Returns `true` when an HTTP response with `code` and originating `method` carries no body per RFC 9112 §6.3.
    #[doc(hidden)] #[inline(always)] pub const fn response_has_no_body(code: u16, m: RequestMethod) -> bool {
        matches!(m, RequestMethod::Head) || (matches!(m, RequestMethod::Connect) && code >= 200 && code < 300) || (code >= 100 && code < 200) || code == 204 || code == 304
    }

    /// Shared 16+8-byte unrolled SWAR scanner returning the first byte index where `word_mask != 0`.
    #[doc(hidden)] #[inline(always)] pub fn swar_find_word_hit(s: &[u8], mut word_mask: impl FnMut(u64) -> u64) -> usize {
        let ((c16, r16), mut base) = (s.as_chunks::<16>(), 0usize);
        for c in c16 {
            let (m0, m1) = (word_mask(u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])), word_mask(u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]])));
            if (m0 | m1) != 0 { return base + if m0 != 0 { (m0.trailing_zeros() >> 3) as usize } else { 8 + (m1.trailing_zeros() >> 3) as usize }; }
            base += 16;
        }
        for c in r16.as_chunks::<8>().0 {
            let m = word_mask(u64::from_le_bytes(*c));
            if m != 0 { return base + (m.trailing_zeros() >> 3) as usize; }
            base += 8;
        }
        base
    }

    /// Leaf 16-byte unrolled SWAR scan for first `\r` / `\n` (and `:` when `COLON` is true).
    #[inline(always)] fn scan_bytes_swar<const COLON: bool>(s: &[u8]) -> usize {
        let mut i = swar_find_word_hit(s, |w| {
            let eol = w.wrapping_sub(SWAR_LT_0E) & !w;
            (if COLON { eol | ((w ^ SWAR_COLON).wrapping_sub(SWAR_LO) & !(w ^ SWAR_COLON)) } else { eol }) & SWAR_HI
        });
        while i < s.len() { if (COLON && s[i] == b':') || s[i] == b'\r' || s[i] == b'\n' { return i; } i += 1; }
        usize::MAX
    }

    #[cold] #[inline(never)] fn scan_trailer_line_malformed(buf: &[u8], s: &[u8], lim_s: &[u8], col: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
        let er = if lim_s[col] == b':' { match scan_bytes_swar::<false>(&lim_s[1..]) { usize::MAX => return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) }, rel => 1 + rel } } else { col };
        eol_after(buf, s, er, strict_crlf)?.map_or(Ok(None), |_| Err(BE::MalformedTrailer))
    }

    /// Consumes `\r\n` (or `\n` when `!st`). Returns `Err(true)` on incomplete, `Err(false)` on invalid.
    #[cold] #[inline(never)] fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], bool> {
        match s.first() { None => Err(true), Some(&b'\r') => Err(s.len() < 2), Some(&b'\n') if !st => Ok(&s[1..]), _ => Err(false) }
    }
    #[inline(always)] fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], bool> { starts_with_crlf(s).then(|| &s[2..]).map_or_else(|| consume_crlf_slow(s, st), Ok) }
    #[inline(always)] fn overhead_exceeded(r: u64, d: u64) -> bool { r.saturating_sub(d) >= 102_400 && d < (r >> 2) }
    #[inline(always)] fn trailer_overhead_limit(s: u64, t: u64, base: u64) -> usize {
        if overhead_exceeded(s, t) { usize::try_from(t.saturating_add(102_400).max(t.saturating_add(1).saturating_mul(4)).saturating_sub(base)).unwrap_or(usize::MAX) } else { usize::MAX }
    }
    #[inline(always)] fn eol_after(b: &[u8], s: &[u8], er: usize, st: bool) -> R<Option<usize>> {
        match consume_crlf(&s[er..], st) { Ok(r) => Ok(Some(b.len() - r.len())), Err(true) => Ok(None), Err(false) => Err(BE::MalformedTrailer) }
    }

    /// Scans one syntax-level trailer line at `buf[pos..]`, returning `(colon_rel, eol_abs, after_abs)`.
    #[doc(hidden)] #[inline(always)] pub fn scan_trailer_line(buf: &[u8], pos: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
        let Some(s) = buf.get(pos..) else { return Ok(None) };
        let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
        let col = scan_bytes_swar::<true>(lim_s);
        if col == usize::MAX { return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) }; }
        if col == 0 || lim_s[col] != b':' { return scan_trailer_line_malformed(buf, s, lim_s, col, strict_crlf, max_line); }
        let rel_eol = scan_bytes_swar::<false>(&lim_s[col + 1..]);
        if rel_eol == usize::MAX { return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) }; }
        let er = col + 1 + rel_eol;
        let after = if starts_with_crlf(&s[er..]) { pos + er + 2 } else if let Some(a) = eol_after(buf, s, er, strict_crlf)? { a } else { return Ok(None); };
        Ok(Some((col, pos + er, after)))
    }

    struct SizeScanState { pos: usize, ext_bytes: usize, sz: u64, phase: SizePhase, digits: u8 }
    impl SizeScanState {
        #[inline(always)] const fn new() -> Self { Self { pos: 0, ext_bytes: 0, sz: 0, phase: SizePhase::Hex, digits: 0 } }
        /// Single-source-of-truth RFC 9112 chunk-size + chunk-extension state machine.
        /// Enforces an exact combined `me` byte budget across pre-semicolon BWS and chunk extensions.
        #[inline(always)] fn scan<'a>(&mut self, s: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
            use SizePhase as SP;
            while self.pos < s.len() {
                let b = s[self.pos]; self.pos += 1;
                let (is_bws, is_eol) = (b == b' ' || b == b'\t', b == b'\r' || b == b'\n');
                let in_ext = (self.phase as u8) >= (SP::ExtPreName as u8) && (self.phase as u8) <= (SP::ExtPostValBws as u8);
                if in_ext && !(is_eol && matches!(self.phase, SP::ExtName | SP::ExtValTok | SP::ExtPostQuoted)) {
                    bail_if!(self.ext_bytes >= me, BE::MalformedChunkExtension);
                    self.ext_bytes += 1;
                }
                if is_eol && (matches!(self.phase, SP::Hex if self.digits > 0) || matches!(self.phase, SP::ExtName | SP::ExtValTok | SP::ExtPostQuoted)) {
                    if b == b'\r' { self.phase = SP::Cr; continue; }
                    bail_if!(st, BE::MalformedChunkSize);
                    return Ok((self.sz, &s[self.pos..]));
                }
                let is_qchar = b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80;
                match self.phase {
                    SP::Hex => match HEX_LUT[b as usize] {
                        d if d != 0xFF && self.digits < 16 => (self.sz, self.digits) = ((self.sz << 4) | d as u64, self.digits + 1),
                        d if d != 0xFF => return Err(BE::ChunkSizeOverflow),
                        _ if self.digits > 0 && is_bws && me > 0 => (self.phase, self.ext_bytes) = (SP::PreSemiBws, 1),
                        _ if self.digits > 0 && b == b';' => (self.phase, self.ext_bytes) = (SP::ExtPreName, 0),
                        _ => return Err(BE::MalformedChunkSize),
                    },
                    SP::PreSemiBws if is_bws && self.ext_bytes < me => self.ext_bytes += 1,
                    SP::PreSemiBws if b == b';' => self.phase = SP::ExtPreName,
                    SP::PreSemiBws => return Err(BE::MalformedChunkSize),
                    SP::ExtPreName if TE_TOKEN_CHARS[b as usize] => self.phase = SP::ExtName,
                    SP::ExtName if is_bws => self.phase = SP::ExtPostNameBws,
                    SP::ExtName | SP::ExtPostNameBws if b == b'=' => self.phase = SP::ExtPreVal,
                    SP::ExtName | SP::ExtPostNameBws | SP::ExtValTok | SP::ExtPostQuoted | SP::ExtPostValBws if b == b';' => self.phase = SP::ExtPreName,
                    SP::ExtPreName | SP::ExtPostNameBws | SP::ExtPreVal | SP::ExtPostValBws if is_bws => {}
                    SP::ExtPreVal if b == b'"' => self.phase = SP::ExtQuoted,
                    SP::ExtPreVal if TE_TOKEN_CHARS[b as usize] => self.phase = SP::ExtValTok,
                    SP::ExtName | SP::ExtValTok if TE_TOKEN_CHARS[b as usize] => {}
                    SP::ExtValTok | SP::ExtPostQuoted if is_bws => self.phase = SP::ExtPostValBws,
                    SP::ExtQuoted if b == b'"' => self.phase = SP::ExtPostQuoted,
                    SP::ExtQuoted if b == b'\\' => self.phase = SP::ExtQuotedEsc,
                    SP::ExtQuoted if is_qchar => {}
                    SP::ExtQuotedEsc if is_qchar => self.phase = SP::ExtQuoted,
                    SP::Cr if b == b'\n' => return Ok((self.sz, &s[self.pos..])),
                    SP::Cr => return Err(BE::MalformedChunkSize),
                    _ => return Err(BE::MalformedChunkExtension),
                }
            }
            Err(BE::Incomplete)
        }
    }

    #[cold] #[inline(never)] fn parse_chunk_size_slow(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> { SizeScanState::new().scan(s, me, st) }
    #[cold] #[inline(never)] fn parse_chunk_size_slow_ext(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8], usize)> {
        let mut st_scan = SizeScanState::new();
        let (sz, rest) = st_scan.scan(s, me, st)?;
        Ok((sz, rest, st_scan.ext_bytes))
    }

    /// Ultra-compact zero-panic fast path for non-zero 1..=4 hex digits (`0-9`, `a-f`, `A-F`) + `\r\n`.
    #[inline(always)] fn parse_chunk_size_hex4(s: &[u8]) -> Option<(usize, usize)> {
        let &[b0, b1, b2, ref rest @ ..] = s else { return None };
        let d0 = HEX_LUT[b0 as usize];
        if d0 == 0 || d0 == 0xFF { return None; }
        if u16::from_le_bytes([b1, b2]) == CRLF_U16 { return Some((d0 as usize, 3)); }
        let (d1, &[b3, ref r2 @ ..]) = (HEX_LUT[b1 as usize], rest) else { return None };
        if d1 == 0xFF { return None; }
        let v1 = ((d0 as usize) << 4) | d1 as usize;
        if u16::from_le_bytes([b2, b3]) == CRLF_U16 { return Some((v1, 4)); }
        let (d2, &[b4, ref r3 @ ..]) = (HEX_LUT[b2 as usize], r2) else { return None };
        if d2 == 0xFF { return None; }
        let v2 = (v1 << 4) | d2 as usize;
        if u16::from_le_bytes([b3, b4]) == CRLF_U16 { return Some((v2, 5)); }
        let (d3, &[b5, ..]) = (HEX_LUT[b3 as usize], r3) else { return None };
        (d3 != 0xFF && u16::from_le_bytes([b4, b5]) == CRLF_U16).then_some(((v2 << 4) | d3 as usize, 6))
    }

    #[inline(always)] fn is_zero_chunk_end(s: &[u8]) -> bool { let [b'0', b1, b2, b3, b4, ..] = *s else { return false }; u32::from_le_bytes([b1, b2, b3, b4]) == CRLF2_U32 }
    #[inline(always)] fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> { if let Some((sz, hdr)) = parse_chunk_size_hex4(s) { return Ok((sz as u64, &s[hdr..])); } parse_chunk_size_slow(s, me, st) }

    /// Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`.
    #[inline(always)] pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> {
        let s = buf.get(pos..).ok_or(BE::Incomplete)?;
        let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?;
        Ok((sz, pos + s.len() - rest.len()))
    }

    /// Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyPolicy`] limits and OWS trimming.
    #[derive(Clone, Debug)] pub struct TrailerIter<'a, P = BodyConfig> { raw: &'a [u8], pos: usize, count: usize, config: P, done: bool }
    impl<'a, P> TrailerIter<'a, P> {
        /// Creates a new iterator over raw trailer block `raw` enforcing `config`.
        #[inline(always)] pub const fn new(raw: &'a [u8], config: P) -> Self { Self { raw, pos: 0, count: 0, config, done: false } }
    }
    impl<'a, P: BodyPolicy> core::iter::Iterator for TrailerIter<'a, P> {
        type Item = Result<Trailer<'a>, P::Error>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            if self.done || self.pos >= self.raw.len() { self.done = true; return None; }
            let max_total = self.config.total_budgets().1;
            match self.config.trailer_iter_line(self.raw, self.pos, self.count + 1) {
                Ok((_, np)) if np > max_total => { self.done = true; Some(Err(P::Error::from(BE::MalformedTrailer))) }
                Ok((trl, np)) => { (self.count, self.pos) = (self.count + 1, np); Some(Ok(trl)) }
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
        #[inline] fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
            let (raw, mut pos, mut count, config) = (self.raw, self.pos, self.count, &self.config);
            let max_total = config.total_budgets().1;
            if !self.done && pos == 0 && count == 0 && !raw.is_empty() {
                let mut acc = Some(init);
                let mut cb = |trl| { if let Some(a) = acc.take() { acc = Some(f(a, Ok(trl))); } };
                (pos, count) = config.scan_standalone_trailers_cb(raw, &mut cb);
                init = acc.unwrap();
            }
            while !self.done && pos < raw.len() {
                match config.trailer_iter_line(raw, pos, count + 1) {
                    Ok((_, np)) if np > max_total => return f(init, Err(P::Error::from(BE::MalformedTrailer))),
                    Ok((trl, np)) => { (count, pos) = (count + 1, np); init = f(init, Ok(trl)); }
                    Err(e) => return f(init, Err(e)),
                }
            }
            init
        }
    }
    impl<P: BodyPolicy> core::iter::FusedIterator for TrailerIter<'_, P> {}

    type ScanTrailersOut = (Option<(usize, usize)>, usize, usize, usize);
    #[inline(always)] fn scan_trailers<'a, P: BodyPolicy>(
        policy: &P, buf: &'a [u8], mut pos: usize, mut cnt: usize, lim: usize, mut rem_bytes: usize, mut on_trl: impl FnMut(Trailer<'a>),
    ) -> Result<ScanTrailersOut, P::Error> {
        let st = policy.limits().2;
        while pos < buf.len() {
            if buf[pos] == b'\r' || buf[pos] == b'\n' {
                return match consume_crlf(&buf[pos..], st) { Ok(r) => Ok((Some((pos, buf.len() - r.len())), pos, cnt, rem_bytes)), Err(true) => Ok((None, pos, cnt, rem_bytes)), Err(false) => Err(P::Error::from(BE::MalformedTrailer)) };
            }
            match policy.trailer_line(buf, pos, cnt + 1)? {
                Some((_, _, after)) if after >= lim => return Err(P::Error::from(BE::OverheadTooLarge)),
                Some((_, _, after)) if after - pos > rem_bytes => return Err(P::Error::from(BE::MalformedTrailer)),
                Some((colon, eol, after)) => {
                    rem_bytes -= after - pos;
                    on_trl(Trailer { name: &buf[pos..pos + colon], value: trim_ows(&buf[pos + colon + 1..eol]) });
                    (cnt, pos) = (cnt + 1, after);
                }
                None => {
                    bail_if!(buf.len() - pos > rem_bytes, P::Error::from(BE::MalformedTrailer));
                    break;
                }
            }
        }
        Ok((None, pos, cnt, rem_bytes))
    }
    #[inline(never)] fn trailers_slice_inner<'a, const HAS_CB: bool, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, P::Error> {
        let lim = trailer_overhead_limit(buf.len() as u64, tot, 0);
        let max_total = policy.total_budgets().1;
        let fast = if HAS_CB { policy.scan_trailers_fast_cb(buf, start, 0, lim, max_total, &mut on_trl) } else { policy.scan_trailers_fast(buf, start, 0, lim, max_total) };
        let (pos, cnt, rem_bytes) = match fast {
            FastTrailerScan::Complete { end, consumed, .. } => return Ok(DecodedChunked { consumed, trailers: &buf[start..end] }),
            FastTrailerScan::Partial { pos, count, bytes } => (pos, count, max_total.saturating_sub(bytes)),
        };
        match scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, on_trl)?.0 {
            Some((_, c)) if c >= lim => Err(P::Error::from(BE::OverheadTooLarge)),
            Some((te, consumed)) => Ok(DecodedChunked { consumed, trailers: &buf[start..te] }),
            None => Err(P::Error::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete })),
        }
    }

    #[inline(always)] fn incomplete_err<const CHK: bool, E: From<BE>>(r: u64, d: u64) -> E { E::from(if CHK && overhead_exceeded(r, d) { BE::OverheadTooLarge } else { BE::Incomplete }) }

    #[inline(always)] fn decode_chunked_driver<'a, const CHK: bool, Out, E: From<BE>>(
        buf: &'a [u8], (mb, me, max_ext_total, st): (u64, usize, usize, bool), mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
    ) -> Result<Out, E> {
        let (mut rem, mut rem_max, mut rem_ext_total, no_limit) = (buf, mb, max_ext_total, (buf.len() as u64) <= mb);
        loop {
            if no_limit {
                while let Some((sz, hdr)) = parse_chunk_size_hex4(rem) {
                    let (end, step) = (hdr + sz, hdr + sz + 2);
                    if step > rem.len() || u16::from_le_bytes([rem[end], rem[end + 1]]) != CRLF_U16 { break; }
                    if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) { return Err(E::from(BE::OverheadTooLarge)); }
                    if (4..=6).contains(&hdr) && step >= 8 && (!CHK || (mb - rem_max) >= (((buf.len() - rem.len()) as u64) >> 2)) {
                        let mask = (1u64 << (hdr * 8)) - 1;
                        let h = u64::from_le_bytes([rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7]]) & mask;
                        rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[step..];
                        while rem.len() >= step && (u64::from_le_bytes([rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7]]) & mask) == h && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                            rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[step..];
                        }
                    } else { rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[step..]; }
                }
            } else {
                bail_if!(CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max), E::from(BE::OverheadTooLarge));
                if let Some((sz, hdr)) = parse_chunk_size_hex4(rem) {
                    let end = hdr + sz;
                    if (sz as u64) <= rem_max && end + 2 <= rem.len() && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                        rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[end + 2..]; continue;
                    }
                }
            }
            if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) { return Err(E::from(BE::OverheadTooLarge)); }
            if is_zero_chunk_end(rem) {
                let end = buf.len() - rem.len() + 5;
                bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge));
                return Ok(on_empty(end));
            }
            if rem.len() >= 3 && rem[0] == b'0' && starts_with_crlf(&rem[1..]) {
                return on_trl(buf, buf.len() - rem.len() + 3, mb - rem_max);
            }
            let (sz, after, ext_used) = match parse_chunk_size_slow_ext(rem, me.min(rem_ext_total), st) {
                Ok(v) => v,
                Err(BE::Incomplete) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)),
                Err(e) => return Err(E::from(e)),
            };
            rem_ext_total = rem_ext_total.saturating_sub(ext_used);
            bail_if!(sz > rem_max, E::from(BE::BodyTooLarge));
            rem = after;
            if sz == 0 {
                if starts_with_crlf(rem) {
                    let end = buf.len() - rem.len() + 2;
                    bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge));
                    return Ok(on_empty(end));
                }
                return on_trl(buf, buf.len() - rem.len(), mb - rem_max);
            }
            rem_max -= sz;
            if sz > rem.len() as u64 {
                bail_if!(usize::try_from(sz).is_err(), E::from(BE::ChunkSizeOverflow));
                return Err(incomplete_err::<CHK, E>((buf.len() - rem.len()) as u64, mb - rem_max - sz));
            }
            let (data, after_data) = rem.split_at(sz as usize);
            on_data(data);
            if starts_with_crlf(after_data) { rem = &after_data[2..]; } else {
                match consume_crlf_slow(after_data, st) {
                    Ok(next) => rem = next,
                    Err(true) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)),
                    Err(false) => return Err(E::from(BE::MissingChunkTerminator)),
                }
            }
        }
    }
    #[inline(never)] fn decode_chunked_driver_checked<'a, Out, E: From<BE>>(buf: &'a [u8], cfg: (u64, usize, usize, bool), on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>) -> Result<Out, E> {
        decode_chunked_driver::<true, Out, E>(buf, cfg, on_data, on_empty, on_trl)
    }
    #[inline(always)] fn dispatch_chunked<'a, Out, P: BodyPolicy>(buf: &'a [u8], policy: &P, on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, P::Error>) -> Result<Out, P::Error> {
        let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
        if buf.len() < 102_400 { decode_chunked_driver::<false, Out, P::Error>(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl) } else { decode_chunked_driver_checked(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl) }
    }

    #[derive(Clone, Debug)] struct ChunkedPullCore { remaining: u64, total: u64, read: u64, trailer_cursor: u32, trailer_count: u32, budget_bytes: u32, state: ChunkPullState, scan_phase: u8, hex_digits: u8 }
    #[inline(always)] fn pack_hdr_cache(buf: &[u8], hdr: usize, sz: usize) -> (u32, u32) {
        if (4..=6).contains(&hdr) && (0x10..=0xFFFF).contains(&sz) && buf.len() >= 4 {
            (u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]), ((sz as u32) << 2) | (hdr - 4) as u32)
        } else { (0, 0) }
    }

    impl ChunkedPullCore {
        #[inline(always)] const fn new() -> Self { Self { remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0, budget_bytes: 0, state: PS::Size, scan_phase: 0, hex_digits: 0 } }
        #[inline(always)] fn reset(&mut self) { *self = Self::new(); }
        #[inline(always)] fn is_done(&self) -> bool { self.state == PS::Done }
        #[inline(always)] fn is_errored(&self) -> bool { self.state == PS::Errored }
        #[inline(always)] fn size_hint(&self, max_body: u64) -> SizeHint {
            match self.state {
                PS::Done | PS::Trailers => SizeHint::with_exact(0),
                PS::Data => SizeHint::new(self.remaining, Some(max_body.saturating_sub(self.total))),
                _ => SizeHint::new(0, Some(max_body.saturating_sub(self.total))),
            }
        }
        #[inline(always)] fn latched_error<P: BodyPolicy>(&self) -> P::Error { P::decode_error(self.scan_phase) }
        #[cold] #[inline(never)] fn latch_if_needed<P: BodyPolicy>(&mut self, e: P::Error) -> P::Error {
            if self.state != PS::Errored { (self.state, self.scan_phase) = (PS::Errored, P::encode_error(&e)); }
            e
        }
        /// Single-source-of-truth error latching boundary: any `Err` returned through this gate is structurally latched.
        #[inline(always)] fn latch_result<P: BodyPolicy, T>(&mut self, res: Result<T, P::Error>) -> Result<T, P::Error> {
            match res { Ok(v) => Ok(v), Err(e) => Err(self.latch_if_needed::<P>(e)) }
        }
        #[inline(always)] fn finish_eof<P: BodyPolicy>(&mut self) -> Result<(), P::Error> {
            if self.is_errored() { Err(self.latched_error::<P>()) } else if self.is_done() { Ok(()) } else { self.latch_result::<P, _>(Err(P::Error::from(BE::Incomplete))) }
        }
        #[inline(always)] fn pull_trailers_in_place<P: BodyPolicy>(&mut self, policy: &P, b: &[u8], w: usize, read: usize, ds: usize) -> Result<InPlaceStep, P::Error> {
            Ok(match self.pull_trailers_inner::<false, true, P, _>(policy, &b[read..], ds - read, |_| {})? {
                Step::End { trailers, consumed } => InPlaceStep::End { written: w, consumed: read + consumed, trailers_start: ds, trailers_end: ds + trailers.len() },
                Step::Incomplete { consumed } => InPlaceStep::Incomplete { written: w, consumed: read + consumed },
                Step::Data { .. } => unreachable!(),
            })
        }
        #[inline(always)] fn step_with<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
            if let Some(step) = self.step_fast(buf, policy.max_body()) { return Ok(step); }
            self.step_slow_inner::<false, P, _>(buf, policy, |_| {})
        }
        #[inline(always)] fn step_with_trailers<'a, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            if self.state == PS::Trailers { return self.pull_trailers_inner::<true, true, P, F>(policy, buf, 0, on_trailer); }
            if let Some(step) = self.step_fast(buf, policy.max_body()) { return Ok(step); }
            self.step_slow_inner::<true, P, F>(buf, policy, on_trailer)
        }

        /// Strict O(n) incremental chunk-size + chunk-extension scanner sharing [`SizeScanState`].
        #[cold] #[inline(never)] fn scan_size_incremental<'a>(&mut self, s: &'a [u8], me: usize, max_ext_total: usize, st: bool) -> R<(u64, &'a [u8])> {
            let eff_me = me.min(max_ext_total.saturating_sub(self.budget_bytes as usize));
            let mut st_scan = if self.state == PS::SizeCont {
                SizeScanState { pos: self.trailer_cursor as usize, ext_bytes: self.trailer_count as usize, sz: self.remaining, phase: SizePhase::from_u8(self.scan_phase), digits: self.hex_digits }
            } else {
                self.state = PS::SizeCont;
                SizeScanState::new()
            };
            match st_scan.scan(s, eff_me, st) {
                Ok(res) => {
                    self.budget_bytes = self.budget_bytes.saturating_add(st_scan.ext_bytes.min(u32::MAX as usize) as u32);
                    (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.remaining) = (PS::Size, 0, 0, 0, 0);
                    Ok(res)
                }
                Err(BE::Incomplete) => { (self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (st_scan.pos as u32, st_scan.ext_bytes as u32, st_scan.phase as u8, st_scan.digits, st_scan.sz); Err(BE::Incomplete) }
                Err(e) => Err(e),
            }
        }

        #[inline(always)] fn parse_streaming_size<'a>(&mut self, rem: &'a [u8], me: usize, max_ext_total: usize, st: bool) -> R<(u64, &'a [u8])> {
            if self.state == PS::SizeCont { return self.scan_size_incremental(rem, me, max_ext_total, st); }
            if rem.is_empty() { return Err(BE::Incomplete); }
            if let Some((sz, hdr)) = parse_chunk_size_hex4(rem) { return Ok((sz as u64, &rem[hdr..])); }
            self.scan_size_incremental(rem, me, max_ext_total, st)
        }
        #[inline(always)] fn commit_advance(&mut self, adv: usize) -> R<usize> {
            self.read += adv as u64;
            if self.state == PS::Size && self.total < (self.read >> 2) { self.trailer_count = 0; }
            (!overhead_exceeded(self.read, self.total)).then_some(adv).ok_or(BE::OverheadTooLarge)
        }
        #[inline(always)] fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize { let hit = starts_with_crlf(after); self.state = if hit { PS::Size } else { PS::DataCrlf }; base + usize::from(hit) * 2 }
        #[inline(always)] fn crlf_step<'a>(&mut self, s: &'a [u8], st: bool) -> R<Option<&'a [u8]>> {
            match consume_crlf(s, st) {
                Ok(rest) => { self.state = PS::Size; Ok(Some(rest)) }
                Err(true) if overhead_exceeded(self.read.saturating_add(s.len() as u64), self.total) => Err(BE::OverheadTooLarge),
                Err(true) => Ok(None),
                Err(false) => Err(BE::MissingChunkTerminator),
            }
        }

        #[cold] #[inline(never)] fn pull_trailers_inner<'a, const STREAM: bool, const TRY_FAST: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, on_trailer: F) -> Result<Step<'a>, P::Error> {
            let res = self.pull_trailers_tx::<STREAM, TRY_FAST, P, F>(policy, buf, ts, on_trailer);
            self.latch_result::<P, _>(res)
        }
        #[inline(always)] fn pull_trailers_tx<'a, const STREAM: bool, const TRY_FAST: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, mut on_trailer: F) -> Result<Step<'a>, P::Error> {
            let lim = trailer_overhead_limit(self.read.saturating_add(buf.len() as u64), self.total, self.read);
            let max_total = policy.total_budgets().1;
            let mut rem_bytes = max_total.saturating_sub(self.budget_bytes as usize);
            let done_end = |s: &mut Self, te, consumed| -> Result<Step<'a>, P::Error> {
                let nr = s.read.saturating_add(consumed as u64);
                bail_if!(overhead_exceeded(nr, s.total), P::Error::from(BE::OverheadTooLarge));
                (s.trailer_cursor, s.trailer_count, s.budget_bytes, s.remaining, s.read, s.state) = (0, 0, 0, 0, nr, PS::Done);
                Ok(Step::End { trailers: if STREAM { &[] } else { &buf[ts..te] }, consumed })
            };
            let done_inc = |s: &mut Self, adv: usize, rem: u64, cur: usize, cnt: usize, rem_b: usize| -> Result<Step<'a>, P::Error> {
                let nr = s.read.saturating_add(adv as u64);
                bail_if!(overhead_exceeded(nr.saturating_add((buf.len() - adv) as u64), s.total), P::Error::from(BE::OverheadTooLarge));
                let used = max_total.saturating_sub(rem_b).min(u32::MAX as usize) as u32;
                (s.trailer_cursor, s.trailer_count, s.budget_bytes, s.remaining, s.read) = (cur as u32, cnt as u32, used, rem, nr);
                Ok(Step::Incomplete { consumed: adv })
            };
            let (mut pos, mut cnt, st, (_, max_line)) = (ts.saturating_add(self.trailer_cursor as usize), self.trailer_count as usize, policy.limits().2, policy.trailer_limits());
            if TRY_FAST && self.remaining == 0 {
                let fast = if STREAM { policy.scan_trailers_fast_cb(buf, pos, cnt, lim, rem_bytes, &mut on_trailer) } else { policy.scan_trailers_fast(buf, pos, cnt, lim, rem_bytes) };
                match fast {
                    FastTrailerScan::Complete { end, consumed, .. } => return done_end(self, end, consumed),
                    FastTrailerScan::Partial { pos: np, count: nc, bytes } => {
                        pos = np;
                        cnt = nc;
                        rem_bytes = rem_bytes.saturating_sub(bytes);
                    }
                }
            }
            if self.remaining != 0 {
                let s = buf.get(pos..).unwrap_or(&[]);
                let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
                let from = (self.remaining as usize).min(lim_s.len());
                let rel = scan_bytes_swar::<false>(&lim_s[from..]);
                let (adv, cur) = if STREAM { (pos, 0) } else { (ts, pos - ts) };
                if rel == usize::MAX {
                    return if s.len() > max_line || s.len() > rem_bytes { Err(P::Error::from(BE::MalformedTrailer)) } else { done_inc(self, adv, lim_s.len() as u64, cur, cnt, rem_bytes) };
                }
                match consume_crlf(&s[from + rel..], st) {
                    Ok(_) => self.remaining = 0,
                    Err(true) => return if s.len() > rem_bytes { Err(P::Error::from(BE::MalformedTrailer)) } else { done_inc(self, adv, (from + rel) as u64, cur, cnt, rem_bytes) },
                    Err(false) => return Err(P::Error::from(BE::MalformedTrailer)),
                }
            }
            let (done, next_pos, next_cnt, next_rem_bytes) = scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, &mut on_trailer)?;
            match done {
                Some((te, consumed)) => done_end(self, te, consumed),
                None => {
                    let rem = buf.get(next_pos..).unwrap_or(&[]);
                    let scanned = if rem.is_empty() || rem[0] == b'\r' || rem[0] == b'\n' { 0 } else { rem.len().min(max_line.saturating_add(1)) - usize::from(rem.last() == Some(&b'\r')) };
                    let (adv, cur) = if STREAM { (next_pos, 0) } else { (ts, next_pos - ts) };
                    done_inc(self, adv, scanned as u64, cur, next_cnt, next_rem_bytes)
                }
            }
        }

        #[cold] #[inline(never)] fn in_place_size_loop_checked<const ONESHOT: bool, P: BodyPolicy>(&mut self, b: &mut [u8], rw: (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
            self.in_place_size_loop::<true, ONESHOT, P>(b, rw, policy)
        }
        #[inline] fn in_place_step_with<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> {
            let res = self.in_place_step_tx(b, policy);
            self.latch_result::<P, _>(res)
        }
        #[inline(always)] fn in_place_step_tx<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> {
            let rw = match self.state {
                PS::Errored => return Err(self.latched_error::<P>()),
                PS::Size | PS::SizeCont => (0usize, 0usize),
                PS::Data | PS::DataCrlf => {
                    let take = if self.state == PS::Data {
                        if b.is_empty() { return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 }); }
                        let t = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r));
                        (self.remaining, self.total) = (self.remaining - t as u64, self.total + t as u64);
                        if self.remaining != 0 { self.commit_advance(t)?; return Ok(InPlaceStep::Incomplete { written: t, consumed: t }); }
                        t
                    } else { 0 };
                    match self.crlf_step(&b[take..], policy.limits().2)? {
                        Some(rest) => { let n = b.len() - rest.len(); self.commit_advance(n)?; (n, take) }
                        None => { self.state = PS::DataCrlf; if take != 0 { self.commit_advance(take)?; } return Ok(InPlaceStep::Incomplete { written: take, consumed: take }); }
                    }
                }
                PS::Trailers => return self.pull_trailers_in_place(policy, b, 0, 0, 0),
                PS::Done => return Ok(InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }),
            };
            if (self.read - self.total).saturating_add(b.len() as u64) < 102_400 { self.in_place_size_loop::<false, false, P>(b, rw, policy) } else { self.in_place_size_loop_checked::<false, P>(b, rw, policy) }
        }

        #[inline(never)] fn step_slow_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            let res = self.step_slow_tx::<STREAM, P, F>(buf, policy, on_trailer);
            self.latch_result::<P, _>(res)
        }
        #[inline(always)] fn step_slow_tx<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
            if self.state == PS::Size && self.read - self.total < 102_390 {
                if let Some((sz, hdr)) = parse_chunk_size_hex4(buf) {
                    if (sz as u64) <= mb - self.total {
                        (self.trailer_cursor, self.trailer_count) = if self.total >= (self.read >> 2) { pack_hdr_cache(buf, hdr, sz) } else { (0, 0) };
                        let after = &buf[hdr..];
                        if sz <= after.len() {
                            let (data, rest) = after.split_at(sz);
                            self.total += sz as u64;
                            let adv = self.finish_crlf(hdr + sz, rest);
                            (self.read, self.remaining) = (self.read + adv as u64, 0);
                            return Ok(Step::Data { data, consumed: adv });
                        }
                        (self.read, self.state) = (self.read + buf.len() as u64, PS::Data);
                        if !after.is_empty() { (self.remaining, self.total) = ((sz - after.len()) as u64, self.total + after.len() as u64); return Ok(Step::Data { data: after, consumed: buf.len() }); }
                        self.remaining = sz as u64;
                        return Ok(Step::Incomplete { consumed: buf.len() });
                    }
                }
                if buf.len() >= 3 && buf[0] == b'0' && starts_with_crlf(&buf[1..]) {
                    (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining, self.state) = (0, 0, 0, 0, PS::Trailers);
                    return self.pull_trailers_inner::<STREAM, true, P, F>(policy, buf, 3, on_trailer);
                }
            }
            let rem = match self.state {
                PS::Errored => return Err(self.latched_error::<P>()),
                PS::Data if buf.is_empty() => return Ok(Step::Incomplete { consumed: 0 }),
                PS::Data => {
                    let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                    let (data, after) = buf.split_at(take);
                    (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                    let adv = if self.remaining != 0 { take } else { self.finish_crlf(take, after) };
                    return Ok(Step::Data { data, consumed: self.commit_advance(adv)? });
                }
                PS::Size | PS::SizeCont => buf,
                PS::DataCrlf => match self.crlf_step(buf, st)? { Some(rest) => rest, None => return Ok(Step::Incomplete { consumed: 0 }) },
                PS::Trailers => return self.pull_trailers_inner::<STREAM, true, P, F>(policy, buf, 0, on_trailer),
                PS::Done => return Ok(Step::End { trailers: &[], consumed: 0 }),
            };
            let (sz, after_hdr) = match self.parse_streaming_size(rem, me, max_ext_total, st) {
                Ok(v) => v,
                Err(BE::Incomplete) => {
                    let pos = buf.len() - rem.len();
                    self.read += pos as u64;
                    if self.state == PS::Size && self.total < (self.read >> 2) { self.trailer_count = 0; }
                    bail_if!(overhead_exceeded(self.read.saturating_add(rem.len() as u64), self.total), P::Error::from(BE::OverheadTooLarge));
                    return Ok(Step::Incomplete { consumed: pos });
                }
                Err(e) => return Err(P::Error::from(e)),
            };
            bail_if!(sz > mb - self.total, P::Error::from(BE::BodyTooLarge));
            let hdr = buf.len() - after_hdr.len();
            if sz == 0 {
                (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining) = (0, 0, 0, 0);
                if starts_with_crlf(after_hdr) {
                    let consumed = self.commit_advance(hdr + 2)?;
                    self.state = PS::Done;
                    return Ok(Step::End { trailers: &[], consumed });
                }
                self.state = PS::Trailers;
                return self.pull_trailers_inner::<STREAM, true, P, F>(policy, buf, hdr, on_trailer);
            }
            let (data, adv) = if sz > after_hdr.len() as u64 {
                let av = after_hdr.len();
                if av == 0 { (self.remaining, self.state) = (sz, PS::Data); return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len())? }); }
                (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64);
                (after_hdr, buf.len())
            } else {
                let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
                self.total += rsz as u64;
                (data, self.finish_crlf(hdr + rsz, after_data))
            };
            Ok(Step::Data { data, consumed: self.commit_advance(adv)? })
        }

        #[inline(always)] fn match_hdr_prefix(&self, h: &[u8], tail_xor: u32) -> bool {
            let (&[b0, b1, b2, b3, ..], &[.., h0, h1]) = (h, h) else { return false; };
            ((u32::from_le_bytes([b0, b1, b2, b3]) ^ self.trailer_cursor) | (u16::from_le_bytes([h0, h1]) ^ CRLF_U16) as u32 | tail_xor) == 0
        }

        #[inline(always)] fn step_fast<'a>(&mut self, buf: &'a [u8], mb: u64) -> Option<Step<'a>> {
            let (total, read) = (self.total, self.read);
            let (prefix, body, want) = if self.state == PS::Size {
                let meta = self.trailer_count;
                if let Some(hit) = (meta != 0).then(|| {
                    let (hdr, sz) = (4 + (meta & 3) as usize, (meta >> 2) as u64);
                    let (h, after) = buf.split_at_checked(hdr)?;
                    (self.match_hdr_prefix(h, 0) && !after.is_empty() && sz <= mb - total).then_some((hdr, after, sz))
                }).flatten() {
                    hit
                } else if read - total < 102_390 && is_zero_chunk_end(buf) {
                    (self.trailer_cursor, self.trailer_count, self.remaining, self.read, self.state) = (0, 0, 0, read + 5, PS::Done);
                    return Some(Step::End { trailers: &[], consumed: 5 });
                } else { return None; }
            } else if self.state == PS::Data && read - total < 102_390 && !buf.is_empty() {
                (0usize, buf, self.remaining)
            } else { return None; };
            let (data, consumed, rem_want, ns) = if want <= body.len() as u64 {
                let (d, rest) = body.split_at(want as usize);
                let crlf = starts_with_crlf(rest);
                (d, prefix + d.len() + usize::from(crlf) * 2, 0, if crlf { PS::Size } else { PS::DataCrlf })
            } else { (body, buf.len(), want - body.len() as u64, PS::Data) };
            (self.remaining, self.total, self.read, self.state) = (rem_want, total + data.len() as u64, read + consumed as u64, ns);
            Some(Step::Data { data, consumed })
        }

        #[inline(always)] fn step_fast_cached<'a>(&mut self, buf: &'a [u8], mb: u64) -> Option<Step<'a>> {
            let (total, meta) = (self.total, self.trailer_count);
            if self.state != PS::Size || meta == 0 { return None; }
            let (hdr, sz) = (4 + (meta & 3) as usize, (meta >> 2) as usize);
            let (h, after) = buf.split_at_checked(hdr)?;
            let (data, rest) = after.split_at_checked(sz)?;
            let &[t0, t1, ..] = rest else { return None; };
            if !self.match_hdr_prefix(h, (u16::from_le_bytes([t0, t1]) ^ CRLF_U16) as u32) || (sz as u64) > mb - total { return None; }
            let step = hdr + sz + 2;
            (self.total, self.read) = (total + sz as u64, self.read + step as u64);
            Some(Step::Data { data, consumed: step })
        }

        #[inline(always)] fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, P: BodyPolicy>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
            let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
            let (len, base, mut read, mut w, mut rem_max, mut rem_ext_total) = (buf.len(), if ONESHOT { 0 } else { self.read - sr as u64 }, sr, sw, if ONESHOT { mb } else { mb - self.total }, max_ext_total);
            macro_rules! set { ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } }; }
            macro_rules! chk_ovh { ($r:expr, $d:expr) => { bail_if!(CHK && overhead_exceeded($r, $d), P::Error::from(BE::OverheadTooLarge)); }; }
            let mut cont = !ONESHOT && self.state == PS::SizeCont;
            loop {
                let parsed = if ONESHOT {
                    if let Some((sz, hdr)) = parse_chunk_size_hex4(&buf[read..]) {
                        Ok((sz as u64, &buf[read + hdr..]))
                    } else {
                        parse_chunk_size_slow_ext(&buf[read..], me.min(rem_ext_total), st).map(|(sz, after, ext_used)| { rem_ext_total = rem_ext_total.saturating_sub(ext_used); (sz, after) })
                    }
                } else if core::mem::take(&mut cont) {
                    self.scan_size_incremental(&buf[read..], me, max_ext_total, st)
                } else if read >= len {
                    Err(BE::Incomplete)
                } else if let Some((sz, hdr)) = parse_chunk_size_hex4(&buf[read..]) {
                    Ok((sz as u64, &buf[read + hdr..]))
                } else {
                    self.scan_size_incremental(&buf[read..], me, max_ext_total, st)
                };
                let (sz, ds) = match parsed {
                    Ok((sz, after)) => (sz, len - after.len()),
                    Err(e) => {
                        set!(read = base + read as u64, total = mb - rem_max);
                        bail_if!(e != BE::Incomplete, P::Error::from(e));
                        chk_ovh!(base + len as u64, mb - rem_max);
                        return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: read }) };
                    }
                };
                if sz > rem_max { set!(read = base + read as u64, total = mb - rem_max); return Err(P::Error::from(BE::BodyTooLarge)); }
                if sz == 0 {
                    let tot = mb - rem_max;
                    if starts_with_crlf(&buf[ds..]) {
                        let end = ds + 2;
                        chk_ovh!(base + end as u64, tot);
                        set!(read = base + end as u64, total = tot, budget_bytes = 0, state = PS::Done);
                        return Ok(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds });
                    }
                    if ONESHOT { let d = trailers_slice_inner::<false, P>(policy, buf, ds, tot, |_| {})?; return Ok(InPlaceStep::End { written: w, consumed: d.consumed, trailers_start: ds, trailers_end: ds + d.trailers.len() }); }
                    set!(read = base + read as u64, total = tot, trailer_cursor = 0, trailer_count = 0, budget_bytes = 0, remaining = 0, state = PS::Trailers);
                    return self.pull_trailers_in_place(policy, buf, w, read, ds);
                }
                let av = len - ds;
                if sz > av as u64 {
                    bail_if!(usize::try_from(sz).is_err(), P::Error::from(BE::ChunkSizeOverflow));
                    if ONESHOT { return Err(incomplete_err::<CHK, P::Error>(ds as u64, mb - rem_max)); }
                    if av > 0 && ds != w { buf.copy_within(ds..len, w); }
                    (w, rem_max) = (w + av, rem_max - av as u64);
                    set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data);
                    chk_ovh!(self.read, self.total);
                    return Ok(InPlaceStep::Incomplete { written: w, consumed: len });
                }
                let (szu, de) = (sz as usize, ds + sz as usize);
                if ds != w { buf.copy_within(ds..de, w); }
                (w, rem_max) = (w + szu, rem_max - sz);
                match consume_crlf(&buf[de..], st) {
                    Ok(next) => {
                        read = len - next.len();
                        if CHK && overhead_exceeded(base + read as u64, mb - rem_max) { set!(read = base + read as u64, total = mb - rem_max); return Err(P::Error::from(BE::OverheadTooLarge)); }
                    }
                    Err(inc) => {
                        let tot = mb - rem_max;
                        set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
                        chk_ovh!(base + de as u64, tot);
                        bail_if!(!inc, P::Error::from(BE::MissingChunkTerminator));
                        chk_ovh!(base + len as u64, tot);
                        return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: de }) };
                    }
                }
            }
        }
    }

    #[inline(always)] const fn map_sec_framing_err(e: SecureError) -> BE {
        match e { SecureError::MalformedContentLength => BE::MalformedContentLength, SecureError::ContentLengthTooLarge => BE::BodyTooLarge, _ => BE::FramingConflict }
    }

    /// Returns `true` if `name` is ASCII case-insensitively `"connection"`.
    #[doc(hidden)] #[inline(always)] pub fn is_connection_10(n: &[u8]) -> bool {
        n.len() == 10 && (u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"connecti")
            && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"on")
    }

    /// Shared Content-Length / Transfer-Encoding / Connection-signal accumulator backed by `marbhttp-header-secure::FramingState`.
    #[doc(hidden)] pub struct FramingAccum { state: FramingState, conn_close: bool, conn_keep_alive: bool }
    impl FramingAccum {
        /// Creates a framing accumulator for request (`!response`) or response (`response`) headers.
        #[inline(always)] pub fn new(response: bool, allow_te_list: bool, max_body: u64) -> Self {
            let cfg = SecureConfig::new().with_allow_te_list(allow_te_list).with_max_content_length(max_body).with_strict_no_underscores(false).with_max_name(usize::MAX).with_max_value(usize::MAX);
            Self { state: if response { FramingState::new_response(&cfg) } else { FramingState::new(&cfg) }, conn_close: false, conn_keep_alive: false }
        }
        /// Records RFC 9112 `Connection` header tokens (`close`, `keep-alive`) from a `Connection` header value.
        #[inline] pub fn push_connection_value(&mut self, val: &[u8]) {
            for tok in val.split(|&b| b == b',').map(trim_ows) {
                if tok.len() == 5 && tok.eq_ignore_ascii_case(b"close") { self.conn_close = true; }
                else if tok.len() == 10 && tok.eq_ignore_ascii_case(b"keep-alive") { self.conn_keep_alive = true; }
            }
        }
        /// Processes one header `(name, val)` for `Content-Length`, `Transfer-Encoding`, and `Connection`.
        #[inline(always)] pub fn push_header(&mut self, name: &[u8], val: &[u8], version: u8) -> R<()> {
            if is_content_length_14(name) || is_transfer_encoding_17(name) {
                self.state.header_pair(name, val, version);
                if let Some(e) = self.state.error() { return Err(map_sec_framing_err(e)); }
            } else if is_connection_10(name) {
                self.push_connection_value(val);
            }
            Ok(())
        }
        /// Returns `true` when the connection persists for HTTP minor `version` per RFC 9112 §9.3 (`llhttp` semantics).
        #[inline(always)] pub const fn persists(&self, version: u8) -> bool { !self.conn_close && (version >= 1 || self.conn_keep_alive) }
        /// Finalizes RFC 9112 framing and connection persistence after all headers have been accumulated.
        #[inline(always)] pub fn finish_with_keep_alive(self, version: u8, status: Option<u16>, default: Framing) -> R<(Framing, bool)> {
            let ka = self.persists(version);
            let (cl, ch) = self.state.finish_framing(version, status).map_err(map_sec_framing_err)?;
            let f = decide_framing(cl, ch, default)?;
            Ok((f, ka))
        }
        /// Finalizes RFC 9112 framing after all headers have been accumulated.
        #[inline(always)] pub fn finish(self, version: u8, status: Option<u16>, default: Framing) -> R<Framing> { self.finish_with_keep_alive(version, status, default).map(|(f, _)| f) }
    }

    #[inline] fn framing_and_keep_alive_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> {
        let mut acc = FramingAccum::new(status.is_some(), allow_te_list, max_body);
        for pair in pairs { let (name, val) = pair?; acc.push_header(name, val, version)?; }
        acc.finish_with_keep_alive(version, status, default)
    }

    #[inline] fn framing_and_keep_alive_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> {
        let span = |s: Span| (s.off as usize).checked_add(s.len as usize).and_then(|e| buf.get(s.off as usize..e)).ok_or(BE::Incomplete);
        framing_and_keep_alive_from_pairs(headers.iter().map(|h| Ok((span(h.name)?, span(h.value)?))), version, status, default, allow_te_list, max_body)
    }

    /// Shared RFC 9112 response framing + keep-alive wrapper validating status range, no-body status/method rules, and `CONNECT` 2xx framing.
    #[doc(hidden)] #[inline(always)] pub fn wrap_response_framing_ka<E: From<BE>>(code: u16, method: RequestMethod, max_body: u64, f: impl FnOnce(u64) -> Result<(Framing, bool), E>) -> Result<(Framing, bool), E> {
        bail_if!(!(100..=999).contains(&code), E::from(BE::FramingConflict));
        let no_body = response_has_no_body(code, method);
        let (res, ka) = f(if no_body { u64::MAX } else { max_body })?;
        bail_if!(((code < 200 || code == 204 || (matches!(method, RequestMethod::Connect) && code < 300)) && res != Framing::CloseDelimited) || (code == 304 && res == Framing::Chunked), E::from(BE::FramingConflict));
        let final_framing = if no_body { Framing::NoBody } else { res };
        Ok((final_framing, ka && !response_disables_keep_alive(code, method) && final_framing != Framing::CloseDelimited))
    }

    /// Shared RFC 9112 response framing wrapper validating status range, no-body status/method rules, and `CONNECT` 2xx framing.
    #[doc(hidden)] #[inline(always)] pub fn wrap_response_framing<E: From<BE>>(code: u16, method: RequestMethod, max_body: u64, f: impl FnOnce(u64) -> Result<Framing, E>) -> Result<Framing, E> {
        wrap_response_framing_ka(code, method, max_body, |lim| f(lim).map(|fr| (fr, true))).map(|(fr, _)| fr)
    }

    /// Determines HTTP request body framing from a raw buffer and `&[marbhttp_header_secure::Header]` slice.
    pub fn framing_from_request_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8) -> R<Framing> { framing_from_request_span_headers_with_config(buf, headers, version, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP request body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, and `cfg`.
    pub fn framing_from_request_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, Framing::NoBody, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }
    /// Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, and `method`.
    pub fn framing_from_response_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod) -> R<Framing> { framing_from_response_span_headers_with_config(buf, headers, version, code, method, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, `method`, and `cfg`.
    pub fn framing_from_response_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)).map(|(f, _)| f) }
    /// Determines HTTP body framing from header pairs (`(&[u8], &[u8])` or `(&str, &[u8])` iterators), HTTP minor `version`, and fallback `default`.
    pub fn framing_from_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: Framing) -> R<Framing> { framing_from_headers_with_config(headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP body framing from header pairs (`(&[u8], &[u8])` or `(&str, &[u8])` iterators), HTTP minor `version`, fallback `default`, and `cfg`.
    pub fn framing_from_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }
    /// Determines HTTP request body framing from header pairs and HTTP minor `version`.
    pub fn framing_from_request_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP request body framing from header pairs, HTTP minor `version`, and `cfg`.
    pub fn framing_from_request_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, cfg: &BodyConfig) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, cfg) }
    /// Determines HTTP response body framing from header pairs, `version`, status `code`, and `method`.
    pub fn framing_from_response_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RequestMethod) -> R<Framing> { framing_from_response_headers_with_config(headers, version, code, method, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP response body framing from header pairs, `version`, status `code`, `method`, and `cfg`.
    pub fn framing_from_response_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)).map(|(f, _)| f) }
    /// Determines HTTP body framing from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice.
    pub fn framing_from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing) -> R<Framing> { framing_from_span_headers_with_config(buf, headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    /// Determines HTTP body framing from a raw buffer, dynamic `&[marbhttp_header_secure::Header]` slice, and `cfg`.
    pub fn framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }

    /// Policy-generic buffered Content-Length decode: returns the first `cl` bytes without copying.
    #[inline(always)] pub fn decode_cl_with_policy<'a, P: BodyPolicy>(buf: &'a [u8], cl: u64, policy: &P) -> Result<&'a [u8], P::Error> {
        bail_if!(cl > policy.max_body(), P::Error::from(BE::BodyTooLarge));
        buf.get(..usize::try_from(cl).map_err(|_| P::Error::from(BE::BodyTooLarge))?).ok_or_else(|| P::Error::from(BE::Incomplete))
    }
    /// Policy-generic buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes.
    #[inline(always)] pub fn decode_chunked_with_policy<P: BodyPolicy, F: FnMut(&[u8])>(buf: &[u8], policy: &P, f: F) -> Result<usize, P::Error> {
        dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, |_| {}).map(|d| d.consumed))
    }
    /// Policy-generic buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
    #[inline(always)] pub fn decode_chunked_with_trailers_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8])>(buf: &'a [u8], policy: &P, f: F) -> Result<DecodedChunked<'a>, P::Error> {
        dispatch_chunked(buf, policy, f, |e| DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, |_| {}))
    }
    /// Policy-generic single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
    #[inline(always)] pub fn decode_chunked_with_trailer_cb_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], policy: &P, f: F, mut on_trailer: T) -> Result<usize, P::Error> {
        dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<true, P>(policy, b, pos, tot, &mut on_trailer).map(|d| d.consumed))
    }
    /// Policy-generic one-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`.
    #[inline(always)] pub fn decode_chunked_in_place_policy<P: BodyPolicy>(buf: &mut [u8], policy: &P) -> Result<InPlaceDecoded, P::Error> {
        let mut core = ChunkedPullCore::new();
        let step = if buf.len() < 102_400 { core.in_place_size_loop::<false, true, P>(buf, (0, 0), policy)? } else { core.in_place_size_loop_checked::<true, P>(buf, (0, 0), policy)? };
        match step { InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }), InPlaceStep::Incomplete { .. } => Err(P::Error::from(BE::Incomplete)) }
    }

    /// Zero-copy streaming / pull Content-Length decoder.
    #[derive(Clone, Debug)] pub struct ClDecoder<P = BodyConfig> { remaining: u64, total: u64, state: ClState, _policy: PhantomData<P> }
    impl<P: BodyPolicy> ClDecoder<P> {
        /// Creates a new Content-Length decoder for `cl` bytes under `config`.
        #[inline(always)] pub fn new(cl: u64, config: P) -> Result<Self, P::Error> { if cl > config.max_body() { Err(P::Error::from(BE::BodyTooLarge)) } else { Ok(Self { remaining: cl, total: 0, state: ClState::Active, _policy: PhantomData }) } }
        #[inline(always)] const fn errored_too_large() -> Self { Self { remaining: 0, total: 0, state: ClState::ErroredTooLarge, _policy: PhantomData } }
        #[inline(always)] fn latched_err(&self) -> Option<P::Error> {
            match self.state { ClState::Active => None, ClState::ErroredTooLarge => Some(P::Error::from(BE::BodyTooLarge)), ClState::ErroredIncomplete => Some(P::Error::from(BE::Incomplete)) }
        }
        /// Resets the decoder for a new `cl` byte length under `config`.
        #[inline(always)] pub fn reset(&mut self, cl: u64, config: P) -> Result<(), P::Error> {
            match Self::new(cl, config) { Ok(d) => { *self = d; Ok(()) } Err(e) => { *self = Self::errored_too_large(); Err(e) } }
        }
        /// Verifies that all expected Content-Length bytes were received before EOF.
        #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> {
            if let Some(e) = self.latched_err() { return Err(e); }
            if self.remaining == 0 { Ok(()) } else { self.state = ClState::ErroredIncomplete; Err(P::Error::from(BE::Incomplete)) }
        }
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            if let Some(e) = self.latched_err() { return Err(e); }
            let take = self.remaining.min(buf.len() as u64) as usize;
            if take == 0 { return Ok(if self.remaining == 0 { Step::End { trailers: &[], consumed: 0 } } else { Step::Incomplete { consumed: 0 } }); }
            (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
            Ok(Step::Data { data: &buf[..take], consumed: take })
        }
        /// Returns remaining unread body bytes.
        #[inline(always)] pub const fn remaining(&self) -> u64 { self.remaining }
        /// Returns total decoded payload bytes emitted so far.
        #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total }
        /// Returns total wire bytes consumed so far.
        #[inline(always)] pub const fn wire_read(&self) -> u64 { self.total }
        /// Returns `true` when all expected bytes have been decoded.
        #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, ClState::Active) && self.remaining == 0 }
        /// Returns exact remaining payload size bounds.
        #[inline(always)] pub const fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.remaining) }
    }

    /// Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`]).
    #[derive(Clone, Debug)] pub struct CloseDelimitedDecoder<P = BodyConfig> { max_body: u64, total: u64, state: CloseState, _policy: PhantomData<P> }
    impl<P: BodyPolicy> CloseDelimitedDecoder<P> {
        /// Creates a new close-delimited decoder under `config`.
        #[inline(always)] pub fn new(config: P) -> Self { Self { max_body: config.max_body(), total: 0, state: CloseState::Active, _policy: PhantomData } }
        /// Resets the decoder to its initial state while preserving `max_body`.
        #[inline(always)] pub fn reset(&mut self) { (self.total, self.state) = (0, CloseState::Active); }
        /// Marks the close-delimited body complete on connection EOF.
        #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { bail_if!(self.state == CloseState::Errored, P::Error::from(BE::BodyTooLarge)); self.state = CloseState::Done; Ok(()) }
        /// Advances decoding on `buf`, enforcing `max_body`.
        #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            match self.state {
                CloseState::Active => {
                    let len = buf.len() as u64;
                    if len <= self.max_body - self.total { self.total += len; Ok(if len == 0 { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } }) }
                    else { self.state = CloseState::Errored; Err(P::Error::from(BE::BodyTooLarge)) }
                }
                CloseState::Done => Ok(Step::End { trailers: &[], consumed: 0 }),
                CloseState::Errored => Err(P::Error::from(BE::BodyTooLarge)),
            }
        }
        /// Returns total decoded payload bytes emitted so far.
        #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total }
        /// Returns total wire bytes consumed so far.
        #[inline(always)] pub const fn wire_read(&self) -> u64 { self.total }
        /// Returns `true` after [`Self::finish_eof`] has been called.
        #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, CloseState::Done) }
        /// Returns remaining payload size bounds (`0..=max_body - total`, or `0..=0` once done).
        #[inline(always)] pub const fn size_hint(&self) -> SizeHint { if matches!(self.state, CloseState::Done) { SizeHint::with_exact(0) } else { SizeHint::new(0, Some(self.max_body.saturating_sub(self.total))) } }
    }

    #[inline(always)] const fn response_disables_keep_alive(code: u16, method: RequestMethod) -> bool { code == 101 || (matches!(method, RequestMethod::Connect) && code >= 200 && code < 300) }
    #[derive(Clone, Debug)] enum BodyDecoderInner<P> { NoBody, ContentLength(ClDecoder<P>), Chunked(ChunkedPullCore), CloseDelimited(CloseDelimitedDecoder<P>) }

    /// Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    #[derive(Clone, Debug)] pub struct BodyDecoder<P = BodyConfig> { config: P, inner: BodyDecoderInner<P>, no_keep_alive: bool }
    impl<P: BodyPolicy> BodyDecoder<P> {
        /// Creates a new unified body decoder for `framing` and `config`.
        #[inline(always)] pub fn new(framing: Framing, config: P) -> Result<Self, P::Error> {
            let inner = match framing { Framing::NoBody => BodyDecoderInner::NoBody, Framing::ContentLength(r) => BodyDecoderInner::ContentLength(ClDecoder::new(r, config)?), Framing::Chunked => BodyDecoderInner::Chunked(ChunkedPullCore::new()), Framing::CloseDelimited => BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(config)) };
            Ok(Self { config, inner, no_keep_alive: false })
        }
        /// Overrides whether head-level HTTP version / `Connection` signals allow keep-alive on this decoder.
        #[inline(always)] pub const fn with_keep_alive(mut self, keep_alive: bool) -> Self { (self.no_keep_alive = !keep_alive, self).1 }
        #[inline(never)] fn step_slow<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            match &mut self.inner { BodyDecoderInner::ContentLength(c) => c.step(buf), BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }), BodyDecoderInner::Chunked(c) => c.step_with(buf, &self.config), BodyDecoderInner::CloseDelimited(c) => c.step(buf) }
        }
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            if let BodyDecoderInner::Chunked(c) = &mut self.inner { if let Some(step) = c.step_fast_cached(buf, self.config.max_body()) { return Ok(step); } }
            self.step_slow(buf)
        }
        /// Advances decoding on `buf`, delivering complete chunked trailer lines incrementally to `on_trailer` with constant memory.
        #[inline(always)] pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> {
            match &mut self.inner { BodyDecoderInner::ContentLength(c) => c.step(buf), BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }), BodyDecoderInner::Chunked(c) => c.step_with_trailers(buf, &self.config, on_trailer), BodyDecoderInner::CloseDelimited(c) => c.step(buf) }
        }
        /// Verifies end-of-stream state on connection EOF (or completes a close-delimited body).
        #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> {
            match &mut self.inner {
                BodyDecoderInner::NoBody => Ok(()),
                BodyDecoderInner::CloseDelimited(c) => c.finish_eof(),
                BodyDecoderInner::ContentLength(c) => c.finish_eof(),
                BodyDecoderInner::Chunked(c) => c.finish_eof::<P>(),
            }
        }
        /// Returns `true` when the connection can safely be kept alive (reused) based on body state.
        #[inline(always)] pub fn can_keep_alive(&self) -> bool { !self.no_keep_alive && !self.is_errored() && !matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) && self.is_done() }
        /// Returns a copy of the decoder's configuration.
        #[inline(always)] pub const fn config(&self) -> P { self.config }
        /// Drains unread body bytes (and chunked trailers line-by-line in constant memory) from `buf` up to `max_wire_bytes` without allocating, returning [`DrainStep`].
        #[inline] pub fn drain(&mut self, buf: &[u8], max_wire_bytes: usize) -> Result<DrainStep, P::Error> {
            if self.is_errored() || matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) { return Ok(DrainStep::LimitExceeded { consumed: 0 }); }
            if self.is_done() { return Ok(DrainStep::Done { consumed: 0 }); }
            let (limit, mut pos) = (buf.len().min(max_wire_bytes), 0usize);
            loop {
                match self.step_with_trailers(&buf[pos..limit], |_| {})? {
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
            is_errored() -> bool => (false, |c| !matches!(c.state, ClState::Active), |c| c.is_errored(), |c| matches!(c.state, CloseState::Errored));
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
        /// Returns remaining decoded payload size bounds (`lower`..=`upper`).
        #[inline(always)] pub fn size_hint(&self) -> SizeHint {
            match &self.inner {
                BodyDecoderInner::NoBody => SizeHint::with_exact(0),
                BodyDecoderInner::ContentLength(c) => c.size_hint(),
                BodyDecoderInner::Chunked(c) => c.size_hint(self.config.max_body()),
                BodyDecoderInner::CloseDelimited(c) => c.size_hint(),
            }
        }
        /// Reinitializes the decoder for a new `framing` mode while preserving configuration (fails closed on error).
        #[inline(always)] pub fn reset(&mut self, framing: Framing) -> Result<(), P::Error> { self.reset_with_keep_alive(framing, true) }
        /// Reinitializes the decoder for a new `framing` mode and explicit head-level `keep_alive` flag while preserving configuration.
        #[inline(always)] pub fn reset_with_keep_alive(&mut self, framing: Framing, keep_alive: bool) -> Result<(), P::Error> {
            self.no_keep_alive = !keep_alive;
            self.inner = match framing {
                Framing::NoBody => BodyDecoderInner::NoBody,
                Framing::ContentLength(r) => match ClDecoder::new(r, self.config) {
                    Ok(c) => BodyDecoderInner::ContentLength(c),
                    Err(e) => { self.inner = BodyDecoderInner::ContentLength(ClDecoder::errored_too_large()); return Err(e); }
                },
                Framing::Chunked => { if let BodyDecoderInner::Chunked(core) = &mut self.inner { core.reset(); return Ok(()); } BodyDecoderInner::Chunked(ChunkedPullCore::new()) }
                Framing::CloseDelimited => BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(self.config)),
            };
            Ok(())
        }
        /// Constructs a [`BodyDecoder`] from a validated [`SecureOutcome`] with authoritative RFC 9112 keep-alive tracking.
        #[inline(always)] pub fn from_secure_outcome(o: &SecureOutcome, cfg: P) -> Result<Self, P::Error> {
            Ok(Self::new(decide_framing(o.content_length, o.is_chunked, Framing::NoBody)?, cfg)?.with_keep_alive(o.should_keep_alive()))
        }
        /// Constructs a [`BodyDecoder`] from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`] with authoritative RFC 9112 keep-alive tracking.
        #[inline(always)] pub fn from_secure_response_outcome(o: &SecureResponseOutcome, m: RequestMethod, cfg: P) -> Result<Self, P::Error> {
            Ok(Self::new(decide_response_framing(o.content_length, o.is_chunked, o.code, m)?, cfg)?.with_keep_alive(o.should_keep_alive_for_method(m)))
        }
        /// Constructs a [`BodyDecoder`] from request headers (`(&[u8], &[u8])` or `(&str, &[u8])` pairs) under `cfg` with authoritative RFC 9112 keep-alive tracking.
        #[inline(always)] pub fn from_request_headers<'a, I: IntoIterator>(headers: I, version: u8, cfg: P) -> Result<Self, P::Error> where I::Item: IntoHeaderPair<'a> {
            let (f, ka) = cfg.framing_and_keep_alive_from_request_headers(headers, version)?;
            Ok(Self::new(f, cfg)?.with_keep_alive(ka))
        }
        /// Constructs a [`BodyDecoder`] from response headers, `version`, status `code`, and `method` under `cfg` with authoritative RFC 9112 keep-alive tracking.
        #[inline(always)] pub fn from_response_headers<'a, I: IntoIterator>(headers: I, version: u8, code: u16, method: RequestMethod, cfg: P) -> Result<Self, P::Error> where I::Item: IntoHeaderPair<'a> {
            let (f, ka) = cfg.framing_and_keep_alive_from_response_headers(headers, version, code, method)?;
            Ok(Self::new(f, cfg)?.with_keep_alive(ka))
        }
    }
    impl BodyDecoder<BodyConfig> {
        /// Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive tracking.
        pub fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> {
            let (f, ka) = framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body)?;
            Ok(Self::new(f, cfg)?.with_keep_alive(ka))
        }
        /// Constructs a [`BodyDecoder`] from a raw buffer and request `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive tracking.
        pub fn from_request_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, cfg: BodyConfig) -> R<Self> { Self::from_span_headers(buf, headers, version, Framing::NoBody, cfg) }
        /// Constructs a [`BodyDecoder`] from a raw buffer, response `&[marbhttp_header_secure::Header]` slice, `version`, status `code`, and `method`.
        pub fn from_response_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod, cfg: BodyConfig) -> R<Self> {
            let (f, ka) = wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim))?;
            Ok(Self::new(f, cfg)?.with_keep_alive(ka))
        }
    }

    #[doc(hidden)] #[inline(always)] pub fn decide_framing<E: From<BE>>(cl: Option<u64>, ch: bool, default: Framing) -> Result<Framing, E> {
        match (ch, cl) { (true, Some(_)) => Err(E::from(BE::FramingConflict)), (true, None) => Ok(Framing::Chunked), (false, c) => Ok(c.map_or(default, Framing::ContentLength)) }
    }
    #[doc(hidden)] #[inline] pub fn decide_response_framing<E: From<BE>>(cl: Option<u64>, ch: bool, st: u16, m: RequestMethod) -> Result<Framing, E> {
        bail_if!(!(100..=999).contains(&st), E::from(BE::FramingConflict));
        let f = decide_framing(cl, ch, Framing::CloseDelimited)?;
        bail_if!(((st < 200 || st == 204 || (matches!(m, RequestMethod::Connect) && st < 300)) && (cl.is_some() || ch)) || (st == 304 && ch), E::from(BE::FramingConflict));
        Ok(if response_has_no_body(st, m) { Framing::NoBody } else { f })
    }
}
