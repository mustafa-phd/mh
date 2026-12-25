//! marbhttp-body: zero-copy, pure-safe, zero-external-dependency, `no_std`-capable HTTP/1.1 body decoder and encoder
//! backed only by `marbhttp-header-secure`. Secure policy checks live exclusively in `marbhttp-body-secure`.
//!
//! ```
//! use marbhttp_body::{BodyConfig, BodyDecoder, ChunkedEncoder, Framing, RequestMethod, SliceSink, Step, Trailer, TrailerIter, decode_chunked_in_place, framing_from_response_headers};
//! let mut out = [0u8; 64];
//! let mut sink = SliceSink::new(&mut out);
//! let mut enc = ChunkedEncoder::new();
//! enc.write_chunk(b"hello", &mut sink).unwrap();
//! enc.finish_with_trailers([(b"X-Check".as_slice(), b"ok".as_slice())], &mut sink).unwrap();
//! let mut buf = sink.as_slice().to_vec();
//! let cfg = BodyConfig::new().with_max_body(1024);
//! let ip = decode_chunked_in_place(&mut buf, &cfg).unwrap();
//! assert_eq!((ip.body(&buf), TrailerIter::new(ip.trailers(&buf), cfg).next()), (b"hello".as_slice(), Some(Ok(Trailer { name: b"X-Check", value: b"ok" }))));
//! let mut dec = BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap();
//! assert_eq!((dec.step(b"hello"), dec.can_keep_alive()), (Ok(Step::Data { data: b"hello", consumed: 5 }), true));
//! assert_eq!(framing_from_response_headers([("Content-Length", b"5".as_slice())], 1, 200, RequestMethod::Head), Ok(Framing::NoBody));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

use core::marker::PhantomData;

use marbhttp_header_secure::_swar::word_has_mask;
use marbhttp_header_secure::{
    bail_if, classify_known_header, compact_items, doc_struct, doc_struct_enum, trim_ows, FramingState, Header as SpanHeader, KnownHeader, SecureConfig, SecureError, SecureOutcome, SecureResponseOutcome, Span, HEX_LUT,
    TE_TOKEN_CHARS,
};

pub use crate::encode::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyEncoder, ChunkedEncoder,
    ClEncoder, EncodeError, EncodePolicy, ResumableTrailerEncoder, VectoredChunk, VectoredTrailer,
};
pub use crate::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter, FormStep};
#[cfg(feature = "std")]
pub use crate::io::{BodyReader, BodyWriter};
pub use crate::multipart::{
    byteranges_wire_len, decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, validate_boundary, ContentDisposition, FieldRule, FormPartSpec, MultipartConfig,
    MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules, MultipartStep,
};
pub use crate::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep};
pub use marbhttp_header_secure::{ByteSink, RequestMethod, ResponseFraming as Framing, SinkOverflow, SliceSink};

compact_items! {
    #[doc(hidden)] #[macro_export] macro_rules! define_body_error {
        ($(#[$em:meta])* $name:ident { $($v:ident => $msg:literal),* $(,)? }) => {
            $(#[$em])* #[repr(u8)] #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $name { $(#[doc = $msg] $v),* }
            impl $name {
                #[doc(hidden)] #[inline(always)] pub const fn _to_u8(self) -> u8 { self as u8 }
                #[doc(hidden)] #[inline(always)] pub const fn _from_u8(v: u8) -> Option<Self> { const T: &[$name] = &[$($name::$v),*]; if (v as usize) < T.len() { Some(T[v as usize]) } else { None } }
            }
            impl core::fmt::Display for $name { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { $(Self::$v => $msg),* }) } }
            impl core::error::Error for $name {} }; }
    #[doc(hidden)] #[macro_export] macro_rules! define_config_builders {
        ($(#[$sm:meta])* $name:ident { $($f:ident : $t:ty = $d:expr => $w:ident : $doc:literal),* $(,)? }) => {
            $(#[$sm])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name { $(#[doc = $doc] pub $f: $t),* }
            impl $name {
                #[doc = "Creates a new configuration with secure defaults."] #[inline(always)] pub const fn new() -> Self { Self { $($f: $d),* } }
                $(#[doc = $doc] #[inline(always)] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })* }
            impl Default for $name { #[inline(always)] fn default() -> Self { Self::new() } } }; }
}

compact_items! {
    #[doc(hidden)] #[macro_export] macro_rules! impl_body_policy {
        ($cfg:ty, $err:ty, |$base_s:ident| $base:expr, |$s1:ident, $b:ident, $p:ident, $nc:ident| $trl:expr, |$s4:ident, $nm:ident| $fast_ok:expr, |$s2:ident, $h1:ident, $v1:ident| $req:expr, |$s3:ident, $h2:ident, $v2:ident, $code:ident, $m:ident| $resp:expr, ctl: $ctl:expr) => {
            impl $crate::BodyPolicy for $cfg {
                type Error = $err;
                #[inline(always)] fn max_body(&self) -> u64 { let $base_s = self; $base.max_body }
                #[inline(always)] fn limits(&self) -> (u64, usize, bool) { let $base_s = self; let c = $base; (c.max_body, c.max_extension, c.strict_crlf) }
                #[inline(always)] fn total_budgets(&self) -> (usize, usize) { let $base_s = self; let c = $base; (c.max_total_ext_bytes, c.max_total_trailer_bytes) }
                #[inline(always)] fn encode_error(err: &$err) -> u8 { err._to_u8() }
                #[inline(always)] fn decode_error(code: u8) -> $err { <$err>::_from_u8(code).unwrap_or_else(|| <$err>::from($crate::BodyError::FramingConflict)) }
                #[inline(always)] fn trailer_limits(&self) -> (usize, usize) { let $base_s = self; let c = $base; (c.max_trailers, c.max_trailer_line) }
                #[inline(always)] fn trailer_line(&self, $b: &[u8], $p: usize, $nc: usize) -> Result<Option<(usize, usize, usize)>, $err> { let $s1 = self; $trl }
                #[inline(always)] fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize) -> $crate::FastTrailerScan { let $base_s = self; let c = $base; $crate::scan_trailers_fast_with::<false, { $ctl }, _, _>(buf, (pos, cnt, lim, rem_bytes), c.strict_crlf, (c.max_trailers, c.max_trailer_line), |$nm| { let $s4 = self; $fast_ok }, |_| {}) }
                #[inline(always)] fn scan_trailers_fast_cb<'b, F: FnMut($crate::Trailer<'b>)>(&self, buf: &'b [u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize, on_trl: F) -> $crate::FastTrailerScan { let $base_s = self; let c = $base; $crate::scan_trailers_fast_with::<true, { $ctl }, _, _>(buf, (pos, cnt, lim, rem_bytes), c.strict_crlf, (c.max_trailers, c.max_trailer_line), |$nm| { let $s4 = self; $fast_ok }, on_trl) }
                #[inline(always)] fn scan_standalone_trailers_cb<'b, F: FnMut($crate::Trailer<'b>)>(&self, raw: &'b [u8], on_trl: F) -> (usize, usize) { let $base_s = self; let c = $base; $crate::scan_standalone_trailers_fast::<true, { $ctl }, _, _>(raw, c.strict_crlf, (c.max_trailers, c.max_trailer_line, c.max_total_trailer_bytes), |$nm| { let $s4 = self; $fast_ok }, on_trl) }
                #[inline] fn framing_keep_alive_and_expect_from_request_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, $h1: I, $v1: u8) -> Result<($crate::Framing, bool, bool), $err> { let $s2 = self; $req }
                #[inline] fn framing_and_keep_alive_from_request_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, headers: I, version: u8) -> Result<($crate::Framing, bool), $err> { self.framing_keep_alive_and_expect_from_request_headers(headers, version).map(|(f, ka, _)| (f, ka)) }
                #[inline] fn framing_and_keep_alive_from_response_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, $h2: I, $v2: u8, $code: u16, $m: $crate::RequestMethod) -> Result<($crate::Framing, bool), $err> { let $s3 = self; $resp }
            } }; }
    #[doc(hidden)] #[macro_export] macro_rules! define_decode_wrappers {
        ($cfg:ty, $err:ty, $cl:ident, $ch:ident, $cht:ident, $chcb:ident, $chip:ident) => {
            #[doc = "Buffered Content-Length decode returning the first `cl` bytes without copying."] #[inline(always)] pub fn $cl<'a>(buf: &'a [u8], cl: u64, c: &$cfg) -> Result<&'a [u8], $err> { $crate::decode_cl_with_policy(buf, cl, c) }
            #[doc = "Buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes."] #[inline(always)] pub fn $ch<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> Result<usize, $err> { $crate::decode_chunked_with_policy(buf, c, f) }
            #[doc = "Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice."] #[inline(always)] pub fn $cht<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> Result<$crate::DecodedChunked<'a>, $err> { $crate::decode_chunked_with_trailers_policy(buf, c, f) }
            #[doc = "Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`]."] #[inline(always)] pub fn $chcb<'a, F: FnMut(&'a [u8]), T: FnMut($crate::Trailer<'a>)>(buf: &'a [u8], c: &$cfg, f: F, on_trailer: T) -> Result<usize, $err> { $crate::decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer) }
            #[doc = "One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`."] #[inline(always)] pub fn $chip(buf: &mut [u8], c: &$cfg) -> Result<$crate::InPlaceDecoded, $err> { $crate::decode_chunked_in_place_policy(buf, c) }
        }; }
}

pub mod form;
#[cfg(feature = "std")]
pub mod io;
pub mod multipart;
pub mod sse;

/// Zero-copy, `no_std`, safe outbound HTTP/1.1 body encoders targeting any [`ByteSink`].
pub mod encode {
    use marbhttp_header_secure::{bail_if, binary_http::write_atomic, compact_items, value_control_free, ByteSink, SinkOverflow, SliceSink};

    use crate::{response_has_no_body, Framing, RequestMethod, SizeHint};

    compact_items! {
        define_body_error!(#[doc = "Errors returned by outbound HTTP/1.1 body encoders."] EncodeError { SinkOverflow => "destination byte sink overflow", AlreadyFinished => "body encoder already finished", LengthOverflow => "body exceeds declared Content-Length", IncompleteBody => "body shorter than declared Content-Length", InvalidTrailerName => "invalid HTTP trailer header name", InvalidTrailerValue => "invalid HTTP trailer header value", ForbiddenTrailer => "forbidden HTTP trailer header", InvalidFraming => "invalid outbound HTTP body framing" });
        type EE = EncodeError;
        macro_rules! impl_encoder_policy { () => {
            #[doc = "Returns a copy of the encoder's policy."] #[inline(always)] pub const fn policy(&self) -> P { self.policy }
            #[doc = "Replaces the encoder's policy and returns `self`."] #[inline(always)] pub const fn set_policy(mut self, policy: P) -> Self { (self.policy = policy, self).1 }
            #[doc = "Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes."] #[inline] pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EE> { self.frame_inner(payload, false) }
            #[doc = "Frames the final `payload` coalesced with `0\\r\\n\\r\\n` (when chunked), marking the encoder finished."] #[inline] pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EE> { self.frame_inner(payload, true) }
            #[doc = "Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished."] #[inline] pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EE> { let p = self.policy; self.finish_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| p.check_trailer(n, tb, name, val, has_us)) }
        }; }
        impl From<SinkOverflow> for EE { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }
        const HEX_LOWER: &[u8; 16] = b"0123456789abcdef"; const SUFFIX_NONE: u8 = 0; const SUFFIX_CRLF: u8 = 1; const SUFFIX_FINAL_CHUNK: u8 = 2; const SUFFIX_EMPTY_FINAL: u8 = 3;
        #[inline(always)] const fn format_chunk_header(mut n: usize) -> ([u8; 18], u8) { let (mut hdr, mut pos) = ([0u8; 18], 16usize); if n == 0 { return (hdr, 18); } while n != 0 { pos -= 1; hdr[pos] = HEX_LOWER[n & 0xF]; n >>= 4; } (hdr[16], hdr[17]) = (b'\r', b'\n'); (hdr, pos as u8) }
        #[inline(always)] fn validate_outbound_trailer(count: usize, total_bytes: &mut usize, name: &[u8], value: &[u8], check: &mut impl FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE>) -> Result<usize, EE> {
            let has_us = crate::validate_token_name(name).ok_or(EE::InvalidTrailerName)?; bail_if!(!value_control_free(value), EE::InvalidTrailerValue);
            let line_len = name.len().checked_add(value.len()).and_then(|n| n.checked_add(4)).ok_or(EE::SinkOverflow)?;
            *total_bytes = total_bytes.checked_add(line_len).ok_or(EE::SinkOverflow)?; check(count, *total_bytes, name, value, has_us)?; Ok(line_len) }
        #[doc = "Returns the exact wire byte length of a single chunk frame for `payload_len` bytes (`0` when empty)."] #[inline(always)] pub const fn chunk_encoded_len(payload_len: usize) -> usize { if payload_len == 0 { 0 } else { ((usize::BITS - payload_len.leading_zeros()).div_ceil(4) as usize).saturating_add(4).saturating_add(payload_len) } }
        #[doc = "Stack-allocated, zero-copy HTTP/1.1 vectored body frame (`prefix` + `payload` + `suffix`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct VectoredChunk<'a> { hdr: [u8; 18], hdr_start: u8, suffix_kind: u8, payload: &'a [u8] }
        impl<'a> VectoredChunk<'a> {
            #[inline(always)] const fn build(payload: &'a [u8], empty_suf: u8, non_empty_suf: u8) -> Self { let (hdr, hdr_start) = format_chunk_header(payload.len()); Self { hdr, hdr_start, suffix_kind: if payload.is_empty() { empty_suf } else { non_empty_suf }, payload } }
            #[doc = "Frames `payload` into stack-formatted prefix + borrowed payload + CRLF suffix slices."] #[inline(always)] pub const fn new(payload: &'a [u8]) -> Self { Self::build(payload, SUFFIX_NONE, SUFFIX_CRLF) }
            #[doc = "Frames the final `payload` coalesced with the terminating `0\\r\\n\\r\\n` chunk."] #[inline(always)] pub const fn new_final(payload: &'a [u8]) -> Self { Self::build(payload, SUFFIX_EMPTY_FINAL, SUFFIX_FINAL_CHUNK) }
            #[inline(always)] pub(crate) const fn raw(payload: &'a [u8]) -> Self { Self { hdr: [0u8; 18], hdr_start: 18, suffix_kind: SUFFIX_NONE, payload } }
            #[doc = "Returns the borrowed payload slice without copying."] #[inline(always)] pub const fn payload(&self) -> &'a [u8] { self.payload }
            #[doc = "Returns the trailing frame suffix slice respecting any prior [`Self::advance`]."] #[inline(always)] pub const fn suffix(&self) -> &'static [u8] { let raw: &'static [u8] = match self.suffix_kind & 0x03 { SUFFIX_CRLF => b"\r\n", SUFFIX_FINAL_CHUNK => b"\r\n0\r\n\r\n", SUFFIX_EMPTY_FINAL => b"0\r\n\r\n", _ => b"" }; let off = (self.suffix_kind >> 2) as usize; if off >= raw.len() { b"" } else { raw.split_at(off).1 } }
            #[doc = "Returns `true` if this frame includes the terminating `0\\r\\n\\r\\n` chunk."] #[inline(always)] pub const fn is_final(&self) -> bool { (self.suffix_kind & 0x03) >= SUFFIX_FINAL_CHUNK }
            #[doc = "Returns `true` if this frame emits zero wire bytes."] #[inline(always)] pub const fn is_empty(&self) -> bool { self.wire_len() == 0 }
            #[doc = "Returns the total framed wire length in bytes (`0` when empty)."] #[inline(always)] pub const fn wire_len(&self) -> usize { (18 - self.hdr_start as usize).saturating_add(self.payload.len()).saturating_add(self.suffix().len()) }
            #[doc = "Advances this frame's cursor by `n` written bytes in O(1) across short `write_vectored` calls."] #[inline(always)] pub const fn advance(&mut self, mut n: usize) { let p = 18 - self.hdr_start as usize; let tp = if n < p { n } else { p }; (self.hdr_start, n) = (self.hdr_start + tp as u8, n - tp); if n > 0 { let b = self.payload.len(); let tb = if n < b { n } else { b }; (self.payload, n) = (self.payload.split_at(tb).1, n - tb); }
                if n > 0 { let s = self.suffix().len(); self.suffix_kind += (if n < s { n } else { s } as u8) << 2; } }
            #[doc = "Returns the stack-formatted `<hex-len>\\r\\n` prefix slice (empty for raw or empty frames)."] #[inline(always)] pub fn prefix(&self) -> &[u8] { &self.hdr[self.hdr_start as usize..] }
            #[doc = "Returns `[prefix, payload, suffix]` slices for zero-copy vectored writes."] #[inline(always)] pub fn slices(&self) -> [&[u8]; 3] { [self.prefix(), self.payload, self.suffix()] }
            #[doc = "Writes the entire remaining framed chunk into `dst`, returning `Some(wire_len)` or `None` if `dst` is too small."] #[inline] pub fn write_into(&self, dst: &mut [u8]) -> Option<usize> { let total = self.wire_len(); if dst.len() < total { return None; } let (pre, pay, suf) = (self.prefix(), self.payload, self.suffix()); let p = pre.len(); dst[..p].copy_from_slice(pre); dst[p..p + pay.len()].copy_from_slice(pay); dst[p + pay.len()..total].copy_from_slice(suf); Some(total) }
            #[doc = "Returns `[IoSlice; 3]` ready for `std::io::Write::write_vectored`."] #[cfg(feature = "std")] #[inline(always)] pub fn io_slices(&self) -> [std::io::IoSlice<'_>; 3] { self.slices().map(std::io::IoSlice::new) }
        }
        #[doc = "Creates a zero-copy [`VectoredChunk`] frame for `payload`."] #[inline(always)] pub const fn frame_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> { VectoredChunk::new(payload) }
        #[doc = "Creates a zero-copy [`VectoredChunk`] coalescing `payload` with `0\\r\\n\\r\\n`."] #[inline(always)] pub const fn frame_final_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> { VectoredChunk::new_final(payload) }
        #[doc = "Derives RFC 9112 outbound response [`Framing`] from `version`, `status`, `method`, and optional `content_length`."] #[inline(always)] pub const fn outbound_response_framing(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Framing, EE> { bail_if!(version > 1 || status < 100 || status > 999 || ((status < 200 || status == 204 || (matches!(method, RequestMethod::Connect) && status < 300)) && content_length.is_some()), EE::InvalidFraming); Ok(if response_has_no_body(status, method) { Framing::NoBody } else if let Some(n) = content_length { Framing::ContentLength(n) } else if version == 1 { Framing::Chunked } else { Framing::CloseDelimited }) }
        #[doc = "Derives RFC 9112 outbound request [`Framing`] from `version`, optional `content_length`, and `chunked` flag."] #[inline(always)] pub const fn outbound_request_framing(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Framing, EE> { bail_if!(version > 1 || (chunked && (version == 0 || content_length.is_some())), EE::InvalidFraming); Ok(if chunked { Framing::Chunked } else if let Some(n) = content_length { Framing::ContentLength(n) } else { Framing::NoBody }) }
        #[doc = "Writes a single HTTP/1.1 chunk (`<hex-len>\\r\\n<data>\\r\\n`) into `out` (`Ok(0)` when empty)."] #[inline] pub fn encode_chunk<S: ByteSink + ?Sized>(data: &[u8], out: &mut S) -> Result<usize, EE> {
            let len = data.len(); if len == 0 { return Ok(0); } let (hdr, pos) = format_chunk_header(len); let hs = &hdr[pos as usize..]; let total = hs.len().checked_add(len).and_then(|n| n.checked_add(2)).ok_or(EE::SinkOverflow)?;
            if let Some(dst) = out.try_claim_slice(total) { dst[..hs.len()].copy_from_slice(hs); dst[hs.len()..hs.len() + len].copy_from_slice(data); (dst[total - 2], dst[total - 1]) = (b'\r', b'\n'); return Ok(total); }
            write_atomic(out, |out| { out.reserve(total); for s in [hs, data, b"\r\n"] { out.try_extend_from_slice(s)?; } Ok(()) }) }
        #[doc = "Writes the terminating empty chunk (`0\\r\\n\\r\\n`) with no trailers into `out`."] #[inline] pub fn encode_chunk_end<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, EE> { out.try_extend_from_slice(b"0\r\n\r\n")?; Ok(5) }
        #[doc(hidden)] #[inline] pub fn encode_chunk_end_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F) -> Result<usize, EE> {
            let mut iter = trailers.into_iter(); let Some(first) = iter.next() else { return encode_chunk_end(out) }; write_atomic(out, |out| {
                out.reserve(32); out.try_extend_from_slice(b"0\r\n")?; let mut total_bytes = 0usize;
                for (i, (name, value)) in core::iter::once(first).chain(iter).enumerate() {
                    let line_len = validate_outbound_trailer(i + 1, &mut total_bytes, name, value, &mut check)?;
                    if let Some(dst) = out.try_claim_slice(line_len) { let nl = name.len(); dst[..nl].copy_from_slice(name); dst[nl + 2..nl + 2 + value.len()].copy_from_slice(value); (dst[nl], dst[nl + 1], dst[line_len - 2], dst[line_len - 1]) = (b':', b' ', b'\r', b'\n'); }
                    else { out.reserve(line_len.saturating_add(2)); for s in [name, b": ".as_slice(), value, b"\r\n".as_slice()] { out.try_extend_from_slice(s)?; } }
                } out.try_extend_from_slice(b"\r\n")?; Ok(()) }) }
        #[doc = "Writes the terminating chunk (`0\\r\\n`), validated RFC 9110 trailer lines, and final `\\r\\n` into `out`."] #[inline] pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EE> { encode_chunk_end_with_trailers_checked(trailers, out, |_, _, _, _, _| Ok(())) }
        #[doc = "Zero-copy, stack-allocated vectored HTTP/1.1 trailer frame (`[prefix, name, sep, value, suffix]`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct VectoredTrailer<'a> { parts: [&'a [u8]; 5] }
        impl<'a> VectoredTrailer<'a> {
            #[inline(always)] const fn empty() -> Self { Self { parts: [b""; 5] } }
            #[inline(always)] const fn literal(lit: &'static [u8]) -> Self { Self { parts: [lit, b"", b"", b"", b""] } }
            #[inline(always)] const fn line(prefix: &'static [u8], name: &'a [u8], value: &'a [u8], suffix: &'static [u8]) -> Self { Self { parts: [prefix, name, b": ", value, suffix] } }
            #[doc = "Returns the 5 borrowed byte slices (`[prefix, name, sep, value, suffix]`)."] #[inline(always)] pub const fn slices(&self) -> [&'a [u8]; 5] { self.parts }
            #[doc = "Returns `[IoSlice; 5]` ready for `std::io::Write::write_vectored`."] #[cfg(feature = "std")] #[inline(always)] pub fn io_slices(&self) -> [std::io::IoSlice<'a>; 5] { self.parts.map(std::io::IoSlice::new) }
            #[doc = "Returns remaining unconsumed wire byte length in this frame."] #[inline(always)] pub const fn wire_len(&self) -> usize { self.parts[0].len() + self.parts[1].len() + self.parts[2].len() + self.parts[3].len() + self.parts[4].len() }
            #[doc = "Returns `true` when all bytes in this frame have been consumed."] #[inline(always)] pub const fn is_empty(&self) -> bool { self.wire_len() == 0 }
            #[doc = "Advances this frame's cursor by `n` written bytes in O(1) across short writes."] #[inline(always)] pub const fn advance(&mut self, mut n: usize) { let mut i = 0; while i < 5 && n > 0 { let len = self.parts[i].len(); (self.parts[i], n) = if n >= len { (b"".as_slice(), n - len) } else { (self.parts[i].split_at(n).1, 0) }; i += 1; } }
            #[doc = "Writes as many remaining bytes as fit into `dst`, advancing the cursor, and returns bytes written."] #[inline] pub fn write_to(&mut self, dst: &mut [u8]) -> usize { self.write_partial(&mut SliceSink::new(dst)) }
            #[doc = "Writes as many remaining bytes as fit into `out` without failing on small sinks, advancing the cursor."] #[inline] pub fn write_partial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> usize { let mut written = 0usize; for p in &mut self.parts { if p.is_empty() { continue; } else if out.try_extend_from_slice(p).is_ok() { (written, *p) = (written + p.len(), b""); continue; } let mut pushed = 0usize; while pushed < p.len() && out.try_push(p[pushed]).is_ok() { pushed += 1; } *p = &p[pushed..]; return written + pushed; } written } }
        const RT_FINISHED: u8 = 1; const RT_VALIDATED: u8 = 2;
        #[doc = "Resumable, zero-allocation outbound chunked trailer encoder for fixed/small-buffer sinks and vectored I/O."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ResumableTrailerEncoder<'a, P = ()> { trailers: &'a [(&'a [u8], &'a [u8])], index: usize, wire_written: u64, current: VectoredTrailer<'a>, flags: u8, policy: P }
        impl<'a> ResumableTrailerEncoder<'a, ()> { #[doc = "Creates a new resumable outbound trailer encoder over `trailers` with default syntax validation."] #[inline(always)] pub const fn new(trailers: &'a [(&'a [u8], &'a [u8])]) -> Self { Self::with_policy(trailers, ()) } }
        impl<'a, P: EncodePolicy> ResumableTrailerEncoder<'a, P> {
            #[doc = "Creates a new resumable outbound trailer encoder over `trailers` enforcing `policy`."] #[inline(always)] pub const fn with_policy(trailers: &'a [(&'a [u8], &'a [u8])], policy: P) -> Self { Self { trailers, index: 0, wire_written: 0, current: VectoredTrailer::empty(), flags: 0, policy } }
            #[doc = "Returns `true` once the terminating `0\\r\\n...\\r\\n` trailer block has been fully emitted."] #[inline(always)] pub const fn is_finished(&self) -> bool { (self.flags & RT_FINISHED) != 0 }
            #[doc = "Returns total wire bytes written so far by [`Self::step`] / [`Self::write_to`]."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
            #[inline] fn validate_all(&mut self) -> Result<(), EE> { let (mut tb, p) = (0usize, self.policy); for (i, &(n, v)) in self.trailers.iter().enumerate() { validate_outbound_trailer(i + 1, &mut tb, n, v, &mut |c, t, nm, vl, us| p.check_trailer(c, t, nm, vl, us))?; } self.flags |= RT_VALIDATED; Ok(()) }
            #[inline] fn load_next(&mut self) -> Result<bool, EE> { if !self.current.is_empty() { return Ok(true); } else if self.is_finished() { return Ok(false); } else if (self.flags & RT_VALIDATED) == 0 { self.validate_all()?; }
                if self.trailers.is_empty() { (self.current, self.index) = (VectoredTrailer::literal(b"0\r\n\r\n"), 1); return Ok(true); } else if self.index >= self.trailers.len() { self.flags |= RT_FINISHED; return Ok(false); } let ((n, v), pre, suf) = (self.trailers[self.index], if self.index == 0 { b"0\r\n".as_slice() } else { b"".as_slice() }, if self.index + 1 == self.trailers.len() { b"\r\n\r\n".as_slice() } else { b"\r\n".as_slice() }); (self.index, self.current) = (self.index + 1, VectoredTrailer::line(pre, n, v, suf)); Ok(true) }
            #[doc = "Returns the next validated [`VectoredTrailer`] frame, or `Ok(None)` when finished."] #[inline] pub fn next_vectored(&mut self) -> Result<Option<VectoredTrailer<'a>>, EE> { if !self.load_next()? { return Ok(None); } let f = self.current; (self.current, self.wire_written) = (VectoredTrailer::empty(), self.wire_written.saturating_add(f.wire_len() as u64)); if self.index >= self.trailers.len() { self.flags |= RT_FINISHED; } Ok(Some(f)) }
            #[doc = "Streams validated trailer bytes incrementally into `out` without failing on small sinks."] #[inline] pub fn step<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> { let mut total = 0usize; while self.load_next()? { let n = self.current.write_partial(out); (total, self.wire_written) = (total + n, self.wire_written.saturating_add(n as u64)); if !self.current.is_empty() { return Ok(total); } else if self.index >= self.trailers.len() { self.flags |= RT_FINISHED; return Ok(total); } } Ok(total) }
            #[doc = "Streams validated trailer bytes incrementally into `dst`, returning bytes written."] #[inline] pub fn write_to(&mut self, dst: &mut [u8]) -> Result<usize, EE> { self.step(&mut SliceSink::new(dst)) } }
        #[doc(hidden)] pub trait EncodePolicy: Copy { #[doc = "Validates one outbound trailer `(count, total_bytes, name, value, has_underscore)` after syntax checks."] fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EE>; }
        impl EncodePolicy for () { #[inline(always)] fn check_trailer(&self, _: usize, _: usize, _: &[u8], _: &[u8], _: bool) -> Result<(), EE> { Ok(()) } }
        #[doc = "Stateful, zero-allocation HTTP/1.1 chunked transfer-encoding writer parameterized by [`EncodePolicy`]."] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ChunkedEncoder<P = ()> { payload_written: u64, wire_written: u64, finished: bool, policy: P }
        impl ChunkedEncoder<()> { #[doc = "Creates a new chunked encoder."] #[inline(always)] pub const fn new() -> Self { Self::with_policy(()) } }
        impl<P: EncodePolicy> ChunkedEncoder<P> {
            #[doc = "Creates a new chunked encoder with the given trailer [`EncodePolicy`]."] #[inline(always)] pub const fn with_policy(policy: P) -> Self { Self { payload_written: 0, wire_written: 0, finished: false, policy } }
            impl_encoder_policy!();
            #[doc = "Resets the encoder for reuse on a new message while preserving policy."] #[inline(always)] pub fn reset(&mut self) { (self.payload_written, self.wire_written, self.finished) = (0, 0, false); }
            #[doc = "Writes the terminating `0\\r\\n\\r\\n` frame into `out`, marking the encoder finished."] #[inline(always)] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> { if self.finished { Err(EE::AlreadyFinished) } else { self.commit_finish(encode_chunk_end(out)) } }
            #[doc(hidden)] #[inline(always)] pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EE> { if self.finished { Err(EE::AlreadyFinished) } else { self.commit_finish(encode_chunk_end_with_trailers_checked(trailers, out, check)) } }
            #[doc = "Transitions this encoder into finished state and returns a [`ResumableTrailerEncoder`]."] #[inline(always)] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EE> { bail_if!(self.finished, EE::AlreadyFinished); self.finished = true; Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy)) }
            #[doc = "Returns remaining payload size bounds (`0..=0` once finished, otherwise `0..`)."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { if self.finished { SizeHint::with_exact(0) } else { SizeHint::new(0, None) } }
            #[doc = "Encodes `data` as one chunk frame into `out`, returning wire bytes written."] #[inline(always)] pub fn write_chunk<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> { bail_if!(self.finished, EE::AlreadyFinished); let n = encode_chunk(data, out)?; (self.payload_written, self.wire_written) = (self.payload_written + data.len() as u64, self.wire_written + n as u64); Ok(n) }
            #[inline(always)] fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EE> { bail_if!(self.finished, EE::AlreadyFinished); let frame = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) }; (self.payload_written, self.wire_written, self.finished) = (self.payload_written + payload.len() as u64, self.wire_written + frame.wire_len() as u64, self.finished | is_final); Ok(frame) }
            #[inline(always)] fn commit_finish(&mut self, n: Result<usize, EE>) -> Result<usize, EE> { let n = n?; (self.wire_written, self.finished) = (self.wire_written + n as u64, true); Ok(n) }
            #[doc = "Returns total unframed payload bytes written so far."] #[inline(always)] pub const fn total_payload(&self) -> u64 { self.payload_written }
            #[doc = "Returns total framed wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
            #[doc = "Returns `true` once the terminating `0\\r\\n...\\r\\n` block has been written."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished } }
        #[doc = "Stateful, zero-allocation HTTP/1.1 `Content-Length` body framing helper."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ClEncoder { remaining: u64, written: u64 }
        impl ClEncoder {
            #[doc = "Creates a new `Content-Length` encoder expecting exactly `content_length` bytes."] #[inline(always)] pub const fn new(content_length: u64) -> Self { Self { remaining: content_length, written: 0 } }
            #[doc = "Resets the encoder for a new `content_length` byte body."] #[inline(always)] pub fn reset(&mut self, content_length: u64) { *self = Self::new(content_length); }
            #[doc = "Writes `data` into `out`, rejecting writes that would exceed `Content-Length`."] #[inline(always)] pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> { let len = data.len() as u64; bail_if!(len > self.remaining, EE::LengthOverflow); if !data.is_empty() { out.try_extend_from_slice(data)?; (self.remaining, self.written) = (self.remaining - len, self.written + len); } Ok(data.len()) }
            #[doc = "Returns the number of payload bytes still expected."] #[inline(always)] pub const fn remaining(&self) -> u64 { self.remaining }
            #[doc = "Returns total payload bytes written so far."] #[inline(always)] pub const fn total_written(&self) -> u64 { self.written }
            #[doc = "Returns `true` when all declared `Content-Length` bytes have been written."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.remaining == 0 }
            #[doc = "Verifies that all declared `Content-Length` bytes have been written."] #[inline(always)] pub const fn finish(&self) -> Result<(), EE> { if self.remaining == 0 { Ok(()) } else { Err(EE::IncompleteBody) } }
            #[doc = "Returns exact remaining payload size bounds."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.remaining) } }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum BodyEncoderInner { NoBody, ContentLength(ClEncoder), Chunked(ChunkedEncoder<()>), CloseDelimited(u64) }
        #[doc = "Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`] parameterized by [`EncodePolicy`]."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BodyEncoder<P = ()> { inner: BodyEncoderInner, finished: bool, policy: P }
        impl BodyEncoder<()> {
            #[doc = "Creates a new unified body encoder for `framing`."] #[inline(always)] pub const fn new(framing: Framing) -> Self { Self::with_policy(framing, ()) }
            #[doc = "Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`]."] #[inline(always)] pub const fn for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EE> { Self::for_response_with_policy(version, status, method, content_length, ()) }
            #[doc = "Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`]."] #[inline(always)] pub const fn for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EE> { Self::for_request_with_policy(version, content_length, chunked, ()) } }
        impl<P: EncodePolicy> BodyEncoder<P> {
            #[doc = "Creates a new unified body encoder for `framing` and trailer [`EncodePolicy`]."] #[inline(always)] pub const fn with_policy(framing: Framing, policy: P) -> Self { use BodyEncoderInner as I; Self { inner: match framing { Framing::NoBody => I::NoBody, Framing::ContentLength(n) => I::ContentLength(ClEncoder::new(n)), Framing::Chunked => I::Chunked(ChunkedEncoder::new()), Framing::CloseDelimited => I::CloseDelimited(0) }, finished: false, policy } }
            #[doc = "Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`] with `policy`."] #[inline(always)] pub const fn for_response_with_policy(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, policy: P) -> Result<Self, EE> { match outbound_response_framing(version, status, method, content_length) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) } }
            #[doc = "Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`] with `policy`."] #[inline(always)] pub const fn for_request_with_policy(version: u8, content_length: Option<u64>, chunked: bool, policy: P) -> Result<Self, EE> { match outbound_request_framing(version, content_length, chunked) { Ok(f) => Ok(Self::with_policy(f, policy)), Err(e) => Err(e) } }
            impl_encoder_policy!();
            #[doc = "Resets the encoder for a new `framing` mode while preserving policy."] #[inline(always)] pub fn reset(&mut self, framing: Framing) { *self = Self::with_policy(framing, self.policy); }
            #[inline(always)] fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EE> { use BodyEncoderInner as I; bail_if!(self.finished, EE::AlreadyFinished); let frame = match &mut self.inner { I::Chunked(c) => c.frame_inner(payload, is_final)?, I::NoBody if !payload.is_empty() => return Err(EE::LengthOverflow), I::NoBody => VectoredChunk::raw(b""), I::ContentLength(enc) => { let len = payload.len() as u64; bail_if!(len > enc.remaining, EE::LengthOverflow); bail_if!(is_final && len < enc.remaining, EE::IncompleteBody); (enc.remaining, enc.written) = (enc.remaining - len, enc.written + len); VectoredChunk::raw(payload) } I::CloseDelimited(w) => { *w += payload.len() as u64; VectoredChunk::raw(payload) } }; self.finished |= is_final; Ok(frame) }
            #[doc = "Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written."] #[inline(always)] pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> { use BodyEncoderInner as I; bail_if!(self.finished, EE::AlreadyFinished); match &mut self.inner { I::NoBody if !data.is_empty() => Err(EE::LengthOverflow), I::NoBody => Ok(0), I::ContentLength(enc) => enc.write(data, out), I::Chunked(c) => c.write_chunk(data, out), I::CloseDelimited(w) => { if !data.is_empty() { out.try_extend_from_slice(data)?; *w += data.len() as u64; } Ok(data.len()) } } }
            #[doc = "Finishes the body (writing `0\\r\\n\\r\\n` for chunked, or checking `Content-Length` completion)."] #[inline(always)] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> { use BodyEncoderInner as I; bail_if!(self.finished, EE::AlreadyFinished); let n = match &mut self.inner { I::Chunked(c) => c.finish(out)?, I::ContentLength(enc) => enc.finish().map(|()| 0)?, I::NoBody | I::CloseDelimited(_) => 0 }; self.finished = true; Ok(n) }
            #[doc(hidden)] #[inline(always)] pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EE> { bail_if!(self.finished, EE::AlreadyFinished); match &mut self.inner { BodyEncoderInner::Chunked(c) => { let n = c.finish_with_trailers_checked(trailers, out, check)?; self.finished = true; Ok(n) } _ if trailers.into_iter().next().is_some() => Err(EE::InvalidFraming), _ => self.finish(out) } }
            #[doc = "Transitions a chunked [`BodyEncoder`] into finished state and returns a [`ResumableTrailerEncoder`]."] #[inline(always)] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EE> { bail_if!(self.finished, EE::AlreadyFinished); match &mut self.inner { BodyEncoderInner::Chunked(c) => { (c.finished, self.finished) = (true, true); Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy)) } _ => Err(EE::InvalidFraming) } }
            #[doc = "Returns remaining payload size bounds."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { if self.finished { return SizeHint::with_exact(0); } match self.inner { BodyEncoderInner::NoBody => SizeHint::with_exact(0), BodyEncoderInner::ContentLength(c) => c.size_hint(), _ => SizeHint::new(0, None) } }
            #[doc = "Returns the active [`Framing`] mode of this encoder."] #[inline(always)] pub const fn framing(&self) -> Framing { match self.inner { BodyEncoderInner::NoBody => Framing::NoBody, BodyEncoderInner::ContentLength(c) => Framing::ContentLength(c.written + c.remaining), BodyEncoderInner::Chunked(_) => Framing::Chunked, BodyEncoderInner::CloseDelimited(_) => Framing::CloseDelimited } }
            #[doc = "Returns total unframed payload bytes written so far."] #[inline(always)] pub const fn total_payload(&self) -> u64 { match self.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.total_payload(), BodyEncoderInner::CloseDelimited(w) => w } }
            #[doc = "Returns total wire bytes written so far (including chunked framing overhead)."] #[inline(always)] pub const fn wire_written(&self) -> u64 { match self.inner { BodyEncoderInner::NoBody => 0, BodyEncoderInner::ContentLength(c) => c.total_written(), BodyEncoderInner::Chunked(c) => c.wire_written(), BodyEncoderInner::CloseDelimited(w) => w } }
            #[doc = "Returns `true` when the outbound body has been explicitly finished."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished } }
    }
}

compact_items! {
    use {BodyError as BE, ChunkPullState as PS};
    type R<T> = Result<T, BodyError>;
    define_body_error!(#[doc = "Errors returned by the syntax-level HTTP body decoders."] BodyError { Incomplete => "incomplete HTTP body", MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow", MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator", MalformedTrailer => "malformed trailer", BodyTooLarge => "body exceeds configured maximum size", MalformedContentLength => "malformed Content-Length header", FramingConflict => "conflicting HTTP body framing headers", OverheadTooLarge => "chunked framing overhead exceeds limit", ExpectationFailed => "unsupported HTTP Expect header (417 Expectation Failed)" });
    define_config_builders!(#[doc = "Secure-by-default limits for body decoding."] BodyConfig {
        max_body: u64 = 16 * 1024 * 1024 => with_max_body : "Maximum decoded body size in bytes (default: 16 MiB).", max_extension: usize = 1024 => with_max_extension : "Maximum chunk-extension byte length per chunk (default: 1024).",
        max_total_ext_bytes: usize = 16 * 1024 => with_max_total_ext_bytes : "Maximum cumulative chunk-extension bytes across an entire chunked body (default: 16 KiB).", strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
        max_trailers: usize = 64 => with_max_trailers : "Maximum number of trailer header lines (default: 64).", max_trailer_line: usize = 8192 => with_max_trailer_line : "Maximum byte length of a single trailer line excluding line terminator (default: 8192).",
        max_total_trailer_bytes: usize = 16 * 1024 => with_max_total_trailer_bytes : "Maximum cumulative byte length of all trailer lines across a chunked body (default: 16 KiB).", allow_te_list: bool = false => with_allow_te_list : "Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).",
    });
    #[doc = "Remaining decoded/outbound body payload size bounds (`lower`..=`upper`)."] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SizeHint { #[doc = "Guaranteed minimum remaining payload bytes."] pub lower: u64, #[doc = "Optional guaranteed maximum remaining payload bytes."] pub upper: Option<u64> }
    impl SizeHint {
        #[doc = "Creates a new [`SizeHint`] with explicit `lower` and optional `upper` bounds."] #[inline(always)] pub const fn new(lower: u64, upper: Option<u64>) -> Self { Self { lower, upper } }
        #[doc = "Creates an exact [`SizeHint`] where `lower == upper == Some(exact)`."] #[inline(always)] pub const fn with_exact(exact: u64) -> Self { Self { lower: exact, upper: Some(exact) } }
        #[doc = "Returns the lower bound of remaining payload bytes."] #[inline(always)] pub const fn lower(&self) -> u64 { self.lower }
        #[doc = "Returns the optional upper bound of remaining payload bytes."] #[inline(always)] pub const fn upper(&self) -> Option<u64> { self.upper }
        #[doc = "Returns `Some(n)` if `lower == upper == Some(n)`, otherwise `None`."] #[inline(always)] pub const fn exact(&self) -> Option<u64> { match self.upper { Some(u) if u == self.lower => Some(u), _ => None } }
    }
    doc_struct_enum!(#[doc = "One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Step<'a> {
        Data => "Decoded payload slice and total wire bytes consumed." { data: &'a [u8] => "Zero-copy slice of decoded body bytes.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        End => "Body finished; carries raw trailer block slice and total wire bytes consumed." { trailers: &'a [u8] => "Raw validated trailer block slice (empty if none).", consumed: usize => "Number of input bytes to advance past the body terminator.", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input bytes already consumed before stalling.", }
    });
    doc_struct_enum!(#[doc = "Outcome of a bounded [`BodyDecoder::drain`] call."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum DrainStep {
        Done => "Body finished cleanly within the drain budget; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
        Incomplete => "More input bytes are needed to finish draining; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
        LimitExceeded => "Drain budget was exhausted (or body is close-delimited / errored) before completion; close the connection." { consumed: usize => "Total input wire bytes consumed from `buf` before stopping.", }
    });
    doc_struct_enum!(#[doc = "One step from [`InPlaceChunkedDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum InPlaceStep {
        Incomplete => "Need more input bytes; decoded payload is compacted into `&buf[..written]`." { written: usize => "Decoded payload bytes compacted at the start of the buffer.", consumed: usize => "Input wire bytes consumed from the start of the buffer.", }
        End => "Body finished; payload is in `&buf[..written]` and raw trailers in `&buf[trailers_start..trailers_end]`." { written: usize => "Decoded payload bytes compacted at the start of the buffer.", consumed: usize => "Total input wire bytes consumed from the buffer.", trailers_start: usize => "Start byte offset of raw trailers in the buffer.", trailers_end: usize => "End byte offset of raw trailers in the buffer.", }
    });
    #[doc = "Result of buffered chunked decoding with `consumed` bytes and raw `trailers` slice."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct DecodedChunked<'a> { #[doc = "Total wire bytes consumed from the input buffer."] pub consumed: usize, #[doc = "Raw validated trailer block slice (empty if none)."] pub trailers: &'a [u8] }
    #[doc = "One parsed HTTP trailer header (`name` and OWS-trimmed `value`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Trailer<'a> { #[doc = "Trailer field name bytes."] pub name: &'a [u8], #[doc = "OWS-trimmed trailer field value bytes."] pub value: &'a [u8] }
    doc_struct!(#[doc = "Result of one-shot in-place chunked decoding with decoded body, consumed, and trailer offsets."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct InPlaceDecoded { decoded_len: usize => "Number of decoded body bytes compacted at `&buf[..decoded_len]`."; consumed: usize => "Total input wire bytes consumed from the buffer."; trailers_start: usize => "Start byte offset of raw trailers in the buffer."; trailers_end: usize => "End byte offset of raw trailers in the buffer."; });
    impl_body_policy!(BodyConfig, BodyError, |s| s, |s, buf, pos, nc| if nc > s.max_trailers { Err(BE::MalformedTrailer) } else { scan_trailer_line(buf, pos, s.strict_crlf, s.max_trailer_line) }, |_s, _n| true, |s, headers, version| framing_keep_alive_expect_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, None, Framing::NoBody, s.allow_te_list, s.max_body), |s, headers, version, code, method| wrap_response_framing_ka(code, method, s.max_body, |lim| framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Some(code), Framing::CloseDelimited, s.allow_te_list, lim)), ctl: false);
    define_decode_wrappers!(BodyConfig, BodyError, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_with_trailer_cb, decode_chunked_in_place);
    #[doc = "Alias for [`decode_cl`]."] pub use self::decode_cl as cl_slice;
    macro_rules! define_chunked_wrapper {
        ($(#[$m:meta])* $name:ident { $($step:tt)* }) => {
            $(#[$m])* #[derive(Clone, Debug)] pub struct $name<P = BodyConfig> { config: P, core: ChunkedPullCore }
            impl<P: BodyPolicy> $name<P> {
                #[doc = "Creates a new decoder with the given configuration."] #[inline(always)] pub const fn new(config: P) -> Self { Self { config, core: ChunkedPullCore::new() } }
                #[doc = "Resets the decoder to its initial state while preserving configuration."] #[inline(always)] pub fn reset(&mut self) { self.core.reset(); }
                #[doc = "Returns total decoded payload bytes emitted so far."] #[inline(always)] pub fn total_decoded(&self) -> u64 { self.core.total }
                #[doc = "Returns total wire bytes consumed so far (including chunked framing overhead)."] #[inline(always)] pub fn wire_read(&self) -> u64 { self.core.read }
                #[doc = "Alias for [`Self::wire_read`]."] #[inline(always)] pub fn total_read(&self) -> u64 { self.core.read }
                #[doc = "Returns `true` once the complete chunked body and trailers have been decoded."] #[inline(always)] pub fn is_done(&self) -> bool { self.core.is_done() }
                #[doc = "Returns a copy of the decoder's configuration."] #[inline(always)] pub const fn config(&self) -> P { self.config }
                #[doc = "Returns remaining decoded payload size bounds (`lower`..=`upper`)."] #[inline(always)] pub fn size_hint(&self) -> SizeHint { self.core.size_hint(self.config.max_body()) }
                #[doc = "Verifies that the body has reached a valid end-of-stream state on EOF."] #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { self.core.finish_eof::<P>() }
                $($step)* } }; }
    define_chunked_wrapper!(#[doc = "Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`."] ChunkedDecoder {
        #[doc = "Advances decoding on `buf`, returning the next [`Step`] and bytes consumed."] #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> { self.core.step_with(buf, &self.config) }
        #[doc = "Advances decoding on `buf`, delivering complete trailer lines incrementally to `on_trailer` with constant memory."] #[inline] pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> { self.core.step_with_trailers(buf, &self.config, on_trailer) }
    });
    define_chunked_wrapper!(#[doc = "Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`."] InPlaceChunkedDecoder {
        #[doc = "Decodes chunked bytes in place, compacting payload into `&buf[..written]`."] #[inline] pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, P::Error> { self.core.in_place_step_with(buf, &self.config) }
        #[doc = "Decodes chunked bytes in place, compacting payload into `&buf[..written]` and delivering complete trailer lines incrementally to `on_trailer` with constant memory."] #[inline] pub fn step_with_trailers<F: FnMut(Trailer<'_>)>(&mut self, buf: &mut [u8], on_trailer: F) -> Result<InPlaceStep, P::Error> { self.core.in_place_step_with_trailers(buf, &self.config, on_trailer) }
    });
    const SWAR_LO: u64 = 0x0101_0101_0101_0101; const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E; const SWAR_HI: u64 = 0x8080_8080_8080_8080; const SWAR_0X60: u64 = 0x6060_6060_6060_6060; const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
    #[doc(hidden)] pub const TCHAR_NO_UNDERSCORE: [bool; 256] = { let mut t = TE_TOKEN_CHARS; t[b'_' as usize] = false; t };
    const TCHAR_BAD: [u8; 256] = { let (mut t, mut i) = ([0u8; 256], 0); while i < 256 { t[i] = (!TCHAR_NO_UNDERSCORE[i]) as u8; i += 1; } t };
    const CRLF_U16: u16 = u16::from_le_bytes(*b"\r\n"); const CRLF2_U32: u32 = u32::from_le_bytes(*b"\r\n\r\n");
    const UNBOUNDED_FRAMING_CFG: BodyConfig = BodyConfig::new().with_max_body(u64::MAX);
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum ClState { Active, ErroredTooLarge, ErroredIncomplete }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum CloseState { Active, Done, Errored }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum SizePhase { Hex, PreSemiBws, ExtPreName, ExtName, ExtPostNameBws, ExtPreVal, ExtValTok, ExtQuoted, ExtQuotedEsc, ExtPostQuoted, ExtPostValBws, Cr }
    impl SizePhase { #[inline(always)] const fn from_u8(v: u8) -> Self { use SizePhase as P; const T: [P; 12] = [P::Hex, P::PreSemiBws, P::ExtPreName, P::ExtName, P::ExtPostNameBws, P::ExtPreVal, P::ExtValTok, P::ExtQuoted, P::ExtQuotedEsc, P::ExtPostQuoted, P::ExtPostValBws, P::Cr]; if (v as usize) < T.len() { T[v as usize] } else { P::Hex } } }
    #[doc(hidden)] #[inline(always)] pub const fn starts_with_crlf(s: &[u8]) -> bool { match s { [b0, b1, ..] => u16::from_le_bytes([*b0, *b1]) == CRLF_U16, _ => false } }
    #[doc(hidden)] pub use marbhttp_header_secure::_swar::validate_token_name;
    impl InPlaceDecoded {
        #[doc = "Returns the byte range of the raw trailer block within the input buffer."] #[inline(always)] pub const fn trailers_range(&self) -> core::ops::Range<usize> { self.trailers_start..self.trailers_end }
        #[doc = "Returns the compacted decoded body slice from `b`."] #[inline(always)] pub fn body<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[..self.decoded_len] }
        #[doc = "Returns the raw validated trailer block slice from `b`."] #[inline(always)] pub fn trailers<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[self.trailers_start..self.trailers_end] }
        #[doc = "Returns any unconsumed pipelined bytes following the decoded body in `b`."] #[inline(always)] pub fn remaining<'a>(&self, b: &'a [u8]) -> &'a [u8] { &b[self.consumed..] }
    }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum ChunkPullState { Size, SizeCached, SizeCont, Data, DataCrlf, Trailers, Done, Errored, Fixed }
    #[doc = "Converts a header item (`(&[u8], &[u8])`, `&(&[u8], &[u8])`, `(&str, &[u8])`, or `&(&str, &[u8])`) into a raw `(name, value)` byte-slice pair."]
    pub trait IntoHeaderPair<'a> { #[doc = "Returns the `(name, value)` byte slices for this header."] fn into_header_pair(self) -> (&'a [u8], &'a [u8]); }
    impl<'a> IntoHeaderPair<'a> for (&'a [u8], &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { self } }
    impl<'a> IntoHeaderPair<'a> for &(&'a [u8], &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { *self } }
    impl<'a> IntoHeaderPair<'a> for (&'a str, &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { (self.0.as_bytes(), self.1) } }
    impl<'a> IntoHeaderPair<'a> for &(&'a str, &'a [u8]) { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { (self.0.as_bytes(), self.1) } }
    #[doc(hidden)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum FastTrailerScan {
        #[doc = "Complete trailer block."] Complete { #[doc = "End."] end: usize, #[doc = "Consumed."] consumed: usize },
        #[doc = "Partial progress."] Partial { #[doc = "Pos."] pos: usize, #[doc = "Count."] count: usize, #[doc = "Bytes."] bytes: usize }, }
    #[doc = "Zero-cost policy trait parameterizing body decoding limits, error type, framing, and trailer validation."]
    pub trait BodyPolicy: Copy {
        #[doc = "Error type returned by decoders and iterators using this policy."] type Error: From<BodyError>;
        #[doc = "Maximum decoded body size in bytes."] #[inline(always)] fn max_body(&self) -> u64 { self.limits().0 }
        #[doc = "Returns `(max_body, max_extension, strict_crlf)` limits for chunk decoding."] fn limits(&self) -> (u64, usize, bool);
        #[doc = "Returns `(max_total_ext_bytes, max_total_trailer_bytes)` cumulative body budgets."] #[inline(always)] fn total_budgets(&self) -> (usize, usize) { (usize::MAX, usize::MAX) }
        #[doc = "Returns `(max_trailers, max_trailer_line)` limits for incremental trailer scanning."] #[inline(always)] fn trailer_limits(&self) -> (usize, usize) { (usize::MAX, usize::MAX) }
        #[doc = "Scans and validates one trailer line starting at `buf[pos..]` with 1-based trailer index `next_count`."] fn trailer_line(&self, buf: &[u8], pos: usize, next_count: usize) -> Result<Option<(usize, usize, usize)>, Self::Error>;
        #[doc = "Decides request body framing, authoritative RFC 9112 keep-alive, and `Expect: 100-continue` flag from header pairs under this policy."] #[inline] fn framing_keep_alive_and_expect_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<(Framing, bool, bool), Self::Error> { let (f, ka) = self.framing_and_keep_alive_from_request_headers(headers, version)?; Ok((f, ka, false)) }
        #[doc = "Decides request body framing and authoritative RFC 9112 keep-alive from header pairs under this policy."] #[inline] fn framing_and_keep_alive_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<(Framing, bool), Self::Error> { Ok((self.framing_from_request_headers(headers, version)?, version >= 1)) }
        #[doc = "Decides response body framing and authoritative RFC 9112 keep-alive from header pairs, status `code`, and `method` under this policy."] #[inline] fn framing_and_keep_alive_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<(Framing, bool), Self::Error> { let f = self.framing_from_response_headers(headers, version, code, method)?; Ok((f, version >= 1 && !response_disables_keep_alive(code, method) && f != Framing::CloseDelimited)) }
        #[doc = "Decides request body framing from header pairs under this policy."] #[inline] fn framing_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<Framing, Self::Error> { self.framing_and_keep_alive_from_request_headers(headers, version).map(|(f, _)| f) }
        #[doc = "Decides response body framing from header pairs, status `code`, and originating `method` under this policy."] #[inline] fn framing_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<Framing, Self::Error> { self.framing_and_keep_alive_from_response_headers(headers, version, code, method).map(|(f, _)| f) }
        #[doc = "Parses one trailer line from a standalone raw trailer block where incomplete input is malformed."] #[inline(always)] fn trailer_iter_line<'a>(&self, raw: &'a [u8], pos: usize, next_count: usize) -> Result<(Trailer<'a>, usize), Self::Error> { self.trailer_line(raw, pos, next_count)?.map_or_else(|| Err(Self::Error::from(BE::MalformedTrailer)), |(c, e, a)| Ok((Trailer { name: &raw[pos..pos + c], value: trim_ows_fast(&raw[pos + c + 1..e]) }, a))) }
        #[doc = "Optional pure-safe SWAR fast path to validate a trailer block starting at `buf[pos..]`."] #[inline(always)] fn scan_trailers_fast(&self, _buf: &[u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize) -> FastTrailerScan { FastTrailerScan::Partial { pos, count: cnt, bytes: 0 } }
        #[doc = "Optional pure-safe SWAR fast path validating a trailer block and delivering parsed trailers to `on_trl`."] #[inline(always)] fn scan_trailers_fast_cb<'a, F: FnMut(Trailer<'a>)>(&self, _buf: &'a [u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize, _on_trl: F) -> FastTrailerScan { FastTrailerScan::Partial { pos, count: cnt, bytes: 0 } }
        #[doc(hidden)] #[inline(always)] fn scan_standalone_trailers_cb<'a, F: FnMut(Trailer<'a>)>(&self, _raw: &'a [u8], _on_trl: F) -> (usize, usize) { (0, 0) }
        #[doc(hidden)] #[inline(always)] fn encode_error(_err: &Self::Error) -> u8 { BE::MalformedTrailer as u8 }
        #[doc(hidden)] #[inline(always)] fn decode_error(code: u8) -> Self::Error { Self::Error::from(BE::_from_u8(code).unwrap_or(BE::FramingConflict)) } }
    #[inline(always)] fn mask32(c: &[u8; 32], f: impl Fn(u8) -> bool) -> u32 { let (mut m, mut i) = (0u32, 0); while i < 32 { m |= u32::from(f(c[i])) << i; i += 1; } m }
    #[inline(always)] fn mask16(c: &[u8; 16], f: impl Fn(u8) -> bool) -> u16 { let (mut m, mut i) = (0u16, 0); while i < 16 { m |= u16::from(f(c[i])) << i; i += 1; } m }
    #[inline(always)] pub(crate) fn find_byte_simd(s: &[u8], needle: u8) -> Option<usize> { let mut i = find_simd_swar(s, |b| b == needle, |w| word_has_mask(w, needle)); while i < s.len() { if s[i] == needle { return Some(i); } i += 1; } None }
    #[inline(always)] pub(crate) fn find_two_bytes_simd(s0: &[u8], b0: u8, s1: &[u8], b1: u8) -> Option<usize> {
        let (n, mut base) = (s0.len().min(s1.len()), 0usize);
        for (a, b) in s0[..n].as_chunks::<32>().0.iter().zip(s1[..n].as_chunks::<32>().0.iter()) { let m = mask32(a, |x| x == b0) & mask32(b, |x| x == b1); if m != 0 { return Some(base + m.trailing_zeros() as usize); } base += 32; }
        let (sp0, sp1) = (SWAR_LO.wrapping_mul(b0 as u64), SWAR_LO.wrapping_mul(b1 as u64));
        for (a, b) in s0[base..n].as_chunks::<8>().0.iter().zip(s1[base..n].as_chunks::<8>().0.iter()) { let (x0, x1) = (u64::from_le_bytes(*a) ^ sp0, u64::from_le_bytes(*b) ^ sp1); let m = (x0.wrapping_sub(SWAR_LO) & !x0) & (x1.wrapping_sub(SWAR_LO) & !x1) & SWAR_HI; if m != 0 { return Some(base + (m.trailing_zeros() >> 3) as usize); } base += 8; }
        while base < n { if s0[base] == b0 && s1[base] == b1 { return Some(base); } base += 1; } None }
    #[inline(always)] pub(crate) fn find_simd_swar(s: &[u8], f: impl Fn(u8) -> bool + Copy, mut swar: impl FnMut(u64) -> u64) -> usize {
        let (mut base, (c32, r32)) = (0usize, s.as_chunks::<32>()); for c in c32 { let m = mask32(c, f); if m != 0 { return base + m.trailing_zeros() as usize; } base += 32; }
        let (c16, r16) = r32.as_chunks::<16>(); if let Some(c) = c16.first() { let m = mask16(c, f); if m != 0 { return base + m.trailing_zeros() as usize; } base += 16; }
        if let Some(c) = r16.as_chunks::<8>().0.first() { let m = swar(u64::from_le_bytes(*c)); if m != 0 { return base + (m.trailing_zeros() >> 3) as usize; } base += 8; } base
    }
    #[inline(always)] pub(crate) fn scan_tchar_no_us(ns: &[u8]) -> usize { let mut col = 0usize; while col + 4 <= ns.len() && (TCHAR_NO_UNDERSCORE[ns[col] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 1] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 2] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 3] as usize]) { col += 4; } while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] { col += 1; } col }
    #[inline(always)] fn swar_val_ctl(w: u64) -> u64 { (w | w.wrapping_add(SWAR_LO) | !w.wrapping_add(SWAR_0X60)) & SWAR_HI }
    #[inline(always)] pub(crate) fn scan_val_ctl_or_eol(v: &[u8]) -> Result<Option<usize>, ()> {
        let mut i = 0usize;
        loop { i += find_simd_swar(&v[i..], |b| (b < 0x20) | (b == 0x7F), swar_val_ctl);
            while i < v.len() { let b = v[i]; if b == b'\r' || b == b'\n' { return Ok(Some(i)); } else if b == b'\t' { i += 1; break; } else if b < 0x20 || b == 0x7F { return Err(()); } i += 1; }
            if i >= v.len() { return Ok(None); } } }
    #[inline(always)] fn scan_trl_val_ctl_inner(v: &[u8]) -> usize { scan_val_ctl_or_eol(v).ok().flatten().unwrap_or(usize::MAX) }
    #[cold] #[inline(never)] fn scan_eol_tail<const CHECK_CTL: bool>(r: &[u8]) -> usize { if CHECK_CTL { scan_trl_val_ctl_inner(r) } else { scan_bytes_swar::<false>(r) } }
    #[cold] #[inline(never)] fn scan_short_trailer_line<const CHECK_CTL: bool>(lim: &[u8], max_name: usize) -> Option<(usize, usize)> {
        let eol = if CHECK_CTL { scan_trl_val_ctl_inner(lim) } else { scan_bytes_swar::<false>(lim) }; if eol == usize::MAX { return None; }
        let c = find_colon_swar(&lim[..eol.min(max_name.saturating_add(1))]); (c < eol).then_some((c, eol)) }
    #[inline(always)] fn scan_eol_rest<const CHECK_CTL: bool>(rest: &[u8]) -> usize {
        let (mut base, (c32, r32)) = (0usize, rest.as_chunks::<32>());
        for c in c32 { let m = if CHECK_CTL { mask32(c, |b| (b < 0x20) | (b == 0x7F)) } else { mask32(c, |b| (b == b'\r') | (b == b'\n')) }; if m != 0 { return base + m.trailing_zeros() as usize; } base += 32; }
        let rel = scan_eol_tail::<CHECK_CTL>(r32); if rel == usize::MAX { usize::MAX } else { base + rel } }
    #[inline(always)] fn tchar_bad4(c: &[u8; 4]) -> u8 { (TCHAR_BAD[c[0] as usize] | TCHAR_BAD[c[1] as usize]) | (TCHAR_BAD[c[2] as usize] | TCHAR_BAD[c[3] as usize]) }
    #[inline(always)] fn tchar_bad8(c: &[u8; 8]) -> u8 { (TCHAR_BAD[c[0] as usize] | TCHAR_BAD[c[1] as usize] | TCHAR_BAD[c[2] as usize] | TCHAR_BAD[c[3] as usize]) | (TCHAR_BAD[c[4] as usize] | TCHAR_BAD[c[5] as usize] | TCHAR_BAD[c[6] as usize] | TCHAR_BAD[c[7] as usize]) }
    #[inline(always)] fn name_tchar_no_us(name: &[u8]) -> bool {
        let len = name.len();
        if (8..=16).contains(&len) { return (tchar_bad8(name[..8].try_into().unwrap()) | tchar_bad8(name[len - 8..].try_into().unwrap())) == 0; }
        if (17..=24).contains(&len) { return (tchar_bad8(name[..8].try_into().unwrap()) | tchar_bad8(name[8..16].try_into().unwrap()) | tchar_bad8(name[len - 8..].try_into().unwrap())) == 0; }
        name_tchar_no_us_slow(name) }
    #[cold] #[inline(never)] fn name_tchar_no_us_slow(name: &[u8]) -> bool {
        let len = name.len();
        if (4..=7).contains(&len) { return (tchar_bad4(name[..4].try_into().unwrap()) | tchar_bad4(name[len - 4..].try_into().unwrap())) == 0; }
        let mut bad = 0u8; for &b in name { bad |= TCHAR_BAD[b as usize]; } bad == 0 }
    #[inline(always)] fn trim_ows_fast(mut s: &[u8]) -> &[u8] {
        if let Some((&b' ', r)) = s.split_first() { s = r; }
        if s.first().is_some_and(|&b| b == b' ' || b == b'\t') || s.last().is_some_and(|&b| b == b' ' || b == b'\t') { trim_ows(s) } else { s } }
    #[doc(hidden)] #[inline(always)] pub fn scan_trailer_line_fast<const CHECK_CTL: bool>(rem: &[u8], max_line: usize, max_name: usize, strict_crlf: bool) -> Option<(usize, usize, usize)> {
        let lim = if rem.len() <= max_line { rem } else { &rem[..max_line + 1] };
        let (col, eol) = if let Some((c64, rest64)) = lim.split_first_chunk::<64>() {
            let (c0, c1) = c64.split_first_chunk::<32>().unwrap();
            let c1 = c1.first_chunk::<32>().unwrap();
            let (m0, m1) = if CHECK_CTL { (mask32(c0, |b| (b < 0x20) | (b == 0x7F)), mask32(c1, |b| (b < 0x20) | (b == 0x7F))) } else { (mask32(c0, |b| (b == b'\r') | (b == b'\n')), mask32(c1, |b| (b == b'\r') | (b == b'\n'))) };
            let (m_col, m64) = (mask32(c0, |b| b == b':'), (m0 as u64) | ((m1 as u64) << 32));
            let eol = if m64 != 0 { m64.trailing_zeros() as usize } else { let rel = scan_eol_rest::<CHECK_CTL>(rest64); if rel == usize::MAX { return None; } 64 + rel };
            let col = if m_col != 0 { let c = m_col.trailing_zeros() as usize; if c < eol { c } else { return None; } }
                else if eol > 32 { let c = 32 + find_colon_swar(&lim[32..eol.min(max_name.saturating_add(1))]); if c >= eol { return None; } c } else { return None; };
            (col, eol)
        } else if let Some((c0, rest)) = lim.split_first_chunk::<32>() {
            let (m_eol, m_col) = (if CHECK_CTL { mask32(c0, |b| (b < 0x20) | (b == 0x7F)) } else { mask32(c0, |b| (b == b'\r') | (b == b'\n')) }, mask32(c0, |b| b == b':'));
            let eol = if m_eol != 0 { m_eol.trailing_zeros() as usize } else { let rel = scan_eol_tail::<CHECK_CTL>(rest); if rel == usize::MAX { return None; } 32 + rel };
            let col = if m_col != 0 { let c = m_col.trailing_zeros() as usize; if c < eol { c } else { return None; } }
                else if eol > 32 { let c = 32 + find_colon_swar(&lim[32..eol.min(max_name.saturating_add(1))]); if c >= eol { return None; } c } else { return None; };
            (col, eol)
        } else { scan_short_trailer_line::<CHECK_CTL>(lim, max_name)? };
        if eol > max_line || col == 0 || col > max_name { return None; }
        let after = if starts_with_crlf(&rem[eol..]) { eol + 2 } else if !strict_crlf && rem[eol] == b'\n' { eol + 1 } else { return None; };
        if CHECK_CTL && !name_tchar_no_us(&rem[..col]) { return None; } Some((col, eol, after)) }
    #[inline(always)] fn find_colon_swar(s: &[u8]) -> usize {
        let (mut base, (c8, r8)) = (0usize, s.as_chunks::<8>());
        for c in c8 { let m = word_has_mask(u64::from_le_bytes(*c), b':'); if m != 0 { return base + (m.trailing_zeros() >> 3) as usize; } base += 8; }
        for &b in r8 { if b == b':' { return base; } base += 1; } base }
    /// Single-pass pure-safe SIMD+SWAR trailer fast-path returning either complete block or partial progress without rescanning or rolling back valid lines.
    #[doc(hidden)] #[inline(always)] pub fn scan_trailers_fast_with<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
        buf: &'a [u8], (pos, cnt, lim, rem_bytes): (usize, usize, usize, usize), strict_crlf: bool, (max_trailers, max_line): (usize, usize), mut check_name: F, mut on_trl: T,
    ) -> FastTrailerScan {
        let Some(s) = strict_crlf.then(|| buf.get(pos..)).flatten() else { return FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }; };
        let (max_consumed, mut cur, mut count) = (lim.saturating_sub(pos), 0usize, cnt);
        let hard_end = max_consumed.saturating_sub(1).min(rem_bytes);
        while cur < s.len() {
            let rem = &s[cur..];
            if starts_with_crlf(rem) { let c = cur + 2; if c < max_consumed { return FastTrailerScan::Complete { end: pos + cur, consumed: pos + c }; } break; }
            let Some((col, eol, line_len)) = scan_trailer_line_fast::<CHECK_CTL>(rem, max_line, max_line, true) else { break };
            if cur + line_len > hard_end || count >= max_trailers || !check_name(&rem[..col]) { break; }
            count += 1; if HAS_CB { on_trl(Trailer { name: &rem[..col], value: trim_ows_fast(&rem[col + 1..eol]) }); } cur += line_len;
        }
        FastTrailerScan::Partial { pos: pos + cur, count, bytes: cur }
    }
    /// Single-pass pure-safe SIMD+SWAR fast-path for standalone trailer blocks (no terminating CRLF).
    #[doc(hidden)] #[inline(always)] pub fn scan_standalone_trailers_fast<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
        raw: &'a [u8], strict_crlf: bool, (max_trailers, max_line, max_total_bytes): (usize, usize, usize), mut check_name: F, mut on_trl: T,
    ) -> (usize, usize) {
        if !strict_crlf || raw.is_empty() || raw.len() > max_total_bytes { return (0, 0); }
        let (mut cur, mut count) = (0usize, 0usize);
        while cur < raw.len() && count < max_trailers {
            let rem = &raw[cur..];
            let Some((col, eol, line_len)) = scan_trailer_line_fast::<CHECK_CTL>(rem, max_line, max_line, true) else { break };
            if !check_name(&rem[..col]) { break; }
            count += 1; if HAS_CB { on_trl(Trailer { name: &rem[..col], value: trim_ows_fast(&rem[col + 1..eol]) }); } cur += line_len;
        }
        (cur, count)
    }
    #[inline(always)] const fn response_has_no_body(code: u16, m: RequestMethod) -> bool { matches!(m, RequestMethod::Head) || (matches!(m, RequestMethod::Connect) && code >= 200 && code < 300) || (code >= 100 && code < 200) || code == 204 || code == 304 }
    #[doc(hidden)] #[inline(always)] pub fn find_eol_simd(s: &[u8]) -> Option<usize> { let idx = scan_bytes_swar::<false>(s); (idx != usize::MAX).then_some(idx) }
    #[inline(always)] pub(crate) fn scan_bytes_swar<const COLON: bool>(s: &[u8]) -> usize {
        let mut i = if COLON {
            let (mut base, (c16, r16)) = (0usize, s.as_chunks::<16>()); 'find_col: {
                for c in c16 { let m = mask16(c, |b| (b == b':') | (b == b'\r') | (b == b'\n')); if m != 0 { break 'find_col base + m.trailing_zeros() as usize; } base += 16; }
                if let Some(c) = r16.as_chunks::<8>().0.first() { let w = u64::from_le_bytes(*c); let m = ((w.wrapping_sub(SWAR_LT_0E) & !w) | ((w ^ SWAR_COLON).wrapping_sub(SWAR_LO) & !(w ^ SWAR_COLON))) & SWAR_HI; if m != 0 { break 'find_col base + (m.trailing_zeros() >> 3) as usize; } base += 8; }
                base }
        } else { find_simd_swar(s, |b| (b == b'\r') | (b == b'\n'), |w| w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI) };
        while i < s.len() { if (COLON && s[i] == b':') || s[i] == b'\r' || s[i] == b'\n' { return i; } i += 1; } usize::MAX }
    #[cold] #[inline(never)] fn scan_trailer_line_malformed(s: &[u8], lim_s: &[u8], col: usize, max_line: usize) -> R<Option<(usize, usize, usize)>> {
        if lim_s[col] == b':' && scan_bytes_swar::<false>(&lim_s[1..]) == usize::MAX && s.len() <= max_line { return Ok(None); }
        Err(BE::MalformedTrailer) }
    #[cold] #[inline(never)] fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], bool> { match s.first() { None => Err(true), Some(&b'\r') => Err(s.len() < 2), Some(&b'\n') if !st => Ok(&s[1..]), _ => Err(false) } }
    #[inline(always)] fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], bool> { starts_with_crlf(s).then(|| &s[2..]).map_or_else(|| consume_crlf_slow(s, st), Ok) }
    #[inline(always)] fn overhead_exceeded(r: u64, d: u64) -> bool { r.saturating_sub(d) >= 102_400 && d < (r >> 2) }
    #[inline(always)] fn trailer_overhead_limit(s: u64, t: u64, base: u64) -> usize { if overhead_exceeded(s, t) { usize::try_from(t.saturating_add(102_400).max(t.saturating_add(1).saturating_mul(4)).saturating_sub(base)).unwrap_or(usize::MAX) } else { usize::MAX } }
    #[inline(always)] fn eol_after(b: &[u8], s: &[u8], er: usize, st: bool) -> R<Option<usize>> { match consume_crlf(&s[er..], st) { Ok(r) => Ok(Some(b.len() - r.len())), Err(true) => Ok(None), Err(false) => Err(BE::MalformedTrailer) } }
    #[doc(hidden)] #[inline(always)] pub fn scan_trailer_line(buf: &[u8], pos: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
        let Some(s) = buf.get(pos..) else { return Ok(None) }; let lim_s = &s[..s.len().min(max_line.saturating_add(1))]; let col = scan_bytes_swar::<true>(lim_s);
        if col == usize::MAX { return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) }; }
        if col == 0 || lim_s[col] != b':' { return scan_trailer_line_malformed(s, lim_s, col, max_line); }
        let rel_eol = scan_bytes_swar::<false>(&lim_s[col + 1..]);
        if rel_eol == usize::MAX { return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) }; } let er = col + 1 + rel_eol;
        let after = if starts_with_crlf(&s[er..]) { pos + er + 2 } else if let Some(a) = eol_after(buf, s, er, strict_crlf)? { a } else { return Ok(None); };
        Ok(Some((col, pos + er, after))) }
    const EXT_CLASS: [u8; 256] = { let (mut t, mut i) = ([0u8; 256], 0usize); while i < 256 { t[i] = match i as u8 { b' ' | b'\t' => 1, b';' => 2, b'=' => 3, b'"' => 4, b'\\' => 5, b'\r' => 8, b'\n' => 9, _ if TE_TOKEN_CHARS[i] => 6, 0x20..=0x7E | 0x80..=0xFF => 7, _ => 0 }; i += 1; } t };
    const EXT_TRANS: [u8; 11 * 16] = {
        let (mut t, mut c, mut k) = ([15u8; 11 * 16], 0usize, 1usize); while c < 16 { t[16 + c] = 14; c += 1; } while k <= 7 { t[128 + k] = 7; k += 1; }
        (t[17], t[18], t[33], t[38], t[49], t[50], t[51], t[54], t[56], t[57], t[65], t[66], t[67], t[81], t[84], t[86]) = (1, 2, 2, 3, 4, 2, 5, 3, 12, 13, 4, 2, 5, 5, 7, 6);
        (t[97], t[98], t[102], t[104], t[105], t[113], t[114], t[115], t[116], t[117], t[118], t[119], t[145], t[146], t[152], t[153], t[161], t[162]) = (10, 2, 6, 12, 13, 7, 7, 7, 9, 8, 7, 7, 10, 2, 12, 13, 10, 2); t
    };
    #[inline(always)] fn scan_simple_ext_end(s: &[u8], start: usize, lim: usize) -> Option<usize> {
        let mut p = start; while p < lim && TE_TOKEN_CHARS[s[p] as usize] { p += 1; }
        if p == start { return None; }
        if p < lim && s[p] == b'=' { p += 1; let vs = p; while p < lim && TE_TOKEN_CHARS[s[p] as usize] { p += 1; }
        if p == vs { return None; } }
        starts_with_crlf(&s[p..]).then_some(p) }
    struct SizeScanState { pos: usize, ext_bytes: usize, sz: u64, phase: SizePhase, digits: u8 }
    impl SizeScanState {
        #[inline(always)] const fn new() -> Self { Self { pos: 0, ext_bytes: 0, sz: 0, phase: SizePhase::Hex, digits: 0 } }
        #[inline(always)] fn scan_ext<'a>(&mut self, s: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
            let (mut pos, mut ext, mut phase) = (self.pos, self.ext_bytes, self.phase as u8);
            if phase == SizePhase::ExtPreName as u8 && let Some(p) = scan_simple_ext_end(s, pos, s.len().min(pos.saturating_add(me.saturating_sub(ext)))) { (self.pos, self.ext_bytes) = (p + 2, ext + (p - pos)); return Ok((self.sz, &s[p + 2..])); }
            while pos < s.len() {
                let next = EXT_TRANS[((phase as usize) << 4) | EXT_CLASS[s[pos] as usize] as usize]; pos += 1;
                if next <= 10 { if ext >= me { return Err(if next == 1 { BE::MalformedChunkSize } else { BE::MalformedChunkExtension }); } (ext, phase) = (ext + 1, next); continue; }
                (self.pos, self.ext_bytes) = (pos, ext);
                if next == 12 { self.phase = SizePhase::Cr; return if pos >= s.len() { Err(BE::Incomplete) } else if s[pos] == b'\n' { self.pos = pos + 1; Ok((self.sz, &s[pos + 1..])) } else { Err(BE::MalformedChunkSize) }; }
                return if next == 13 && !st { Ok((self.sz, &s[pos..])) } else if next == 15 { Err(BE::MalformedChunkExtension) } else { Err(BE::MalformedChunkSize) };
            } (self.pos, self.ext_bytes, self.phase) = (pos, ext, SizePhase::from_u8(phase)); Err(BE::Incomplete) }
        #[inline(always)] fn scan<'a>(&mut self, s: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
            use SizePhase as SP;
            if self.phase == SP::Cr { let Some(&b) = s.get(self.pos) else { return Err(BE::Incomplete) }; self.pos += 1; return if b == b'\n' { Ok((self.sz, &s[self.pos..])) } else { Err(BE::MalformedChunkSize) }; }
            if self.phase == SP::Hex {
                let (mut pos, mut sz, mut digits) = (self.pos, self.sz, self.digits); while pos < s.len() {
                    let d = HEX_LUT[s[pos] as usize];
                    if d != 0xFF { bail_if!(digits >= 16, BE::ChunkSizeOverflow); (sz, digits, pos) = ((sz << 4) | d as u64, digits + 1, pos + 1); continue; }
                    if digits == 0 { return Err(BE::MalformedChunkSize); }
                    if starts_with_crlf(&s[pos..]) { (self.pos, self.sz, self.digits) = (pos + 2, sz, digits); return Ok((sz, &s[pos + 2..])); }
                    let b = s[pos]; (self.pos, self.sz, self.digits) = (pos + 1, sz, digits); match b {
                        b'\r' => { self.phase = SP::Cr; return if self.pos >= s.len() { Err(BE::Incomplete) } else { Err(BE::MalformedChunkSize) }; }
                        b'\n' => { bail_if!(st, BE::MalformedChunkSize); return Ok((sz, &s[self.pos..])); }
                        b';' => { bail_if!(me == 0, BE::MalformedChunkExtension); (self.phase, self.ext_bytes) = (SP::ExtPreName, 1); break; }
                        b' ' | b'\t' if me > 0 => { (self.phase, self.ext_bytes) = (SP::PreSemiBws, 1); break; } _ => return Err(BE::MalformedChunkSize), }
                }
                if self.phase == SP::Hex { (self.pos, self.sz, self.digits) = (pos, sz, digits); return Err(BE::Incomplete); }
            } self.scan_ext(s, me, st) } }
    #[cold] #[inline(never)] fn parse_chunk_size_slow_ext(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8], usize)> { let mut sc = SizeScanState::new(); let (sz, rest) = sc.scan(s, me, st)?; Ok((sz, rest, sc.ext_bytes)) }
    #[inline(always)] fn parse_chunk_size_hex4(s: &[u8]) -> Option<(usize, usize)> {
        let &[b0, b1, b2, ref rest @ ..] = s else { return None }; let d0 = HEX_LUT[b0 as usize]; if d0 == 0 || d0 == 0xFF { return None; }
        if u16::from_le_bytes([b1, b2]) == CRLF_U16 { return Some((d0 as usize, 3)); }
        let (d1, &[b3, ref r2 @ ..]) = (HEX_LUT[b1 as usize], rest) else { return None }; if d1 == 0xFF { return None; }
        let v1 = ((d0 as usize) << 4) | d1 as usize; if u16::from_le_bytes([b2, b3]) == CRLF_U16 { return Some((v1, 4)); }
        let (d2, &[b4, ref r3 @ ..]) = (HEX_LUT[b2 as usize], r2) else { return None }; if d2 == 0xFF { return None; }
        let v2 = (v1 << 4) | d2 as usize; if u16::from_le_bytes([b3, b4]) == CRLF_U16 { return Some((v2, 5)); }
        let (d3, &[b5, ..]) = (HEX_LUT[b3 as usize], r3) else { return None };
        (d3 != 0xFF && u16::from_le_bytes([b4, b5]) == CRLF_U16).then_some(((v2 << 4) | d3 as usize, 6)) }
    #[inline(always)] fn parse_chunk_hdr_fast(s: &[u8], eff_me: usize) -> Option<(usize, usize, usize, usize)> {
        let &[b0, b1, b2, ref rest @ ..] = s else { return None }; let d0 = HEX_LUT[b0 as usize]; if d0 == 0 || d0 == 0xFF { return None; }
        if u16::from_le_bytes([b1, b2]) == CRLF_U16 { return Some((d0 as usize, 3, 1, 0)); }
        let d1 = HEX_LUT[b1 as usize];
        let (sz, n) = if d1 == 0xFF { (d0 as usize, 1usize) } else {
            let &[b3, ref r2 @ ..] = rest else { return None }; let v1 = ((d0 as usize) << 4) | d1 as usize;
            if u16::from_le_bytes([b2, b3]) == CRLF_U16 { return Some((v1, 4, 2, 0)); }
            let d2 = HEX_LUT[b2 as usize];
            if d2 == 0xFF { (v1, 2) } else {
                let &[b4, ref r3 @ ..] = r2 else { return None }; let v2 = (v1 << 4) | d2 as usize;
                if u16::from_le_bytes([b3, b4]) == CRLF_U16 { return Some((v2, 5, 3, 0)); }
                let d3 = HEX_LUT[b3 as usize];
                if d3 == 0xFF { (v2, 3) } else {
                    let &[b5, ..] = r3 else { return None }; let v3 = (v2 << 4) | d3 as usize;
                    if u16::from_le_bytes([b4, b5]) == CRLF_U16 { return Some((v3, 6, 4, 0)); } (v3, 4) } } };
        if eff_me >= 2 && s.get(n) == Some(&b';') { scan_simple_ext_end(s, n + 1, s.len().min(n.saturating_add(eff_me))).map(|p| (sz, p + 2, n, p - n)) } else { None }
    }
    #[inline(always)] fn parse_chunk_size_ext_fast(s: &[u8], eff_me: usize) -> Option<(usize, usize, usize)> {
        if eff_me < 2 || s.len() < 6 { return None; } let (mut sz, mut n) = (0usize, 0usize);
        while n < 4 { let d = HEX_LUT[s[n] as usize]; if d == 0xFF { break; } sz = (sz << 4) | d as usize; n += 1; }
        if n == 0 || sz == 0 || s[n] != b';' { return None; } scan_simple_ext_end(s, n + 1, s.len().min(n.saturating_add(eff_me))).map(|p| (sz, p + 2, p - n)) }
    #[inline(always)] fn is_zero_chunk_end(s: &[u8]) -> bool { let [b'0', b1, b2, b3, b4, ..] = *s else { return false }; u32::from_le_bytes([b1, b2, b3, b4]) == CRLF2_U32 }
    #[inline(always)] fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> { if let Some((sz, hdr)) = parse_chunk_size_hex4(s) { return Ok((sz as u64, &s[hdr..])); } parse_chunk_size_slow_ext(s, me, st).map(|(sz, r, _)| (sz, r)) }
    #[doc = "Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`."] #[inline(always)] pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> { let s = buf.get(pos..).ok_or(BE::Incomplete)?; let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?; Ok((sz, pos + s.len() - rest.len())) }
    #[doc = "Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyPolicy`] limits and OWS trimming."]
    #[derive(Clone, Debug)] pub struct TrailerIter<'a, P = BodyConfig> { raw: &'a [u8], pos: usize, count: usize, config: P, done: bool }
    impl<'a, P> TrailerIter<'a, P> { #[doc = "Creates a new iterator over raw trailer block `raw` enforcing `config`."] #[inline(always)] pub const fn new(raw: &'a [u8], config: P) -> Self { Self { raw, pos: 0, count: 0, config, done: false } } }
    impl<'a, P: BodyPolicy> TrailerIter<'a, P> { #[inline(always)] fn step_line(config: &P, raw: &'a [u8], pos: &mut usize, count: &mut usize, max_total: usize) -> Result<Trailer<'a>, P::Error> { let (trl, np) = config.trailer_iter_line(raw, *pos, *count + 1)?; bail_if!(np > max_total, P::Error::from(BE::MalformedTrailer)); (*count, *pos) = (*count + 1, np); Ok(trl) } }
    impl<'a, P: BodyPolicy> core::iter::Iterator for TrailerIter<'a, P> {
        type Item = Result<Trailer<'a>, P::Error>;
        #[inline] fn next(&mut self) -> Option<Self::Item> { if self.done || self.pos >= self.raw.len() { self.done = true; return None; } let res = Self::step_line(&self.config, self.raw, &mut self.pos, &mut self.count, self.config.total_budgets().1); if res.is_err() { self.done = true; } Some(res) }
        #[inline(always)] fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
            let (raw, mut pos, mut count, config, max_total) = (self.raw, self.pos, self.count, &self.config, self.config.total_budgets().1);
            if !self.done && pos == 0 && count == 0 && !raw.is_empty() { let mut acc = Some(init); (pos, count) = config.scan_standalone_trailers_cb(raw, &mut |trl| { if let Some(a) = acc.take() { acc = Some(f(a, Ok(trl))); } }); init = acc.unwrap(); }
            while !self.done && pos < raw.len() { match Self::step_line(config, raw, &mut pos, &mut count, max_total) { Ok(trl) => init = f(init, Ok(trl)), Err(e) => return f(init, Err(e)) } } init
        } }
    impl<P: BodyPolicy> core::iter::FusedIterator for TrailerIter<'_, P> {}
    type TrailerScanOut = (Option<(usize, usize)>, usize, usize, usize);
    #[cold] #[inline(never)] fn scan_trailers<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], mut pos: usize, mut cnt: usize, lim: usize, mut rem_bytes: usize, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<TrailerScanOut, P::Error> {
        let st = policy.limits().2; while pos < buf.len() {
            if buf[pos] == b'\r' || buf[pos] == b'\n' { return match consume_crlf(&buf[pos..], st) { Ok(r) => Ok((Some((pos, buf.len() - r.len())), pos, cnt, rem_bytes)), Err(true) => Ok((None, pos, cnt, rem_bytes)), Err(false) => Err(P::Error::from(BE::MalformedTrailer)) }; }
            match policy.trailer_line(buf, pos, cnt + 1)? {
                Some((_, _, a)) if a >= lim => return Err(P::Error::from(BE::OverheadTooLarge)),
                Some((_, _, a)) if a - pos > rem_bytes => return Err(P::Error::from(BE::MalformedTrailer)),
                Some((c, e, a)) => { rem_bytes -= a - pos; on_trl(Trailer { name: &buf[pos..pos + c], value: trim_ows(&buf[pos + c + 1..e]) }); (cnt, pos) = (cnt + 1, a); }
                None => { let rem_len = buf.len() - pos; bail_if!(rem_len > 0 && rem_len.saturating_add((if st { 2usize } else { 1usize }) - usize::from(buf.last() == Some(&b'\r'))) > rem_bytes, P::Error::from(BE::MalformedTrailer)); break; }
            }
        } Ok((None, pos, cnt, rem_bytes)) }
    #[inline(never)] fn trailers_slice_inner<'a, const HAS_CB: bool, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, P::Error> {
        let (lim, max_total) = (trailer_overhead_limit(buf.len() as u64, tot, 0), policy.total_budgets().1);
        let fast = if HAS_CB { policy.scan_trailers_fast_cb(buf, start, 0, lim, max_total, &mut on_trl) } else { policy.scan_trailers_fast(buf, start, 0, lim, max_total) };
        let (pos, cnt, rem_bytes) = match fast { FastTrailerScan::Complete { end, consumed } => return Ok(DecodedChunked { consumed, trailers: &buf[start..end] }), FastTrailerScan::Partial { pos, count, bytes } => (pos, count, max_total.saturating_sub(bytes)) };
        match scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, on_trl)?.0 {
            Some((_, c)) if c >= lim => Err(P::Error::from(BE::OverheadTooLarge)),
            Some((te, consumed)) => Ok(DecodedChunked { consumed, trailers: &buf[start..te] }),
            None => Err(P::Error::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete })), } }
    #[inline(always)] fn incomplete_err<const CHK: bool, E: From<BE>>(r: u64, d: u64) -> E { E::from(if CHK && overhead_exceeded(r, d) { BE::OverheadTooLarge } else { BE::Incomplete }) }
    #[inline(always)] fn hdr_xor(s: &[u8], o: usize, ch: u64) -> u64 { u64::from_le_bytes(s[o..o + 8].try_into().unwrap()) ^ ch }
    #[inline(always)] fn decode_chunked_driver<'a, const CHK: bool, Out, E: From<BE>>(
        buf: &'a [u8], (mb, me, max_ext_total, st): (u64, usize, usize, bool), mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
    ) -> Result<Out, E> {
        let (mut rem, mut rem_max, mut rem_ext_total, no_limit) = (buf, mb, max_ext_total, (buf.len() as u64) <= mb);
        if no_limit {
            while let Some((sz, hdr, n_hex, ext_used)) = parse_chunk_hdr_fast(rem, me.min(rem_ext_total)) {
                let (end, step_cur) = (hdr + sz, hdr + sz + 2); if step_cur > rem.len() || u16::from_le_bytes([rem[end], rem[end + 1]]) != CRLF_U16 { break; }
                if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) { return Err(E::from(BE::OverheadTooLarge)); }
                rem_ext_total -= ext_used;
                let u_hdr = n_hex + 2; let step = u_hdr + sz + 2;
                if (4..=6).contains(&u_hdr) && step >= 8 && (!CHK || (sz >= 16 && (mb - rem_max) >= (((buf.len() - rem.len()) as u64) >> 2))) && let Some(h8) = rem.first_chunk::<8>() {
                    let mask = (1u64 << (n_hex * 8)) - 1;
                    let h = (u64::from_le_bytes(*h8) & mask) | ((CRLF_U16 as u64) << (n_hex * 8));
                    let cmask = if u_hdr == 6 { u64::MAX } else { (1u64 << ((u_hdr + 2) * 8)) - 1 }; let ch = (CRLF_U16 as u64) | (h << 16);
                    rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[end..];
                    let (p0, step8) = (u_hdr + 2, step * 8);
                    while rem.len() >= step8 + 2 {
                        let s0 = &rem[..step8]; let (o1, o2, o3, o4, o5, o6, o7) = (step, step * 2, step * 3, step * 4, step * 5, step * 6, step * 7);
                        let x = ((hdr_xor(s0, 0, ch) | hdr_xor(s0, o1, ch)) | (hdr_xor(s0, o2, ch) | hdr_xor(s0, o3, ch)))
                            | ((hdr_xor(s0, o4, ch) | hdr_xor(s0, o5, ch)) | (hdr_xor(s0, o6, ch) | hdr_xor(s0, o7, ch)));
                        if (x & cmask) != 0 { break; } rem_max -= (sz as u64) * 8;
                        on_data(&s0[p0..o1]); on_data(&s0[o1 + p0..o2]); on_data(&s0[o2 + p0..o3]); on_data(&s0[o3 + p0..o4]);
                        on_data(&s0[o4 + p0..o5]); on_data(&s0[o5 + p0..o6]); on_data(&s0[o6 + p0..o7]); on_data(&s0[o7 + p0..step8]); rem = &rem[step8..];
                    }
                    let step4 = step * 4; if rem.len() >= step4 + 2 { let s0 = &rem[..step4]; let (o1, o2, o3) = (step, step * 2, step * 3); if (((hdr_xor(s0, 0, ch) | hdr_xor(s0, o1, ch)) | (hdr_xor(s0, o2, ch) | hdr_xor(s0, o3, ch))) & cmask) == 0 { rem_max -= (sz as u64) * 4; on_data(&s0[p0..o1]); on_data(&s0[o1 + p0..o2]); on_data(&s0[o2 + p0..o3]); on_data(&s0[o3 + p0..step4]); rem = &rem[step4..]; } }
                    let step2 = step * 2; if rem.len() >= step2 + 2 { let s0 = &rem[..step2]; if ((hdr_xor(s0, 0, ch) | hdr_xor(s0, step, ch)) & cmask) == 0 { rem_max -= (sz as u64) * 2; on_data(&s0[p0..step]); on_data(&s0[step + p0..step2]); rem = &rem[step2..]; } }
                    while rem.len() >= step + 2 { let s0 = &rem[..step]; if (hdr_xor(s0, 0, ch) & cmask) != 0 { break; } rem_max -= sz as u64; on_data(&s0[p0..step]); rem = &rem[step..]; }
                    if rem.len() >= 7 && rem[..7] == *b"\r\n0\r\n\r\n" { let end = buf.len() - rem.len() + 7; bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge)); return Ok(on_empty(end)); }
                    if rem.len() >= 5 && rem[..5] == *b"\r\n0\r\n" { return on_trl(buf, buf.len() - rem.len() + 5, mb - rem_max); }
                    if starts_with_crlf(rem) { rem = &rem[2..]; } else { match consume_crlf_slow(rem, st) { Ok(next) => rem = next, Err(true) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)), Err(false) => return Err(E::from(BE::MissingChunkTerminator)) } }
                } else { rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[step_cur..]; }
            }
            if rem.first() == Some(&b'0') {
                if is_zero_chunk_end(rem) { let end = buf.len() - rem.len() + 5; bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge)); return Ok(on_empty(end)); }
                if rem.len() >= 3 && starts_with_crlf(&rem[1..]) { return on_trl(buf, buf.len() - rem.len() + 3, mb - rem_max); }
            }
        }
        loop {
            if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) { return Err(E::from(BE::OverheadTooLarge)); }
            if rem.first() == Some(&b'0') {
                if is_zero_chunk_end(rem) { let end = buf.len() - rem.len() + 5; bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge)); return Ok(on_empty(end)); }
                if rem.len() >= 3 && starts_with_crlf(&rem[1..]) { return on_trl(buf, buf.len() - rem.len() + 3, mb - rem_max); }
            }
            if !no_limit && let Some((sz, hdr)) = parse_chunk_size_hex4(rem) {
                let end = hdr + sz;
                if (sz as u64) <= rem_max && end + 2 <= rem.len() && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 { rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[end + 2..]; continue; }
            }
            if rem.first() != Some(&b'0') && let Some((sz, hdr, ext_used)) = parse_chunk_size_ext_fast(rem, me.min(rem_ext_total)) {
                let (end, step) = (hdr + sz, hdr + sz + 2);
                if (no_limit || (sz as u64) <= rem_max) && step <= rem.len() && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                    rem_ext_total -= ext_used; rem_max -= sz as u64; on_data(&rem[hdr..end]); rem = &rem[step..]; continue; } }
            let (sz, after, ext_used) = match parse_chunk_size_slow_ext(rem, me.min(rem_ext_total), st) { Ok(v) => v, Err(BE::Incomplete) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)), Err(e) => return Err(E::from(e)) };
            rem_ext_total = rem_ext_total.saturating_sub(ext_used); bail_if!(sz > rem_max, E::from(BE::BodyTooLarge)); rem = after; if sz == 0 {
                if starts_with_crlf(rem) { let end = buf.len() - rem.len() + 2; bail_if!(CHK && overhead_exceeded(end as u64, mb - rem_max), E::from(BE::OverheadTooLarge)); return Ok(on_empty(end)); }
                return on_trl(buf, buf.len() - rem.len(), mb - rem_max);
            } rem_max -= sz;
            if sz > rem.len() as u64 { bail_if!(usize::try_from(sz).is_err(), E::from(BE::ChunkSizeOverflow)); return Err(incomplete_err::<CHK, E>((buf.len() - rem.len()) as u64, mb - rem_max - sz)); }
            let (data, after_data) = rem.split_at(sz as usize); on_data(data);
            if starts_with_crlf(after_data) { rem = &after_data[2..]; } else { match consume_crlf_slow(after_data, st) { Ok(next) => rem = next, Err(true) => return Err(incomplete_err::<CHK, E>(buf.len() as u64, mb - rem_max)), Err(false) => return Err(E::from(BE::MissingChunkTerminator)) } }
        }
    }
    #[inline(never)] fn decode_chunked_driver_checked<'a, Out, E: From<BE>>(buf: &'a [u8], cfg: (u64, usize, usize, bool), on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>) -> Result<Out, E> { decode_chunked_driver::<true, Out, E>(buf, cfg, on_data, on_empty, on_trl) }
    #[inline(always)] fn dispatch_chunked<'a, Out, P: BodyPolicy>(buf: &'a [u8], policy: &P, on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, P::Error>) -> Result<Out, P::Error> {
        let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
        if buf.len() < 102_400 { decode_chunked_driver::<false, Out, P::Error>(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl) } else { decode_chunked_driver_checked(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl) }
    }
    #[derive(Clone, Debug)] struct ChunkedPullCore { remaining: u64, total: u64, read: u64, trailer_cursor: u32, trailer_count: u32, budget_bytes: u32, state: ChunkPullState, scan_phase: u8, hex_digits: u8 }
    impl ChunkedPullCore {
        #[inline(always)] fn set_hdr_cache(&mut self, buf: &[u8], n: usize, sz: usize) {
            let hdr = n + 2; let step = hdr + sz + 2;
            if self.state == PS::Size && (3..=6).contains(&hdr) && (1..=0xFFFF).contains(&sz) && step >= 8 && buf.len() >= n {
                let mut raw = [0u8; 8]; let mut i = 0; while i < n { raw[i] = buf[i]; i += 1; } (raw[n], raw[n + 1]) = (b'\r', b'\n');
                let shift = ((8 - hdr) * 8) as u8;
                (self.remaining, self.trailer_cursor, self.hex_digits, self.scan_phase, self.state) = (u64::from_le_bytes(raw) << (shift as u32), (step - 8) as u32, (hdr - 3) as u8, shift, PS::SizeCached);
            } else { (self.trailer_cursor, self.remaining) = (0, 0); }
        }
        #[inline(always)] const fn new() -> Self { Self { remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0, budget_bytes: 0, state: PS::Size, scan_phase: 0, hex_digits: 0 } }
        #[inline(always)] fn reset(&mut self) { *self = Self::new(); }
        #[inline(always)] fn is_done(&self) -> bool { self.state == PS::Done }
        #[inline(always)] fn is_errored(&self) -> bool { self.state == PS::Errored }
        #[inline(always)] fn size_hint(&self, max_body: u64) -> SizeHint { match self.state { PS::Done | PS::Trailers => SizeHint::with_exact(0), PS::Data => SizeHint::new(self.remaining, Some(max_body.saturating_sub(self.total))), _ => SizeHint::new(0, Some(max_body.saturating_sub(self.total))) } }
        #[inline(always)] fn latched_error<P: BodyPolicy>(&self) -> P::Error { P::decode_error(self.scan_phase) }
        #[cold] #[inline(never)] fn latch_if_needed<P: BodyPolicy>(&mut self, e: P::Error) -> P::Error { if self.state != PS::Errored { (self.state, self.scan_phase) = (PS::Errored, P::encode_error(&e)); } e }
        #[inline(always)] fn latch_result<P: BodyPolicy, T>(&mut self, res: Result<T, P::Error>) -> Result<T, P::Error> { match res { Ok(v) => Ok(v), Err(e) => Err(self.latch_if_needed::<P>(e)) } }
        #[inline(always)] fn finish_eof<P: BodyPolicy>(&mut self) -> Result<(), P::Error> { if self.is_errored() { Err(self.latched_error::<P>()) } else if self.is_done() { Ok(()) } else { self.latch_result::<P, _>(Err(P::Error::from(BE::Incomplete))) } }
        #[inline(always)] fn pull_trailers_in_place<const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, policy: &P, b: &[u8], w: usize, read: usize, ds: usize, on_trailer: F) -> Result<InPlaceStep, P::Error> {
            Ok(match self.pull_trailers_inner::<STREAM, P, F>(policy, &b[read..], ds - read, on_trailer)? {
                Step::End { trailers, consumed } => { let (ts, te) = if STREAM { (w, w) } else { (ds, ds + trailers.len()) }; InPlaceStep::End { written: w, consumed: read + consumed, trailers_start: ts, trailers_end: te } }
                Step::Incomplete { consumed } => InPlaceStep::Incomplete { written: w, consumed: read + consumed },
                Step::Data { .. } => unreachable!(),
            }) }
        #[inline(always)] fn step_with<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
            if self.state == PS::SizeCached && let Some((data, consumed)) = self.step_fast_cached(buf) {
                let nt = self.total + data.len() as u64;
                if nt <= policy.max_body() { (self.total, self.read) = (nt, self.read + consumed as u64); return Ok(Step::Data { data, consumed }); }
            }
            self.step_slow_inner::<false, P, _>(buf, policy, |_| {})
        }
        #[inline(always)] fn step_with_trailers<'a, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            if self.state == PS::Trailers { self.pull_trailers_inner::<true, P, F>(policy, buf, 0, on_trailer) }
            else if self.state == PS::SizeCached && let Some((data, consumed)) = self.step_fast_cached(buf) && self.total + data.len() as u64 <= policy.max_body() {
                (self.total, self.read) = (self.total + data.len() as u64, self.read + consumed as u64); Ok(Step::Data { data, consumed })
            } else { self.step_slow_inner::<true, P, F>(buf, policy, on_trailer) }
        }
        #[inline(never)] fn scan_size_incremental<'a>(&mut self, s: &'a [u8], me: usize, max_ext_total: usize, st: bool) -> R<(u64, &'a [u8])> {
            let eff_me = me.min(max_ext_total.saturating_sub(self.budget_bytes as usize));
            let mut st_scan = if self.state == PS::SizeCont { SizeScanState { pos: self.trailer_cursor as usize, ext_bytes: self.trailer_count as usize, sz: self.remaining, phase: SizePhase::from_u8(self.scan_phase), digits: self.hex_digits } } else { self.state = PS::SizeCont; SizeScanState::new() };
            match st_scan.scan(s, eff_me, st) {
                Ok(res) => { self.budget_bytes = self.budget_bytes.saturating_add(st_scan.ext_bytes.min(u32::MAX as usize) as u32); (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.remaining) = (PS::Size, 0, 0, 0, 0); Ok(res) }
                Err(BE::Incomplete) => { (self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (st_scan.pos as u32, st_scan.ext_bytes as u32, st_scan.phase as u8, st_scan.digits, st_scan.sz); Err(BE::Incomplete) }
                Err(e) => Err(e), } }
        #[inline(always)] fn parse_streaming_size<'a>(&mut self, rem: &'a [u8], me: usize, max_ext_total: usize, st: bool) -> R<(u64, &'a [u8])> {
            if self.state == PS::SizeCont { return self.scan_size_incremental(rem, me, max_ext_total, st); } else if rem.is_empty() { return Err(BE::Incomplete); }
            if let Some((sz, hdr)) = parse_chunk_size_hex4(rem) { return Ok((sz as u64, &rem[hdr..])); } self.scan_size_incremental(rem, me, max_ext_total, st) }
        #[inline(always)] fn commit_advance(&mut self, adv: usize) -> R<usize> { self.read += adv as u64; if self.state == PS::Size && self.total < (self.read >> 2) { self.trailer_cursor = 0; } (!overhead_exceeded(self.read, self.total)).then_some(adv).ok_or(BE::OverheadTooLarge) }
        #[inline(always)] fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize { let hit = starts_with_crlf(after); self.state = if hit { PS::Size } else { PS::DataCrlf }; base + usize::from(hit) * 2 }
        #[inline(always)] fn crlf_step<'a>(&mut self, s: &'a [u8], st: bool) -> R<Option<&'a [u8]>> {
            match consume_crlf(s, st) { Ok(rest) => { self.state = PS::Size; Ok(Some(rest)) } Err(true) if overhead_exceeded(self.read.saturating_add(s.len() as u64), self.total) => Err(BE::OverheadTooLarge), Err(true) => Ok(None), Err(false) => Err(BE::MissingChunkTerminator) }
        }
        #[cold] #[inline(never)] fn pull_trailers_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, on_trailer: F) -> Result<Step<'a>, P::Error> { let res = self.pull_trailers_tx::<STREAM, P, F>(policy, buf, ts, on_trailer); self.latch_result::<P, _>(res) }
        #[inline(always)] fn pull_trailers_tx<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, mut on_trailer: F) -> Result<Step<'a>, P::Error> {
            let (lim, max_total) = (trailer_overhead_limit(self.read.saturating_add(buf.len() as u64), self.total, self.read), policy.total_budgets().1);
            let mut rem_bytes = max_total.saturating_sub(self.budget_bytes as usize); let done_end = |s: &mut Self, te, consumed| -> Result<Step<'a>, P::Error> {
                let nr = s.read.saturating_add(consumed as u64); bail_if!(overhead_exceeded(nr, s.total), P::Error::from(BE::OverheadTooLarge));
                (s.trailer_cursor, s.trailer_count, s.budget_bytes, s.remaining, s.read, s.state) = (0, 0, 0, 0, nr, PS::Done);
                Ok(Step::End { trailers: if STREAM { &[] } else { &buf[ts..te] }, consumed })
            }; let done_inc = |s: &mut Self, adv: usize, rem: u64, cur: usize, cnt: usize, rem_b: usize| -> Result<Step<'a>, P::Error> {
                let nr = s.read.saturating_add(adv as u64); bail_if!(overhead_exceeded(nr.saturating_add((buf.len() - adv) as u64), s.total), P::Error::from(BE::OverheadTooLarge));
                (s.trailer_cursor, s.trailer_count, s.budget_bytes, s.remaining, s.read) = (cur as u32, cnt as u32, max_total.saturating_sub(rem_b).min(u32::MAX as usize) as u32, rem, nr);
                Ok(Step::Incomplete { consumed: adv }) };
            let (mut pos, mut cnt, st, max_content) = (ts.saturating_add(self.trailer_cursor as usize), self.trailer_count as usize, policy.limits().2, policy.trailer_limits().1);
            if self.remaining == 0 {
                match if STREAM { policy.scan_trailers_fast_cb(buf, pos, cnt, lim, rem_bytes, &mut on_trailer) } else { policy.scan_trailers_fast(buf, pos, cnt, lim, rem_bytes) } {
                    FastTrailerScan::Complete { end, consumed } => return done_end(self, end, consumed),
                    FastTrailerScan::Partial { pos: np, count: nc, bytes } => (pos, cnt, rem_bytes) = (np, nc, rem_bytes.saturating_sub(bytes)), }
            }
            if self.remaining != 0 {
                let s = buf.get(pos..).unwrap_or(&[]); let lim_s = &s[..s.len().min(max_content.saturating_add(1))]; let from = (self.remaining as usize).min(lim_s.len());
                let (rel, adv, cur, min_eol) = (scan_bytes_swar::<false>(&lim_s[from..]), if STREAM { pos } else { ts }, if STREAM { 0 } else { pos - ts }, if st { 2usize } else { 1usize });
                if rel == usize::MAX { return if s.len() > max_content || s.len().saturating_add(min_eol) > rem_bytes { Err(P::Error::from(BE::MalformedTrailer)) } else { done_inc(self, adv, lim_s.len() as u64, cur, cnt, rem_bytes) }; }
                let er = from + rel; match consume_crlf(&s[er..], st) {
                    Ok(_) | Err(true) => self.remaining = 0,
                    Err(false) => return Err(P::Error::from(BE::MalformedTrailer)), }
            } let (done, next_pos, next_cnt, next_rem_bytes) = scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, &mut on_trailer)?; match done {
                Some((te, consumed)) => done_end(self, te, consumed),
                None => {
                    let rem = buf.get(next_pos..).unwrap_or(&[]);
                    let scanned = if rem.is_empty() || rem[0] == b'\r' || rem[0] == b'\n' { 0 } else { rem.len().min(max_content.saturating_add(1)) - usize::from(rem.last() == Some(&b'\r')) };
                    let (adv, cur) = if STREAM { (next_pos, 0) } else { (ts, next_pos - ts) }; done_inc(self, adv, scanned as u64, cur, next_cnt, next_rem_bytes) } }
        }
        #[cold] #[inline(never)] fn in_place_size_loop_checked<const ONESHOT: bool, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, b: &mut [u8], rw: (usize, usize), policy: &P, on_trailer: F) -> Result<InPlaceStep, P::Error> { self.in_place_size_loop::<true, ONESHOT, STREAM, P, F>(b, rw, policy, on_trailer) }
        #[inline] fn in_place_step_with<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> { let res = self.in_place_step_tx::<false, P, _>(b, policy, |_| {}); self.latch_result::<P, _>(res) }
        #[inline] fn in_place_step_with_trailers<P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, b: &mut [u8], policy: &P, on_trailer: F) -> Result<InPlaceStep, P::Error> { let res = self.in_place_step_tx::<true, P, F>(b, policy, on_trailer); self.latch_result::<P, _>(res) }
        #[inline(always)] fn in_place_step_tx<const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, b: &mut [u8], policy: &P, on_trailer: F) -> Result<InPlaceStep, P::Error> {
            let rw = match self.state {
                PS::Errored => return Err(self.latched_error::<P>()), PS::Size | PS::SizeCached | PS::SizeCont => { if self.state == PS::SizeCached { self.state = PS::Size; } (0usize, 0usize) }
                PS::Data | PS::DataCrlf => {
                    let take = if self.state == PS::Data {
                        if b.is_empty() { return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 }); }
                        let t = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r)); (self.remaining, self.total) = (self.remaining - t as u64, self.total + t as u64);
                        if self.remaining != 0 { self.commit_advance(t)?; return Ok(InPlaceStep::Incomplete { written: t, consumed: t }); } t
                    } else { 0 }; match self.crlf_step(&b[take..], policy.limits().2)? {
                        Some(rest) => { let n = b.len() - rest.len(); self.commit_advance(n)?; (n, take) }
                        None => { self.state = PS::DataCrlf; if take != 0 { self.commit_advance(take)?; } return Ok(InPlaceStep::Incomplete { written: take, consumed: take }); }
                    }
                } PS::Trailers => return self.pull_trailers_in_place::<STREAM, P, F>(policy, b, 0, 0, 0, on_trailer),
                PS::Done | PS::Fixed => return Ok(InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }), };
            if (self.read - self.total).saturating_add(b.len() as u64) < 102_400 { self.in_place_size_loop::<false, false, STREAM, P, F>(b, rw, policy, on_trailer) } else { self.in_place_size_loop_checked::<false, STREAM, P, F>(b, rw, policy, on_trailer) }
        }
        #[cold] #[inline(never)] fn step_slow_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> { self.step_slow_hot::<STREAM, P, F>(buf, policy, on_trailer) }
        #[inline(never)] fn step_slow_hot<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> { let res = self.step_slow_tx::<STREAM, P, F>(buf, policy, on_trailer); self.latch_result::<P, _>(res) }
        #[inline(always)] fn step_slow_tx<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
            let (total, read) = (self.total, self.read);
            if self.state == PS::Data && read - total < 102_390 {
                if buf.is_empty() { return Ok(Step::Incomplete { consumed: 0 }); }
                let want = self.remaining;
                let (data, consumed, ns, rem_want) = if let Some((d, rest)) = usize::try_from(want).ok().and_then(|w| buf.split_at_checked(w)) {
                    let crlf = starts_with_crlf(rest); (d, d.len() + usize::from(crlf) * 2, if crlf { PS::Size } else { PS::DataCrlf }, 0)
                } else { (buf, buf.len(), PS::Data, want - buf.len() as u64) };
                (self.remaining, self.total, self.read, self.state) = (rem_want, total + data.len() as u64, read + consumed as u64, ns);
                return Ok(Step::Data { data, consumed });
            }
            let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
            if self.state == PS::SizeCached { self.state = PS::Size; }
            if read - total < 102_390 && let Some((base, s)) = match (self.state, buf) { (PS::Size, b) => Some((0usize, b)), (PS::DataCrlf, [b'\r', b'\n', rest @ ..]) => Some((2usize, rest)), _ => None } {
                if is_zero_chunk_end(s) { (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining, self.read, self.state) = (0, 0, 0, 0, read + (base + 5) as u64, PS::Done); return Ok(Step::End { trailers: &[], consumed: base + 5 }); }
                if let Some((sz, hdr, n_hex, ext)) = parse_chunk_hdr_fast(s, me.min(max_ext_total.saturating_sub(self.budget_bytes as usize))) && (sz as u64) <= mb.saturating_sub(total) {
                    if ext != 0 { self.budget_bytes = self.budget_bytes.saturating_add(ext.min(u32::MAX as usize) as u32); }
                    let after = &s[hdr..];
                    if sz <= after.len() {
                        let (data, rest) = after.split_at(sz); let adv = self.finish_crlf(base + hdr + sz, rest);
                        (self.total, self.read) = (total + sz as u64, read + adv as u64);
                        if total >= (read >> 2) { self.set_hdr_cache(s, n_hex, sz); } else { (self.trailer_cursor, self.remaining) = (0, 0); }
                        return Ok(Step::Data { data, consumed: adv });
                    }
                    (self.read, self.state) = (read + buf.len() as u64, PS::Data);
                    if !after.is_empty() { (self.remaining, self.total) = ((sz - after.len()) as u64, total + after.len() as u64); return Ok(Step::Data { data: after, consumed: buf.len() }); }
                    self.remaining = sz as u64; return Ok(Step::Incomplete { consumed: buf.len() }); }
                if base == 0 && s.len() >= 3 && s[0] == b'0' && starts_with_crlf(&s[1..]) { (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining, self.state) = (0, 0, 0, 0, PS::Trailers); return self.pull_trailers_inner::<STREAM, P, F>(policy, buf, 3, on_trailer); }
            } let rem = match self.state {
                PS::Errored => return Err(self.latched_error::<P>()), PS::Data if buf.is_empty() => return Ok(Step::Incomplete { consumed: 0 }),
                PS::Data => {
                    let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r)); let (data, after) = buf.split_at(take);
                    (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                    let adv = if self.remaining != 0 { take } else { self.trailer_cursor = 0; self.finish_crlf(take, after) };
                    return Ok(Step::Data { data, consumed: self.commit_advance(adv)? }); }
                PS::Size | PS::SizeCached | PS::SizeCont => buf, PS::DataCrlf => match self.crlf_step(buf, st)? { Some(rest) => rest, None => return Ok(Step::Incomplete { consumed: 0 }) },
                PS::Trailers => return self.pull_trailers_inner::<STREAM, P, F>(policy, buf, 0, on_trailer), PS::Done | PS::Fixed => return Ok(Step::End { trailers: &[], consumed: 0 }),
            }; let (sz, after_hdr) = match self.parse_streaming_size(rem, me, max_ext_total, st) {
                Ok(v) => v,
                Err(BE::Incomplete) => {
                    let pos = buf.len() - rem.len(); self.read += pos as u64; if self.state == PS::Size && self.total < (self.read >> 2) { self.trailer_cursor = 0; }
                    bail_if!(overhead_exceeded(self.read.saturating_add(rem.len() as u64), self.total), P::Error::from(BE::OverheadTooLarge));
                    return Ok(Step::Incomplete { consumed: pos });
                } Err(e) => return Err(P::Error::from(e)),
            }; bail_if!(sz > mb.saturating_sub(self.total), P::Error::from(BE::BodyTooLarge)); let hdr = buf.len() - after_hdr.len(); if sz == 0 {
                (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining) = (0, 0, 0, 0);
                if starts_with_crlf(after_hdr) { let consumed = self.commit_advance(hdr + 2)?; self.state = PS::Done; return Ok(Step::End { trailers: &[], consumed }); }
                self.state = PS::Trailers; return self.pull_trailers_inner::<STREAM, P, F>(policy, buf, hdr, on_trailer); }
            let (data, adv) = if sz > after_hdr.len() as u64 {
                let av = after_hdr.len(); self.trailer_cursor = 0;
                if av == 0 { (self.remaining, self.state) = (sz, PS::Data); return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len())? }); }
                (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64); (after_hdr, buf.len())
            } else {
                let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
                self.total += rsz as u64; let adv = self.finish_crlf(hdr + rsz, after_data);
                if self.state == PS::Size && self.total >= (self.read >> 2) && let Some(n) = (rem.len() - after_hdr.len()).checked_sub(2) && (1..=4).contains(&n) && rem.get(n..n + 2) == Some(b"\r\n") && rem[..n].iter().all(|&b| HEX_LUT[b as usize] != 0xFF) { self.set_hdr_cache(rem, n, rsz); } else { self.trailer_cursor = 0; }
                (data, adv)
            };
            Ok(Step::Data { data, consumed: self.commit_advance(adv)? }) }
        #[inline(always)] fn step_fast_cached<'a>(&self, buf: &'a [u8]) -> Option<(&'a [u8], usize)> {
            let step = (self.trailer_cursor as usize) + 8; let b = buf.get(..step)?;
            let (hdr, end) = (3 + (self.hex_digits & 3) as usize, step - 2);
            let h = u64::from_le_bytes(b[..8].try_into().unwrap()) << (self.scan_phase as u32);
            (((h ^ self.remaining) | ((u16::from_le_bytes(b[end..step].try_into().unwrap()) ^ CRLF_U16) as u64)) == 0).then_some((&b[hdr..end], step)) }
        #[inline(always)] fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), policy: &P, on_trailer: F) -> Result<InPlaceStep, P::Error> {
            let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
            let (len, base, mut read, mut w, mut rem_max, mut rem_ext_total) = (buf.len(), if ONESHOT { 0 } else { self.read - sr as u64 }, sr, sw, if ONESHOT { mb } else { mb.saturating_sub(self.total) }, max_ext_total);
            macro_rules! set { ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } }; }
            macro_rules! chk_ovh { ($r:expr, $d:expr) => { bail_if!(CHK && overhead_exceeded($r, $d), P::Error::from(BE::OverheadTooLarge)); }; } loop {
                let parsed = if ONESHOT {
                    if let Some((sz, hdr)) = parse_chunk_size_hex4(&buf[read..]) { Ok((sz as u64, &buf[read + hdr..])) }
                    else if let Some((sz, hdr, ext)) = parse_chunk_size_ext_fast(&buf[read..], me.min(rem_ext_total)) { rem_ext_total -= ext; Ok((sz as u64, &buf[read + hdr..])) }
                    else { parse_chunk_size_slow_ext(&buf[read..], me.min(rem_ext_total), st).map(|(sz, a, ext)| { rem_ext_total = rem_ext_total.saturating_sub(ext); (sz, a) }) }
                } else { self.parse_streaming_size(&buf[read..], me, max_ext_total, st) }; let (sz, ds) = match parsed {
                    Ok((sz, after)) => (sz, len - after.len()),
                    Err(e) => {
                        set!(read = base + read as u64, total = mb - rem_max); bail_if!(e != BE::Incomplete, P::Error::from(e));
                        chk_ovh!(base + len as u64, mb - rem_max);
                        return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: read }) }; }
                }; if sz > rem_max { set!(read = base + read as u64, total = mb - rem_max); return Err(P::Error::from(BE::BodyTooLarge)); }
                if sz == 0 {
                    let tot = mb - rem_max;
                    if starts_with_crlf(&buf[ds..]) { let end = ds + 2; chk_ovh!(base + end as u64, tot); set!(read = base + end as u64, total = tot, budget_bytes = 0, state = PS::Done); return Ok(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds }); }
                    if ONESHOT { let d = trailers_slice_inner::<false, P>(policy, buf, ds, tot, |_| {})?; return Ok(InPlaceStep::End { written: w, consumed: d.consumed, trailers_start: ds, trailers_end: ds + d.trailers.len() }); }
                    set!(read = base + read as u64, total = tot, trailer_cursor = 0, trailer_count = 0, budget_bytes = 0, remaining = 0, state = PS::Trailers);
                    return self.pull_trailers_in_place::<STREAM, P, F>(policy, buf, w, read, ds, on_trailer);
                } let av = len - ds; if sz > av as u64 {
                    bail_if!(usize::try_from(sz).is_err(), P::Error::from(BE::ChunkSizeOverflow));
                    if ONESHOT { return Err(incomplete_err::<CHK, P::Error>(ds as u64, mb - rem_max)); }
                    if av > 0 && ds != w { buf.copy_within(ds..len, w); } (w, rem_max) = (w + av, rem_max - av as u64);
                    set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data); chk_ovh!(self.read, self.total);
                    return Ok(InPlaceStep::Incomplete { written: w, consumed: len });
                } let (szu, de) = (sz as usize, ds + sz as usize); if ds != w { buf.copy_within(ds..de, w); } (w, rem_max) = (w + szu, rem_max - sz);
                match consume_crlf(&buf[de..], st) {
                    Ok(next) => { read = len - next.len(); if CHK && overhead_exceeded(base + read as u64, mb - rem_max) { set!(read = base + read as u64, total = mb - rem_max); return Err(P::Error::from(BE::OverheadTooLarge)); } }
                    Err(inc) => {
                        let tot = mb - rem_max; set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
                        chk_ovh!(base + de as u64, tot); bail_if!(!inc, P::Error::from(BE::MissingChunkTerminator)); chk_ovh!(base + len as u64, tot);
                        return if ONESHOT { Err(P::Error::from(BE::Incomplete)) } else { Ok(InPlaceStep::Incomplete { written: w, consumed: de }) }; } } } } }
    #[inline(always)] const fn map_sec_framing_err(e: SecureError) -> BE { match e { SecureError::MalformedContentLength => BE::MalformedContentLength, SecureError::ContentLengthTooLarge => BE::BodyTooLarge, _ => BE::FramingConflict } }
    #[doc(hidden)] pub struct FramingAccum { state: FramingState, conn_close: bool, conn_keep_alive: bool, expect_100: bool, expect_failed: bool, is_response: bool }
    impl FramingAccum {
        #[inline(always)] pub fn new(response: bool, allow_te_list: bool, max_body: u64) -> Self { let cfg = SecureConfig::new().with_allow_te_list(allow_te_list).with_max_content_length(max_body).with_strict_no_underscores(false).with_max_name(usize::MAX).with_max_value(usize::MAX); Self { state: if response { FramingState::new_response(&cfg) } else { FramingState::new(&cfg) }, conn_close: false, conn_keep_alive: false, expect_100: false, expect_failed: false, is_response: response } }
        #[inline(always)] pub fn push_connection_token(&mut self, tok: &[u8]) { if tok.len() == 5 && tok.eq_ignore_ascii_case(b"close") { self.conn_close = true; } else if tok.len() == 10 && tok.eq_ignore_ascii_case(b"keep-alive") { self.conn_keep_alive = true; } }
        #[inline] pub fn push_connection_value(&mut self, val: &[u8]) { for tok in val.split(|&b| b == b',').map(trim_ows) { self.push_connection_token(tok); } }
        #[inline(always)] pub fn push_expect_value(&mut self, val: &[u8]) { if self.is_response { return; } let mut saw_any = false; for tok in val.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) { saw_any = true; if tok.eq_ignore_ascii_case(b"100-continue") { self.expect_100 = true; } else { self.expect_failed = true; } }
        if !saw_any { self.expect_failed = true; } }
        #[inline(always)] pub fn push_framing_pair(&mut self, name: &[u8], val: &[u8], version: u8) -> R<()> { self.state.header_pair(name, val, version); self.state.error().map_or(Ok(()), |e| Err(map_sec_framing_err(e))) }
        #[inline(always)] pub fn push_header(&mut self, name: &[u8], val: &[u8], version: u8) -> R<()> { match classify_known_header(name) { Some(KnownHeader::ContentLength | KnownHeader::TransferEncoding) => self.push_framing_pair(name, val, version)?, Some(KnownHeader::Connection) => self.push_connection_value(val), Some(KnownHeader::Expect) => self.push_expect_value(val), _ => {} } Ok(()) }
        #[inline(always)] pub const fn persists(&self, version: u8) -> bool { !self.conn_close && (version >= 1 || self.conn_keep_alive) }
        #[inline(always)] pub fn finish_with_keep_alive_and_expect(self, version: u8, status: Option<u16>, default: Framing) -> R<(Framing, bool, bool)> { bail_if!(!self.is_response && self.expect_failed, BE::ExpectationFailed); let (ka, exp) = (self.persists(version), version >= 1 && self.expect_100); let (cl, ch) = self.state.finish_framing(version, status).map_err(map_sec_framing_err)?; Ok((decide_framing(cl, ch, default)?, ka, exp)) }
    }
    #[inline] fn framing_keep_alive_expect_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool, bool)> { let mut acc = FramingAccum::new(status.is_some(), allow_te_list, max_body); for pair in pairs { let (name, val) = pair?; acc.push_header(name, val, version)?; } acc.finish_with_keep_alive_and_expect(version, status, default) }
    #[inline] fn framing_and_keep_alive_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> { framing_keep_alive_expect_from_pairs(pairs, version, status, default, allow_te_list, max_body).map(|(f, ka, _)| (f, ka)) }
    #[inline] fn framing_keep_alive_expect_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool, bool)> { let span = |s: Span| (s.off as usize).checked_add(s.len as usize).and_then(|e| buf.get(s.off as usize..e)).ok_or(BE::Incomplete); framing_keep_alive_expect_from_pairs(headers.iter().map(|h| Ok((span(h.name)?, span(h.value)?))), version, status, default, allow_te_list, max_body) }
    #[inline] fn framing_and_keep_alive_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> { framing_keep_alive_expect_from_span_headers_inner(buf, headers, version, status, default, allow_te_list, max_body).map(|(f, ka, _)| (f, ka)) }
    #[doc(hidden)] #[inline(always)] pub fn wrap_response_framing_ka<E: From<BE>>(code: u16, method: RequestMethod, max_body: u64, f: impl FnOnce(u64) -> Result<(Framing, bool), E>) -> Result<(Framing, bool), E> {
        bail_if!(!(100..=999).contains(&code), E::from(BE::FramingConflict)); let no_body = response_has_no_body(code, method); let (res, ka) = f(if no_body { u64::MAX } else { max_body })?;
        bail_if!(((code < 200 || code == 204 || (matches!(method, RequestMethod::Connect) && code < 300)) && res != Framing::CloseDelimited) || (code == 304 && res == Framing::Chunked), E::from(BE::FramingConflict));
        let final_framing = if no_body { Framing::NoBody } else { res }; Ok((final_framing, ka && !response_disables_keep_alive(code, method) && final_framing != Framing::CloseDelimited))
    }
    #[doc = "Determines HTTP request body framing from a raw buffer and `&[marbhttp_header_secure::Header]` slice."] pub fn framing_from_request_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8) -> R<Framing> { framing_from_request_span_headers_with_config(buf, headers, version, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP request body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, and `cfg`."] pub fn framing_from_request_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, Framing::NoBody, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }
    #[doc = "Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, and `method`."] pub fn framing_from_response_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod) -> R<Framing> { framing_from_response_span_headers_with_config(buf, headers, version, code, method, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, `method`, and `cfg`."] pub fn framing_from_response_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)).map(|(f, _)| f) }
    #[doc = "Determines HTTP body framing from header pairs, HTTP minor `version`, and fallback `default`."] pub fn framing_from_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: Framing) -> R<Framing> { framing_from_headers_with_config(headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP body framing from header pairs, HTTP minor `version`, fallback `default`, and `cfg`."] pub fn framing_from_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }
    #[doc = "Determines HTTP request body framing from header pairs and HTTP minor `version`."] pub fn framing_from_request_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP request body framing from header pairs, HTTP minor `version`, and `cfg`."] pub fn framing_from_request_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, cfg: &BodyConfig) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, cfg) }
    #[doc = "Determines HTTP response body framing from header pairs, `version`, status `code`, and `method`."] pub fn framing_from_response_headers<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RequestMethod) -> R<Framing> { framing_from_response_headers_with_config(headers, version, code, method, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP response body framing from header pairs, `version`, status `code`, `method`, and `cfg`."] pub fn framing_from_response_headers_with_config<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)).map(|(f, _)| f) }
    #[doc = "Determines HTTP body framing from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice."] pub fn framing_from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing) -> R<Framing> { framing_from_span_headers_with_config(buf, headers, version, default, &UNBOUNDED_FRAMING_CFG) }
    #[doc = "Determines HTTP body framing from a raw buffer, dynamic `&[marbhttp_header_secure::Header]` slice, and `cfg`."] pub fn framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f) }
    #[doc = "Policy-generic buffered Content-Length decode returning the first `cl` bytes without copying."] #[inline(always)] pub fn decode_cl_with_policy<'a, P: BodyPolicy>(buf: &'a [u8], cl: u64, policy: &P) -> Result<&'a [u8], P::Error> { bail_if!(cl > policy.max_body(), P::Error::from(BE::BodyTooLarge)); buf.get(..usize::try_from(cl).map_err(|_| P::Error::from(BE::BodyTooLarge))?).ok_or_else(|| P::Error::from(BE::Incomplete)) }
    #[doc = "Policy-generic buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes."] #[inline(always)] pub fn decode_chunked_with_policy<P: BodyPolicy, F: FnMut(&[u8])>(buf: &[u8], policy: &P, f: F) -> Result<usize, P::Error> { dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, |_| {}).map(|d| d.consumed)) }
    #[doc = "Policy-generic buffered chunked decode returning total `consumed` bytes and raw `trailers` slice."] #[inline(always)] pub fn decode_chunked_with_trailers_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8])>(buf: &'a [u8], policy: &P, f: F) -> Result<DecodedChunked<'a>, P::Error> { dispatch_chunked(buf, policy, f, |e| DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, |_| {})) }
    #[doc = "Policy-generic single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`]."] #[inline(always)] pub fn decode_chunked_with_trailer_cb_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], policy: &P, f: F, mut on_trailer: T) -> Result<usize, P::Error> { dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<true, P>(policy, b, pos, tot, &mut on_trailer).map(|d| d.consumed)) }
    #[doc = "Policy-generic one-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`."] #[inline(always)] pub fn decode_chunked_in_place_policy<P: BodyPolicy>(buf: &mut [u8], policy: &P) -> Result<InPlaceDecoded, P::Error> { let mut core = ChunkedPullCore::new(); match if buf.len() < 102_400 { core.in_place_size_loop::<false, true, false, P, _>(buf, (0, 0), policy, |_| {})? } else { core.in_place_size_loop_checked::<true, false, P, _>(buf, (0, 0), policy, |_| {})? } { InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }), InPlaceStep::Incomplete { .. } => Err(P::Error::from(BE::Incomplete)) } }
    #[doc = "Zero-copy streaming / pull Content-Length decoder."] #[derive(Clone, Debug)] pub struct ClDecoder<P = BodyConfig> { remaining: u64, total: u64, state: ClState, _policy: PhantomData<P> }
    impl<P: BodyPolicy> ClDecoder<P> {
        #[doc = "Creates a new Content-Length decoder for `cl` bytes under `config`."] #[inline(always)] pub fn new(cl: u64, config: P) -> Result<Self, P::Error> { if cl > config.max_body() { Err(P::Error::from(BE::BodyTooLarge)) } else { Ok(Self { remaining: cl, total: 0, state: ClState::Active, _policy: PhantomData }) } }
        #[inline(always)] fn latched_err(&self) -> Option<P::Error> { match self.state { ClState::Active => None, ClState::ErroredTooLarge => Some(P::Error::from(BE::BodyTooLarge)), ClState::ErroredIncomplete => Some(P::Error::from(BE::Incomplete)) } }
        #[doc = "Resets the decoder for a new `cl` byte length under `config`."] #[inline(always)] pub fn reset(&mut self, cl: u64, config: P) -> Result<(), P::Error> { match Self::new(cl, config) { Ok(d) => { *self = d; Ok(()) } Err(e) => { *self = Self { remaining: 0, total: 0, state: ClState::ErroredTooLarge, _policy: PhantomData }; Err(e) } } }
        #[doc = "Verifies that all expected Content-Length bytes were received before EOF."] #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { if let Some(e) = self.latched_err() { Err(e) } else if self.remaining == 0 { Ok(()) } else { self.state = ClState::ErroredIncomplete; Err(P::Error::from(BE::Incomplete)) } }
        #[doc = "Advances decoding on `buf`, returning the next [`Step`] and bytes consumed."] #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> { if let Some(e) = self.latched_err() { return Err(e); } let take = self.remaining.min(buf.len() as u64) as usize; if take == 0 { return Ok(if self.remaining == 0 { Step::End { trailers: &[], consumed: 0 } } else { Step::Incomplete { consumed: 0 } }); } (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64); Ok(Step::Data { data: &buf[..take], consumed: take }) }
        #[doc = "Returns remaining unread body bytes."] #[inline(always)] pub const fn remaining(&self) -> u64 { self.remaining }
        #[doc = "Returns total decoded payload bytes emitted so far."] #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total }
        #[doc = "Returns total wire bytes consumed so far."] #[inline(always)] pub const fn wire_read(&self) -> u64 { self.total }
        #[doc = "Returns `true` when all expected bytes have been decoded."] #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, ClState::Active) && self.remaining == 0 }
        #[doc = "Returns exact remaining payload size bounds."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { SizeHint::with_exact(self.remaining) }
    }
    #[doc = "Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`])."] #[derive(Clone, Debug)] pub struct CloseDelimitedDecoder<P = BodyConfig> { max_body: u64, total: u64, state: CloseState, _policy: PhantomData<P> }
    impl<P: BodyPolicy> CloseDelimitedDecoder<P> {
        #[doc = "Creates a new close-delimited decoder under `config`."] #[inline(always)] pub fn new(config: P) -> Self { Self { max_body: config.max_body(), total: 0, state: CloseState::Active, _policy: PhantomData } }
        #[doc = "Resets the decoder to its initial state while preserving `max_body`."] #[inline(always)] pub fn reset(&mut self) { (self.total, self.state) = (0, CloseState::Active); }
        #[doc = "Marks the close-delimited body complete on connection EOF."] #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { bail_if!(self.state == CloseState::Errored, P::Error::from(BE::BodyTooLarge)); self.state = CloseState::Done; Ok(()) }
        #[doc = "Advances decoding on `buf`, enforcing `max_body`."] #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> { match self.state { CloseState::Active if (buf.len() as u64) <= self.max_body - self.total => { self.total += buf.len() as u64; Ok(if buf.is_empty() { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } }) } CloseState::Active => { self.state = CloseState::Errored; Err(P::Error::from(BE::BodyTooLarge)) } CloseState::Done => Ok(Step::End { trailers: &[], consumed: 0 }), CloseState::Errored => Err(P::Error::from(BE::BodyTooLarge)) } }
        #[doc = "Returns total decoded payload bytes emitted so far."] #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total }
        #[doc = "Returns total wire bytes consumed so far."] #[inline(always)] pub const fn wire_read(&self) -> u64 { self.total }
        #[doc = "Returns `true` after [`Self::finish_eof`] has been called."] #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, CloseState::Done) }
        #[doc = "Returns remaining payload size bounds (`0..=max_body - total`, or `0..=0` once done)."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { if matches!(self.state, CloseState::Done) { SizeHint::with_exact(0) } else { SizeHint::new(0, Some(self.max_body.saturating_sub(self.total))) } }
    }
    const BD_NO_KEEP_ALIVE: u8 = 1 << 0; const BD_EXPECT_100: u8 = 1 << 1; const BD_100_SENT: u8 = 1 << 2;
    const BD_KIND_SHIFT: u8 = 3; const BD_KIND_MASK: u8 = 0x3 << BD_KIND_SHIFT;
    const BD_NO_BODY: u8 = 0 << BD_KIND_SHIFT; const BD_CL: u8 = 1 << BD_KIND_SHIFT; const BD_CHUNKED: u8 = 2 << BD_KIND_SHIFT; const BD_CLOSE: u8 = 3 << BD_KIND_SHIFT;
    #[inline(always)] const fn response_disables_keep_alive(code: u16, method: RequestMethod) -> bool { code == 101 || (matches!(method, RequestMethod::Connect) && code >= 200 && code < 300) }
    #[doc = "Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`]."] #[derive(Clone, Debug)] pub struct BodyDecoder<P = BodyConfig> { config: P, core: ChunkedPullCore, flags: u8 }
    impl<P: BodyPolicy> BodyDecoder<P> {
        #[inline(always)] const fn kind(&self) -> u8 { self.flags & BD_KIND_MASK }
        #[doc = "Creates a new unified body decoder for `framing` and `config`."] #[inline(always)] pub fn new(framing: Framing, config: P) -> Result<Self, P::Error> { let mut core = ChunkedPullCore::new(); let flags = match framing { Framing::NoBody => { core.state = PS::Done; BD_NO_BODY } Framing::ContentLength(r) => { bail_if!(r > config.max_body(), P::Error::from(BE::BodyTooLarge)); (core.remaining, core.state) = (r, if r == 0 { PS::Done } else { PS::Fixed }); BD_CL } Framing::Chunked => BD_CHUNKED, Framing::CloseDelimited => { (core.remaining, core.state) = (config.max_body(), PS::Fixed); BD_CLOSE } }; Ok(Self { config, core, flags }) }
        #[doc = "Overrides whether head-level HTTP version / `Connection` signals allow keep-alive on this decoder."] #[inline(always)] pub const fn with_keep_alive(mut self, keep_alive: bool) -> Self { self.flags = if keep_alive { self.flags & !BD_NO_KEEP_ALIVE } else { self.flags | BD_NO_KEEP_ALIVE }; self }
        #[doc = "Configures whether the request head signaled `Expect: 100-continue`."] #[inline(always)] pub const fn with_expect_100_continue(mut self, expect: bool) -> Self { self.flags = if expect { (self.flags | BD_EXPECT_100) & !BD_100_SENT } else { self.flags & !(BD_EXPECT_100 | BD_100_SENT) }; self }
        #[doc = "Returns `true` if `Expect: 100-continue` was observed on this request head."] #[inline(always)] pub const fn expects_100_continue(&self) -> bool { (self.flags & BD_EXPECT_100) != 0 }
        #[doc = "Returns `true` when the server should emit `100 Continue` (or reject early) before reading body bytes: `Expect: 100-continue` was signaled, not yet marked sent, and no body bytes have been read or completed."] #[inline(always)] pub fn needs_100_continue(&self) -> bool { (self.flags & (BD_EXPECT_100 | BD_100_SENT)) == BD_EXPECT_100 && !self.is_done() && !self.is_errored() && self.wire_read() == 0 }
        #[doc = "Marks `100 Continue` as emitted (or acknowledged) so [`Self::needs_100_continue`] returns `false`."] #[inline(always)] pub fn mark_100_continue_sent(&mut self) { self.flags |= BD_100_SENT; }
        #[inline(always)] fn step_fixed<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            match self.core.state {
                PS::Errored => Err(self.core.latched_error::<P>()), PS::Done => Ok(Step::End { trailers: &[], consumed: 0 }),
                _ if self.kind() == BD_CLOSE => { let len = buf.len() as u64; if len <= self.core.remaining { (self.core.remaining, self.core.total) = (self.core.remaining - len, self.core.total + len); Ok(if len == 0 { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } }) } else { self.core.remaining = 0; Err(self.core.latch_if_needed::<P>(P::Error::from(BE::BodyTooLarge))) } }
                _ => { let take = self.core.remaining.min(buf.len() as u64) as usize; if take == 0 { return Ok(if self.core.remaining == 0 { self.core.state = PS::Done; Step::End { trailers: &[], consumed: 0 } } else { Step::Incomplete { consumed: 0 } }); } (self.core.remaining, self.core.total) = (self.core.remaining - take as u64, self.core.total + take as u64); if self.core.remaining == 0 { self.core.state = PS::Done; } Ok(Step::Data { data: &buf[..take], consumed: take }) }
            } }
        #[inline(never)] fn step_slow<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            match self.kind() {
                BD_CHUNKED => { let res = self.core.step_slow_tx::<false, P, _>(buf, &self.config, |_| {}); self.core.latch_result::<P, _>(res) }
                BD_NO_BODY => Ok(Step::End { trailers: &[], consumed: 0 }), _ => self.step_fixed(buf), } }
        #[cfg(feature = "std")] #[inline(always)] pub(crate) fn direct_read_limit(&self) -> usize { match self.core.state { PS::Fixed | PS::Data => usize::try_from(self.core.remaining).unwrap_or(usize::MAX), _ => 0 } }
        #[cfg(feature = "std")] #[inline(always)] pub(crate) fn advance_direct(&mut self, n: usize) { let n64 = n as u64; (self.core.remaining, self.core.total, self.core.read) = (self.core.remaining - n64, self.core.total + n64, self.core.read + n64); if self.core.remaining == 0 { match self.kind() { BD_CL => self.core.state = PS::Done, BD_CHUNKED => self.core.state = PS::DataCrlf, _ => {} } } }
        #[doc = "Advances decoding on `buf`, returning the next [`Step`] and bytes consumed."] #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            'slow: {
                let (data, consumed, new_rem) = match self.core.state {
                    PS::SizeCached => match self.core.step_fast_cached(buf) { Some((d, c)) if self.core.total + d.len() as u64 <= self.config.max_body() => (d, c, self.core.remaining), _ => break 'slow },
                    PS::Fixed if (buf.len() as u64).wrapping_sub(1) < self.core.remaining => (buf, buf.len(), self.core.remaining - buf.len() as u64), _ => break 'slow,
                }; (self.core.remaining, self.core.total, self.core.read) = (new_rem, self.core.total + data.len() as u64, self.core.read + consumed as u64); return Ok(Step::Data { data, consumed });
            } self.step_slow(buf) }
        #[doc = "Advances decoding on `buf`, delivering complete chunked trailer lines incrementally to `on_trailer` with constant memory."] #[inline(always)] pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> { match self.kind() { BD_CHUNKED => self.core.step_with_trailers(buf, &self.config, on_trailer), BD_NO_BODY => Ok(Step::End { trailers: &[], consumed: 0 }), _ => self.step_fixed(buf) } }
        #[doc = "Verifies end-of-stream state on connection EOF (or completes a close-delimited body)."] #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), P::Error> { match self.kind() { BD_NO_BODY => Ok(()), BD_CHUNKED => self.core.finish_eof::<P>(), BD_CLOSE => { bail_if!(self.core.is_errored(), self.core.latched_error::<P>()); (self.core.remaining, self.core.state) = (0, PS::Done); Ok(()) } _ => { bail_if!(self.core.is_errored(), self.core.latched_error::<P>()); if self.core.remaining == 0 { Ok(()) } else { self.core.remaining = 0; Err(self.core.latch_if_needed::<P>(P::Error::from(BE::Incomplete))) } } } }
        #[doc = "Returns `true` when the connection can safely be kept alive (reused) based on body state."] #[inline(always)] pub fn can_keep_alive(&self) -> bool { (self.flags & BD_NO_KEEP_ALIVE) == 0 && !self.is_errored() && self.kind() != BD_CLOSE && self.is_done() }
        #[doc = "Returns a copy of the decoder's configuration."] #[inline(always)] pub const fn config(&self) -> P { self.config }
        #[doc = "Drains unread body bytes (and chunked trailers line-by-line in constant memory) from `buf` up to `max_wire_bytes` without allocating, returning [`DrainStep`]."] #[inline] pub fn drain(&mut self, buf: &[u8], max_wire_bytes: usize) -> Result<DrainStep, P::Error> {
            if self.is_errored() || self.kind() == BD_CLOSE { return Ok(DrainStep::LimitExceeded { consumed: 0 }); } else if self.is_done() { return Ok(DrainStep::Done { consumed: 0 }); }
            let (limit, mut pos) = (buf.len().min(max_wire_bytes), 0usize);
            if self.kind() == BD_CL {
                let take = self.core.remaining.min(limit as u64) as usize;
                (self.core.remaining, self.core.total) = (self.core.remaining - take as u64, self.core.total + take as u64);
                return Ok(if self.core.remaining == 0 { self.core.state = PS::Done; DrainStep::Done { consumed: take } } else if take >= max_wire_bytes || buf.len() > max_wire_bytes { DrainStep::LimitExceeded { consumed: take } } else { DrainStep::Incomplete { consumed: take } });
            }
            loop { match self.step_with_trailers(&buf[pos..limit], |_| {})? { Step::End { consumed, .. } => return Ok(DrainStep::Done { consumed: pos + consumed }), Step::Data { consumed, .. }
            if consumed != 0 => pos += consumed, Step::Data { consumed, .. } | Step::Incomplete { consumed } => { pos += consumed; return Ok(if pos >= max_wire_bytes || buf.len() > max_wire_bytes { DrainStep::LimitExceeded { consumed: pos } } else { DrainStep::Incomplete { consumed: pos } }); } } }
        }
        #[cfg(feature = "alloc")] #[doc = "Collects the entire remaining body and validated trailers from `buf` into a bounded [`CollectedBody`] respecting `max_body` and trailer limits, returning `(collected, consumed)`."]
        pub fn collect_bounded(&mut self, buf: &[u8]) -> Result<(CollectedBody, usize), P::Error> {
            let cap = self.size_hint().exact().map_or(0, |n| (n as usize).min(buf.len()));
            let (mut out, mut pos) = (CollectedBody { body: alloc::vec::Vec::with_capacity(cap), trailers: alloc::vec::Vec::new() }, 0usize);
            loop { match self.step_with_trailers(&buf[pos..], |t| out.trailers.push((t.name.to_vec(), t.value.to_vec())))? {
                Step::Data { data, consumed } => { out.body.extend_from_slice(data); pos += consumed; }
                Step::End { consumed, .. } => return Ok((out, pos + consumed)),
                Step::Incomplete { consumed } => { pos += consumed; if pos >= buf.len() || consumed == 0 { if self.kind() == BD_CLOSE { self.finish_eof()?; return Ok((out, pos)); } return Err(P::Error::from(BE::Incomplete)); } }
            } } }
        #[doc = "Returns `true` if a decoding or EOF error has occurred since creation or last [`Self::reset`]."] #[inline(always)] pub fn is_errored(&self) -> bool { self.core.is_errored() }
        #[doc = "Returns `true` when the body has completed cleanly (never `true` after an error)."] #[inline(always)] pub fn is_done(&self) -> bool { self.core.is_done() || (self.core.state == PS::Fixed && self.kind() == BD_CL && self.core.remaining == 0) }
        #[doc = "Returns `true` when the decoder is close-delimited and awaiting connection EOF."] #[inline(always)] pub fn needs_eof(&self) -> bool { self.kind() == BD_CLOSE && !self.core.is_done() }
        #[doc = "Returns total decoded payload bytes emitted so far."] #[inline(always)] pub fn total_decoded(&self) -> u64 { self.core.total }
        #[doc = "Returns remaining body bytes if known (`Some(0)` once finished or for no-body, `None` while chunked or close-delimited is active)."] #[inline(always)] pub fn remaining(&self) -> Option<u64> { match self.kind() { BD_NO_BODY => Some(0), BD_CL => Some(self.core.remaining), _ => self.core.is_done().then_some(0) } }
        #[doc = "Returns total wire bytes consumed so far (including chunked framing overhead)."] #[inline(always)] pub fn wire_read(&self) -> u64 { if self.kind() == BD_CHUNKED { self.core.read } else { self.core.total } }
        #[doc = "Returns the active [`Framing`] mode of this decoder."] #[inline(always)] pub fn framing(&self) -> Framing { match self.kind() { BD_NO_BODY => Framing::NoBody, BD_CL => Framing::ContentLength(self.core.total + self.core.remaining), BD_CHUNKED => Framing::Chunked, _ => Framing::CloseDelimited } }
        #[doc = "Returns remaining decoded payload size bounds (`lower`..=`upper`)."] #[inline(always)] pub fn size_hint(&self) -> SizeHint { match self.kind() { BD_NO_BODY => SizeHint::with_exact(0), BD_CL => SizeHint::with_exact(self.core.remaining), BD_CHUNKED => self.core.size_hint(self.config.max_body()), _ => if self.core.is_done() { SizeHint::with_exact(0) } else { SizeHint::new(0, Some(self.core.remaining)) } } }
        #[doc = "Reinitializes the decoder for a new `framing` mode while preserving configuration (fails closed on error)."] #[inline(always)] pub fn reset(&mut self, framing: Framing) -> Result<(), P::Error> { self.reset_with_keep_alive_and_expect(framing, true, false) }
        #[doc = "Reinitializes the decoder for a new `framing` mode and explicit head-level `keep_alive` flag while preserving configuration (clears prior `Expect` state)."] #[inline(always)] pub fn reset_with_keep_alive(&mut self, framing: Framing, keep_alive: bool) -> Result<(), P::Error> { self.reset_with_keep_alive_and_expect(framing, keep_alive, false) }
        #[doc = "Reinitializes the decoder for a new `framing` mode, explicit `keep_alive` flag, and `expect_100_continue` flag while preserving configuration (fails closed on error)."] #[inline(always)] pub fn reset_with_keep_alive_and_expect(&mut self, framing: Framing, keep_alive: bool, expect_100_continue: bool) -> Result<(), P::Error> {
            self.core.reset(); let base = if keep_alive { 0 } else { BD_NO_KEEP_ALIVE } | if expect_100_continue { BD_EXPECT_100 } else { 0 };
            self.flags = base | match framing { Framing::NoBody => { self.core.state = PS::Done; BD_NO_BODY } Framing::ContentLength(r) => { if r > self.config.max_body() { self.flags = BD_NO_KEEP_ALIVE | BD_CL; return Err(self.core.latch_if_needed::<P>(P::Error::from(BE::BodyTooLarge))); } (self.core.remaining, self.core.state) = (r, if r == 0 { PS::Done } else { PS::Fixed }); BD_CL } Framing::Chunked => BD_CHUNKED, Framing::CloseDelimited => { (self.core.remaining, self.core.state) = (self.config.max_body(), PS::Fixed); BD_CLOSE } }; Ok(())
        }
        #[inline] fn fail_closed_reset(&mut self, err: P::Error) -> P::Error { self.core.reset(); self.flags = BD_NO_KEEP_ALIVE | BD_CL; self.core.latch_if_needed::<P>(err) }
        #[doc = "Reinitializes the decoder from request headers on a keep-alive connection (updating keep-alive and `Expect` state; fails closed on error including 417)."] #[inline] pub fn reset_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&mut self, headers: I, version: u8) -> Result<(), P::Error> { match self.config.framing_keep_alive_and_expect_from_request_headers(headers, version) { Ok((f, ka, exp)) => self.reset_with_keep_alive_and_expect(f, ka, exp), Err(e) => Err(self.fail_closed_reset(e)) } }
        #[doc = "Reinitializes the decoder from response headers on a keep-alive connection (clearing prior `Expect` state; fails closed on error)."] #[inline] pub fn reset_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&mut self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<(), P::Error> { match self.config.framing_and_keep_alive_from_response_headers(headers, version, code, method) { Ok((f, ka)) => self.reset_with_keep_alive_and_expect(f, ka, false), Err(e) => Err(self.fail_closed_reset(e)) } }
        #[doc = "Reinitializes the decoder from a validated [`SecureOutcome`] on a keep-alive connection (fails closed on error)."] #[inline] pub fn reset_from_secure_outcome(&mut self, o: &SecureOutcome) -> Result<(), P::Error> { match decide_framing(o.content_length, o.is_chunked, Framing::NoBody) { Ok(f) => self.reset_with_keep_alive_and_expect(f, o.should_keep_alive(), o.has_expect_100_continue()), Err(e) => Err(self.fail_closed_reset(e)) } }
        #[doc = "Reinitializes the decoder from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`] on a keep-alive connection (fails closed on error)."] #[inline] pub fn reset_from_secure_response_outcome(&mut self, o: &SecureResponseOutcome, m: RequestMethod) -> Result<(), P::Error> { match decide_response_framing(o.content_length, o.is_chunked, o.code, m) { Ok(f) => self.reset_with_keep_alive_and_expect(f, o.should_keep_alive_for_method(m), false), Err(e) => Err(self.fail_closed_reset(e)) } }
        #[doc = "Constructs a [`BodyDecoder`] from a validated [`SecureOutcome`] with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."] #[inline(always)] pub fn from_secure_outcome(o: &SecureOutcome, cfg: P) -> Result<Self, P::Error> { Ok(Self::new(decide_framing(o.content_length, o.is_chunked, Framing::NoBody)?, cfg)?.with_keep_alive(o.should_keep_alive()).with_expect_100_continue(o.has_expect_100_continue())) }
        #[doc = "Constructs a [`BodyDecoder`] from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`] with authoritative RFC 9112 keep-alive tracking."] #[inline(always)] pub fn from_secure_response_outcome(o: &SecureResponseOutcome, m: RequestMethod, cfg: P) -> Result<Self, P::Error> { Ok(Self::new(decide_response_framing(o.content_length, o.is_chunked, o.code, m)?, cfg)?.with_keep_alive(o.should_keep_alive_for_method(m))) }
        #[doc = "Constructs a [`BodyDecoder`] from request headers under `cfg` with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."] #[inline(always)] pub fn from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(headers: I, version: u8, cfg: P) -> Result<Self, P::Error> { let (f, ka, exp) = cfg.framing_keep_alive_and_expect_from_request_headers(headers, version)?; Ok(Self::new(f, cfg)?.with_keep_alive(ka).with_expect_100_continue(exp)) }
        #[doc = "Constructs a [`BodyDecoder`] from response headers, `version`, status `code`, and `method` under `cfg` with authoritative RFC 9112 keep-alive tracking."] #[inline(always)] pub fn from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(headers: I, version: u8, code: u16, method: RequestMethod, cfg: P) -> Result<Self, P::Error> { let (f, ka) = cfg.framing_and_keep_alive_from_response_headers(headers, version, code, method)?; Ok(Self::new(f, cfg)?.with_keep_alive(ka)) }
    }
    impl BodyDecoder<BodyConfig> {
        #[doc = "Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."] pub fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> { let (f, ka, exp) = framing_keep_alive_expect_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body)?; Ok(Self::new(f, cfg)?.with_keep_alive(ka).with_expect_100_continue(exp)) }
        #[doc = "Constructs a [`BodyDecoder`] from a raw buffer and request `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."] pub fn from_request_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, cfg: BodyConfig) -> R<Self> { Self::from_span_headers(buf, headers, version, Framing::NoBody, cfg) }
        #[doc = "Constructs a [`BodyDecoder`] from a raw buffer, response `&[marbhttp_header_secure::Header]` slice, `version`, status `code`, and `method`."] pub fn from_response_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod, cfg: BodyConfig) -> R<Self> { let (f, ka) = wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim))?; Ok(Self::new(f, cfg)?.with_keep_alive(ka)) }
    }
    #[cfg(feature = "alloc")] #[doc = "Owned HTTP body payload and validated trailers collected under configured [`BodyPolicy`] bounds."]
    #[derive(Clone, Debug, Default, PartialEq, Eq)] pub struct CollectedBody { #[doc = "Decoded body payload bytes (bounded by `max_body`)."] pub body: alloc::vec::Vec<u8>, #[doc = "Validated HTTP trailer `(name, value)` pairs (bounded by trailer count and byte limits)."] pub trailers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> }
    #[cfg(feature = "alloc")] #[doc = "Decodes and collects an HTTP body and validated trailers from `buf` into a bounded [`CollectedBody`], returning `(collected, consumed)`."]
    #[inline] pub fn collect_body_bounded<P: BodyPolicy>(framing: Framing, buf: &[u8], config: P) -> Result<(CollectedBody, usize), P::Error> { BodyDecoder::new(framing, config)?.collect_bounded(buf) }
    #[doc(hidden)] #[inline(always)] pub fn decide_framing<E: From<BE>>(cl: Option<u64>, ch: bool, default: Framing) -> Result<Framing, E> { match (ch, cl) { (true, Some(_)) => Err(E::from(BE::FramingConflict)), (true, None) => Ok(Framing::Chunked), (false, c) => Ok(c.map_or(default, Framing::ContentLength)) } }
    #[doc(hidden)] #[inline] pub fn decide_response_framing<E: From<BE>>(cl: Option<u64>, ch: bool, st: u16, m: RequestMethod) -> Result<Framing, E> { bail_if!(!(100..=999).contains(&st), E::from(BE::FramingConflict)); let f = decide_framing(cl, ch, Framing::CloseDelimited)?; bail_if!(((st < 200 || st == 204 || (matches!(m, RequestMethod::Connect) && st < 300)) && (cl.is_some() || ch)) || (st == 304 && ch), E::from(BE::FramingConflict)); Ok(if response_has_no_body(st, m) { Framing::NoBody } else { f }) }
}
