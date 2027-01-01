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

use marbhttp_header_secure::_chunk::validate_chunk_ext;
pub(crate) use marbhttp_header_secure::_swar::HEX_UPPER_STATIC;
use marbhttp_header_secure::_swar::{skip_ows, word_has_mask, HEX_LOWER};
use marbhttp_header_secure::{
    bail_if, classify_known_header, doc_struct_enum, parse_content_length, trim_ows, Header as SpanHeader, KnownHeader, SecureOutcome, SecureResponseOutcome, Span, HEX_LUT, TE_TOKEN_CHARS_STATIC,
};

pub use crate::body::{
    Body, BodyDataIter, BodyFrame, BodyFrames, Chain, Either, Empty, Full, Fuse, InspectErr, InspectFrame, IterBody, LengthLimitError, Limited, LimitedError, MapErr, MapFrame, MergeTrailers, RangeBody, RangeChunk,
    WithDeferredTrailers, WithTrailers,
};
#[cfg(feature = "alloc")]
pub use crate::body::{BoxBody, Collect, IntoCollectedTrailers, LocalBoxBody, ReplayBody, SyncBoxBody};
pub use crate::codec::{
    adler32_update, crc32_update, is_compressible_content_type, negotiate_transcoding, negotiate_transcoding_request, parse_dcb_header, parse_dcz_header, AcceptEncoding, AllowedEncodings, BoundedDecoder, CodecBodyError,
    CodecBodyErrorMap, CodecError, CodecProgress, ContentEncoding, DecompressionGuard, DecompressionGuardConfig, HeaderUpdates, IdentityCodec, StreamCodec, TranscodeAction, TranscodeDecision, TranscodeGuardReason,
    TranscodePlan, TranscodePolicy, TranscodeRequest, DCB_MAGIC, DCZ_MAGIC, DEFAULT_ENCODING_PREFERENCE, DEFAULT_MAX_BROTLI_WINDOW_BYTES, DEFAULT_MAX_ENCODING_DEPTH, DEFAULT_MAX_GZIP_HEADER_BYTES,
    DEFAULT_MAX_ZSTD_WINDOW_BYTES, DEFAULT_MIN_COMPRESS_BYTES,
};
#[cfg(feature = "alloc")]
pub use crate::codec::{
    negotiate_transcoding_headers, parse_content_encoding, CodecBody, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, FallibleCodecBody, FallibleTranscodeBody, GzipHeader,
    GzipHeaderBuilder, TranscodeBody, TranscodeData, TranscodeLevels,
};
#[cfg(feature = "brotli")]
pub use crate::codec::{BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, DcbDecoder, DcbEncoder, DEFAULT_MAX_BROTLI_DICT_BYTES};
#[cfg(feature = "std")]
pub use crate::codec::{CodecReader, CodecWriter};
#[cfg(feature = "zstd")]
pub use crate::codec::{DczDecoder, DczEncoder, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary, DEFAULT_MAX_ZSTD_DICT_BYTES};
#[cfg(feature = "deflate")]
pub use crate::codec::{DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder};
#[cfg(feature = "alloc")]
pub use crate::digest::DigestBody;
pub use crate::digest::{
    encode_digest_sha256, encode_digest_sha512, encode_sha256_base64, encode_sha512_base64, negotiate_want_content_digest, negotiate_want_content_digests, negotiate_want_repr_digest, negotiate_want_repr_digests,
    BodyDigestHasher, ComputedDigests, DigestAlgorithm, DigestAlgorithms, DigestHeaderKind, Sha256, Sha512,
};
#[cfg(feature = "std")]
pub use crate::digest::{DigestReader, DigestWriter};
pub use crate::encode::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyEncoder, ChunkedEncoder,
    ClEncoder, EncodeError, EncodePolicy, ResumableTrailerEncoder, VectoredChunk, VectoredTrailer,
};
#[cfg(feature = "alloc")]
pub use crate::form::collect_form_bounded;
pub use crate::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter, FormStep, FormStreamDecoder, FormStreamEncoder};
#[cfg(feature = "std")]
pub use crate::form::{FormReadError, FormReader, FormWriteError, FormWriter};
#[cfg(feature = "std")]
pub use crate::io::{BodyReader, BodyStreamReader, BodyWriter, Channel, ReadBody, Sender};
pub use crate::multipart::{
    byteranges_wire_len, decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, validate_boundary, ContentDisposition, ContentRange, FieldRule, FormPartSpec, MultipartConfig,
    MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules, MultipartPolicy, MultipartPolicyConfig, MultipartRuleMatcher, MultipartRuleSession, MultipartStep, MultipartStreamEncoder,
};
#[cfg(feature = "alloc")]
pub use crate::multipart::{
    collect_multipart_bounded, collect_multipart_bounded_with_rules, BodyMultipart, BodyMultipartError, BodyMultipartField, CollectedPart, MultipartBody, MultipartBodyBuilder, MultipartBodyError, MultipartConstraints,
};
#[cfg(feature = "std")]
pub use crate::multipart::{MultipartField, MultipartPartWriter, MultipartReadError, MultipartReader, MultipartWriteError, MultipartWriter, RandomBoundaryEncoder};
pub use crate::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonError, NdjsonFormat, NdjsonStep, NdjsonStreamEncoder};
#[cfg(feature = "std")]
pub use crate::ndjson::{NdjsonReadError, NdjsonReader, NdjsonWriteError, NdjsonWriter};
#[cfg(feature = "alloc")]
pub use crate::sse::{BodySse, BodySseError, SseBody, SseBodyItem, SseStreamDecoder};
pub use crate::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep, SseStreamEncoder};
#[cfg(feature = "std")]
pub use crate::sse::{SseReadError, SseReader, SseWriteError, SseWriter};
#[cfg(feature = "alloc")]
pub use marbhttp_header_secure::BoundedVecSink;
pub use marbhttp_header_secure::{ByteSink, RequestMethod, ResponseFraming as Framing, SinkOverflow, SliceSink};

macro_rules! impl_inner_accessors {
    ($T:ident) => {
        #[doc = "Returns a shared reference to the inner value."]
        #[inline(always)]
        pub const fn get_ref(&self) -> &$T {
            &self.inner
        }
        #[doc = "Returns a mutable reference to the inner value."]
        #[inline(always)]
        pub const fn get_mut(&mut self) -> &mut $T {
            &mut self.inner
        }
        #[doc = "Unwraps and returns the inner value."]
        #[inline(always)]
        pub fn into_inner(self) -> $T {
            self.inner
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! define_body_error {
    ($($(#[$em:meta])* $name:ident { $($v:ident => $msg:literal),* $(,)? })*) => {
        $(
            $(#[$em])*
            #[repr(u8)]
            #[non_exhaustive]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum $name {
                $(#[doc = $msg] $v),*
            }
            impl $name {
                #[doc(hidden)]
                #[inline(always)]
                pub const fn _to_u8(self) -> u8 {
                    self as u8
                }
                #[doc(hidden)]
                #[inline(always)]
                pub const fn _from_u8(v: u8) -> Option<Self> {
                    const T: &[$name] = &[$($name::$v),*];
                    if (v as usize) < T.len() {
                        Some(T[v as usize])
                    } else {
                        None
                    }
                }
            }
            impl core::fmt::Display for $name {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str(match *self {
                        $(Self::$v => $msg),*
                    })
                }
            }
            impl core::error::Error for $name {}
        )*
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! define_io_codec_error {
    ($(#[$em:meta])* $name:ident, $var:ident($err:ty) => $vdoc:literal) => {
        #[cfg(feature = "std")]
        $(#[$em])*
        #[non_exhaustive]
        #[derive(Debug)]
        pub enum $name {
            /// Underlying I/O error.
            Io(std::io::Error),
            #[doc = $vdoc]
            $var($err),
        }
        #[cfg(feature = "std")]
        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    Self::Io(e) => core::fmt::Display::fmt(e, f),
                    Self::$var(e) => core::fmt::Display::fmt(e, f),
                }
            }
        }
        #[cfg(feature = "std")]
        impl core::error::Error for $name {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                match self {
                    Self::Io(e) => Some(e),
                    Self::$var(e) => Some(e),
                }
            }
        }
        #[cfg(feature = "std")]
        impl From<std::io::Error> for $name {
            #[inline(always)]
            fn from(e: std::io::Error) -> Self {
                Self::Io(e)
            }
        }
        #[cfg(feature = "std")]
        impl From<$err> for $name {
            #[inline(always)]
            fn from(e: $err) -> Self {
                Self::$var(e)
            }
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! impl_two_variant_error {
    ($name:ident, $v1:ident, $v2:ident($err:ty)) => {
        impl<E: core::fmt::Display> core::fmt::Display for $name<E> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    Self::$v1(e) => core::fmt::Display::fmt(e, f),
                    Self::$v2(e) => core::fmt::Display::fmt(e, f),
                }
            }
        }
        impl<E: core::error::Error + 'static> core::error::Error for $name<E> {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                match self {
                    Self::$v1(e) => Some(e),
                    Self::$v2(e) => Some(e),
                }
            }
        }
        impl<E> From<$err> for $name<E> {
            #[inline(always)]
            fn from(e: $err) -> Self {
                Self::$v2(e)
            }
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! define_config_builders {
    ($(#[$sm:meta])* $name:ident { $($f:ident : $t:ty = $d:expr => $w:ident : $doc:literal),* $(,)? }) => {
        $(#[$sm])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name {
            $(#[doc = $doc] pub $f: $t),*
        }
        impl $name {
            /// Creates a new configuration with secure defaults.
            #[inline(always)]
            pub const fn new() -> Self {
                Self { $($f: $d),* }
            }
            $(
                #[doc = $doc]
                #[inline(always)]
                pub const fn $w(mut self, $f: $t) -> Self {
                    self.$f = $f;
                    self
                }
            )*
        }
        impl Default for $name {
            #[inline(always)]
            fn default() -> Self {
                Self::new()
            }
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! impl_body_policy {
    (
        $cfg:ty,
        $err:ty,
        |$base_s:ident| $base:expr,
        |$s1:ident, $b:ident, $p:ident, $nc:ident| $trl:expr,
        |$s5:ident, $b5:ident, $p5:ident, $e5:ident, $nc5:ident| $trl_eol:expr,
        |$s4:ident, $nm:ident| $fast_ok:expr,
        |$s2:ident, $h1:ident, $v1:ident| $req:expr,
        |$s3:ident, $h2:ident, $v2:ident, $code:ident, $m:ident| $resp:expr,
        max_name: |$mn_s:ident| $max_name:expr,
        ctl: $ctl:expr
    ) => {
        impl $crate::BodyPolicy for $cfg {
            type Error = $err;
            #[inline(always)]
            fn max_body(&self) -> u64 {
                let $base_s = self;
                $base.max_body
            }
            #[inline(always)]
            fn limits(&self) -> (u64, usize, bool) {
                let $base_s = self;
                let c = $base;
                (c.max_body, c.max_extension, c.strict_crlf)
            }
            #[inline(always)]
            fn total_budgets(&self) -> (usize, usize) {
                let $base_s = self;
                let c = $base;
                (c.max_total_ext_bytes, c.max_total_trailer_bytes)
            }
            #[inline(always)]
            fn encode_error(err: &$err) -> u8 {
                err._to_u8()
            }
            #[inline(always)]
            fn decode_error(code: u8) -> $err {
                <$err>::_from_u8(code).unwrap_or_else(|| <$err>::from($crate::BodyError::FramingConflict))
            }
            #[inline(always)]
            fn trailer_limits(&self) -> (usize, usize) {
                let $base_s = self;
                let c = $base;
                (c.max_trailers, c.max_trailer_line)
            }
            #[inline(always)]
            fn max_trailer_name(&self) -> usize {
                let $mn_s = self;
                $max_name
            }
            #[inline(always)]
            fn trailer_line(&self, $b: &[u8], $p: usize, $nc: usize) -> Result<Option<(usize, usize, usize)>, $err> {
                let $s1 = self;
                $trl
            }
            #[inline(always)]
            fn validate_trailer_with_eol(&self, $b5: &[u8], $p5: usize, $e5: usize, $nc5: usize) -> Result<usize, $err> {
                let $s5 = self;
                $trl_eol
            }
            #[inline(always)]
            fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize) -> $crate::FastTrailerScan {
                let $base_s = self;
                let c = $base;
                $crate::scan_trailers_block::<false, { $ctl }, _, _>(
                    buf,
                    (pos, cnt, lim, rem_bytes),
                    c.strict_crlf,
                    (c.max_trailers, c.max_trailer_line, self.max_trailer_name()),
                    |$nm| {
                        let $s4 = self;
                        $fast_ok
                    },
                    |_| {},
                )
            }
            #[inline(always)]
            fn scan_trailers_fast_cb<'b, F: FnMut($crate::Trailer<'b>)>(&self, buf: &'b [u8], pos: usize, cnt: usize, lim: usize, rem_bytes: usize, on_trl: F) -> $crate::FastTrailerScan {
                let $base_s = self;
                let c = $base;
                $crate::scan_trailers_block::<true, { $ctl }, _, _>(
                    buf,
                    (pos, cnt, lim, rem_bytes),
                    c.strict_crlf,
                    (c.max_trailers, c.max_trailer_line, self.max_trailer_name()),
                    |$nm| {
                        let $s4 = self;
                        $fast_ok
                    },
                    on_trl,
                )
            }
            #[inline(always)]
            fn scan_standalone_trailers_fold<'b, B, F: FnMut(B, $crate::Trailer<'b>) -> B>(&self, raw: &'b [u8], init: B, on_trl: F) -> (usize, usize, B) {
                let $base_s = self;
                let c = $base;
                $crate::scan_standalone_trailers_fast_fold::<true, { $ctl }, _, _, _>(
                    raw,
                    c.strict_crlf,
                    (c.max_trailers, c.max_trailer_line, self.max_trailer_name(), c.max_total_trailer_bytes),
                    |$nm| {
                        let $s4 = self;
                        $fast_ok
                    },
                    init,
                    on_trl,
                )
            }
            #[inline]
            fn framing_keep_alive_and_expect_from_request_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, $h1: I, $v1: u8) -> Result<($crate::Framing, bool, bool), $err> {
                let $s2 = self;
                $req
            }
            #[inline]
            fn framing_and_keep_alive_from_request_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, headers: I, version: u8) -> Result<($crate::Framing, bool), $err> {
                self.framing_keep_alive_and_expect_from_request_headers(headers, version).map(|(f, ka, _)| (f, ka))
            }
            #[inline]
            fn framing_and_keep_alive_from_response_headers<'b, I: IntoIterator<Item: $crate::IntoHeaderPair<'b>>>(&self, $h2: I, $v2: u8, $code: u16, $m: $crate::RequestMethod) -> Result<($crate::Framing, bool), $err> {
                let $s3 = self;
                $resp
            }
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! define_decode_wrappers {
    ($cfg:ty, $err:ty, $cl:ident, $ch:ident, $cht:ident, $chcb:ident, $chip:ident) => {
        #[doc = "Buffered Content-Length decode returning the first `cl` bytes without copying."]
        #[inline(always)]
        pub fn $cl<'a>(buf: &'a [u8], cl: u64, c: &$cfg) -> Result<&'a [u8], $err> {
            $crate::decode_cl_with_policy(buf, cl, c)
        }
        #[doc = "Buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes."]
        #[inline(always)]
        pub fn $ch<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> Result<usize, $err> {
            $crate::decode_chunked_with_policy(buf, c, f)
        }
        #[doc = "Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice."]
        #[inline(always)]
        pub fn $cht<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> Result<$crate::DecodedChunked<'a>, $err> {
            $crate::decode_chunked_with_trailers_policy(buf, c, f)
        }
        #[doc = "Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`]."]
        #[inline(always)]
        pub fn $chcb<'a, F: FnMut(&'a [u8]), T: FnMut($crate::Trailer<'a>)>(buf: &'a [u8], c: &$cfg, f: F, on_trailer: T) -> Result<usize, $err> {
            $crate::decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer)
        }
        #[doc = "One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`."]
        #[inline(always)]
        pub fn $chip(buf: &mut [u8], c: &$cfg) -> Result<$crate::InPlaceDecoded, $err> {
            $crate::decode_chunked_in_place_policy(buf, c)
        }
    };
}

pub mod body;
pub mod codec;
pub mod digest;
pub mod form;
#[cfg(feature = "std")]
pub mod io;
pub mod multipart;
pub mod ndjson;
pub mod sse;

/// Zero-copy, `no_std`, safe outbound HTTP/1.1 body encoders targeting any [`ByteSink`].
///
/// ```
/// use marbhttp_body::{encode::ChunkedEncoder, SliceSink};
///
/// let mut buf = [0u8; 32];
/// let mut sink = SliceSink::new(&mut buf);
/// let mut enc = ChunkedEncoder::new();
/// enc.write_chunk(b"hi", &mut sink).unwrap();
/// enc.finish(&mut sink).unwrap();
/// assert_eq!(sink.as_slice(), b"2\r\nhi\r\n0\r\n\r\n");
/// ```
pub mod encode {
    use crate::{Framing, RequestMethod, SizeHint, HEX_LOWER};
    use marbhttp_header_secure::{
        bail_if,
        binary_http::{as_dyn_sink, response_framing as bh_resp_framing, write_atomic, Framing as BhFraming},
        value_control_free, ByteSink, SinkOverflow, SliceSink,
    };

    define_body_error!(
        /// Errors returned by outbound HTTP/1.1 body encoders.
        EncodeError {
            SinkOverflow => "destination byte sink overflow",
            AlreadyFinished => "body encoder already finished",
            LengthOverflow => "body exceeds declared Content-Length",
            IncompleteBody => "body shorter than declared Content-Length",
            InvalidTrailerName => "invalid HTTP trailer header name",
            InvalidTrailerValue => "invalid HTTP trailer header value",
            ForbiddenTrailer => "forbidden HTTP trailer header",
            InvalidFraming => "invalid outbound HTTP body framing",
        }
    );
    type EE = EncodeError;
    macro_rules! impl_encoder_policy {
        () => {
            #[doc = "Returns a copy of the encoder's policy."]
            #[inline(always)]
            pub const fn policy(&self) -> P {
                self.policy
            }
            #[doc = "Returns a shared reference to the encoder's policy without copying."]
            #[inline(always)]
            pub const fn policy_ref(&self) -> &P {
                &self.policy
            }
            #[doc = "Returns a mutable reference to the encoder's policy for in-place updates."]
            #[inline(always)]
            pub const fn policy_mut(&mut self) -> &mut P {
                &mut self.policy
            }
            #[doc = "Replaces the encoder's policy and returns `self`."]
            #[inline(always)]
            pub const fn set_policy(mut self, policy: P) -> Self {
                (self.policy = policy, self).1
            }
            #[doc = "Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes."]
            #[inline]
            pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EE> {
                self.frame_inner(payload, false)
            }
            #[doc = "Frames the final `payload` coalesced with `0\\r\\n\\r\\n` (when chunked), marking the encoder finished."]
            #[inline]
            pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EE> {
                self.frame_inner(payload, true)
            }
            #[doc = "Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished."]
            #[inline]
            pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EE> {
                self.finish_with_trailers_with_policy(trailers, out, |p, n, tb, name, val, has_us| p.check_trailer(n, tb, name, val, has_us))
            }
        };
    }
    impl From<SinkOverflow> for EE {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::SinkOverflow
        }
    }
    const SUFFIX_NONE: u8 = 0;
    const SUFFIX_CRLF: u8 = 1;
    const SUFFIX_FINAL_CHUNK: u8 = 2;
    const SUFFIX_EMPTY_FINAL: u8 = 3;
    #[inline(always)]
    const fn format_chunk_header(mut n: usize) -> ([u8; 18], u8) {
        let (mut hdr, mut pos) = ([0u8; 18], 16usize);
        if n == 0 {
            return (hdr, 18);
        }
        while n != 0 {
            pos -= 1;
            hdr[pos] = HEX_LOWER[n & 0xF];
            n >>= 4;
        }
        (hdr[16], hdr[17]) = (b'\r', b'\n');
        (hdr, pos as u8)
    }
    #[inline(always)]
    fn validate_outbound_trailer(count: usize, total_bytes: &mut usize, name: &[u8], value: &[u8], check: &mut (impl FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE> + ?Sized)) -> Result<usize, EE> {
        let has_us = crate::validate_token_name(name).ok_or(EE::InvalidTrailerName)?;
        bail_if!(!value_control_free(value), EE::InvalidTrailerValue);
        let line_len = name.len().checked_add(value.len()).and_then(|n| n.checked_add(4)).ok_or(EE::SinkOverflow)?;
        *total_bytes = total_bytes.checked_add(line_len).ok_or(EE::SinkOverflow)?;
        check(count, *total_bytes, name, value, has_us)?;
        Ok(line_len)
    }
    #[doc = "Returns the exact wire byte length of a single chunk frame for `payload_len` bytes (`0` when empty)."]
    #[inline(always)]
    pub const fn chunk_encoded_len(payload_len: usize) -> usize {
        if payload_len == 0 {
            0
        } else {
            ((usize::BITS - payload_len.leading_zeros()).div_ceil(4) as usize).saturating_add(4).saturating_add(payload_len)
        }
    }
    #[doc = "Stack-allocated, zero-copy HTTP/1.1 vectored body frame (`prefix` + `payload` + `suffix`)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
        #[doc = "Frames `payload` into stack-formatted prefix + borrowed payload + CRLF suffix slices."]
        #[inline(always)]
        pub const fn new(payload: &'a [u8]) -> Self {
            Self::build(payload, SUFFIX_NONE, SUFFIX_CRLF)
        }
        #[doc = "Frames the final `payload` coalesced with the terminating `0\\r\\n\\r\\n` chunk."]
        #[inline(always)]
        pub const fn new_final(payload: &'a [u8]) -> Self {
            Self::build(payload, SUFFIX_EMPTY_FINAL, SUFFIX_FINAL_CHUNK)
        }
        #[inline(always)]
        pub(crate) const fn raw(payload: &'a [u8]) -> Self {
            Self { hdr: [0u8; 18], hdr_start: 18, suffix_kind: SUFFIX_NONE, payload }
        }
        #[doc = "Returns the borrowed payload slice without copying."]
        #[inline(always)]
        pub const fn payload(&self) -> &'a [u8] {
            self.payload
        }
        #[doc = "Returns the trailing frame suffix slice respecting any prior [`Self::advance`]."]
        #[inline(always)]
        pub const fn suffix(&self) -> &'static [u8] {
            let raw: &'static [u8] = match self.suffix_kind & 0x03 {
                SUFFIX_CRLF => b"\r\n",
                SUFFIX_FINAL_CHUNK => b"\r\n0\r\n\r\n",
                SUFFIX_EMPTY_FINAL => b"0\r\n\r\n",
                _ => b"",
            };
            let off = (self.suffix_kind >> 2) as usize;
            if off >= raw.len() {
                b""
            } else {
                raw.split_at(off).1
            }
        }
        #[doc = "Returns `true` if this frame includes the terminating `0\\r\\n\\r\\n` chunk."]
        #[inline(always)]
        pub const fn is_final(&self) -> bool {
            (self.suffix_kind & 0x03) >= SUFFIX_FINAL_CHUNK
        }
        #[doc = "Returns `true` if this frame emits zero wire bytes."]
        #[inline(always)]
        pub const fn is_empty(&self) -> bool {
            self.wire_len() == 0
        }
        #[doc = "Returns the total framed wire length in bytes (`0` when empty)."]
        #[inline(always)]
        pub const fn wire_len(&self) -> usize {
            (18 - self.hdr_start as usize).saturating_add(self.payload.len()).saturating_add(self.suffix().len())
        }
        #[doc = "Advances this frame's cursor by `n` written bytes in O(1) across short `write_vectored` calls."]
        #[inline(always)]
        pub const fn advance(&mut self, mut n: usize) {
            let p = 18 - self.hdr_start as usize;
            let tp = if n < p { n } else { p };
            (self.hdr_start, n) = (self.hdr_start + tp as u8, n - tp);
            if n > 0 {
                let b = self.payload.len();
                let tb = if n < b { n } else { b };
                (self.payload, n) = (self.payload.split_at(tb).1, n - tb);
            }
            if n > 0 {
                let s = self.suffix().len();
                self.suffix_kind += (if n < s { n } else { s } as u8) << 2;
            }
        }
        #[doc = "Returns the stack-formatted `<hex-len>\\r\\n` prefix slice (empty for raw or empty frames)."]
        #[inline(always)]
        pub fn prefix(&self) -> &[u8] {
            &self.hdr[self.hdr_start as usize..]
        }
        #[doc = "Returns `[prefix, payload, suffix]` slices for zero-copy vectored writes."]
        #[inline(always)]
        pub fn slices(&self) -> [&[u8]; 3] {
            [self.prefix(), self.payload, self.suffix()]
        }
        #[doc = "Writes the entire remaining framed chunk into `dst`, returning `Some(wire_len)` or `None` if `dst` is too small."]
        #[inline]
        pub fn write_into(&self, dst: &mut [u8]) -> Option<usize> {
            let total = self.wire_len();
            if dst.len() < total {
                return None;
            }
            let (pre, pay, suf) = (self.prefix(), self.payload, self.suffix());
            let p = pre.len();
            dst[..p].copy_from_slice(pre);
            dst[p..p + pay.len()].copy_from_slice(pay);
            dst[p + pay.len()..total].copy_from_slice(suf);
            Some(total)
        }
        #[doc = "Returns `[IoSlice; 3]` ready for `std::io::Write::write_vectored`."]
        #[cfg(feature = "std")]
        #[inline(always)]
        pub fn io_slices(&self) -> [std::io::IoSlice<'_>; 3] {
            self.slices().map(std::io::IoSlice::new)
        }
    }
    #[doc = "Creates a zero-copy [`VectoredChunk`] frame for `payload`."]
    #[inline(always)]
    pub const fn frame_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> {
        VectoredChunk::new(payload)
    }
    #[doc = "Creates a zero-copy [`VectoredChunk`] coalescing `payload` with `0\\r\\n\\r\\n`."]
    #[inline(always)]
    pub const fn frame_final_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> {
        VectoredChunk::new_final(payload)
    }
    #[doc = "Derives RFC 9112 outbound response [`Framing`] from `version`, `status`, `method`, and optional `content_length`."]
    #[inline(always)]
    pub const fn outbound_response_framing(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Framing, EE> {
        bail_if!(version > 1 || status < 100 || status > 999 || (crate::forbids_response_framing(status, method) && content_length.is_some()), EE::InvalidFraming);
        Ok(if matches!(bh_resp_framing(status, None, method), BhFraming::NoBody) {
            Framing::NoBody
        } else if let Some(n) = content_length {
            Framing::ContentLength(n)
        } else if version == 1 {
            Framing::Chunked
        } else {
            Framing::CloseDelimited
        })
    }
    #[doc = "Derives RFC 9112 outbound request [`Framing`] from `version`, optional `content_length`, and `chunked` flag."]
    #[inline(always)]
    pub const fn outbound_request_framing(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Framing, EE> {
        bail_if!(version > 1 || (chunked && (version == 0 || content_length.is_some())), EE::InvalidFraming);
        Ok(if chunked {
            Framing::Chunked
        } else if let Some(n) = content_length {
            Framing::ContentLength(n)
        } else {
            Framing::NoBody
        })
    }
    #[cold]
    #[inline(never)]
    fn encode_chunk_fallback(hs: &[u8], data: &[u8], total: usize, out: &mut dyn ByteSink) -> Result<usize, EE> {
        write_atomic(out, |out| {
            out.reserve(total);
            out.try_extend_from_slice(hs)?;
            out.try_extend_from_slice(data)?;
            out.try_extend_from_slice(b"\r\n")?;
            Ok(())
        })
    }
    #[doc = "Writes a single HTTP/1.1 chunk (`<hex-len>\\r\\n<data>\\r\\n`) into `out` (`Ok(0)` when empty)."]
    #[inline]
    pub fn encode_chunk<S: ByteSink + ?Sized>(data: &[u8], out: &mut S) -> Result<usize, EE> {
        let len = data.len();
        if len == 0 {
            return Ok(0);
        }
        let (hdr, pos) = format_chunk_header(len);
        let hs = &hdr[pos as usize..];
        let total = hs.len().checked_add(len).and_then(|n| n.checked_add(2)).ok_or(EE::SinkOverflow)?;
        if out.is_unbounded() {
            out.reserve(total);
            out.try_extend_from_slice(hs)?;
            out.try_extend_from_slice(data)?;
            out.try_extend_from_slice(b"\r\n")?;
            return Ok(total);
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            dst[..hs.len()].copy_from_slice(hs);
            dst[hs.len()..hs.len() + len].copy_from_slice(data);
            (dst[total - 2], dst[total - 1]) = (b'\r', b'\n');
            return Ok(total);
        }
        encode_chunk_fallback(hs, data, total, &mut as_dyn_sink(out))
    }
    #[doc = "Writes the terminating empty chunk (`0\\r\\n\\r\\n`) with no trailers into `out`."]
    #[inline]
    pub fn encode_chunk_end<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, EE> {
        out.try_extend_from_slice(b"0\r\n\r\n")?;
        Ok(5)
    }
    #[inline]
    fn write_trailer_line_to<S: ByteSink + ?Sized>(out: &mut S, name: &[u8], value: &[u8], line_len: usize) -> Result<(), EE> {
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(line_len)
        {
            let nl = name.len();
            dst[..nl].copy_from_slice(name);
            dst[nl] = b':';
            dst[nl + 1] = b' ';
            if !value.is_empty() {
                dst[nl + 2..nl + 2 + value.len()].copy_from_slice(value);
            }
            dst[line_len - 2] = b'\r';
            dst[line_len - 1] = b'\n';
            return Ok(());
        }
        out.try_extend_from_slice(name)?;
        out.try_extend_from_slice(b": ")?;
        if !value.is_empty() {
            out.try_extend_from_slice(value)?;
        }
        out.try_extend_from_slice(b"\r\n")?;
        Ok(())
    }
    #[doc(hidden)]
    #[inline]
    pub fn encode_chunk_end_with_trailers_checked<'a, S: ByteSink + ?Sized, F: FnMut(usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(
        trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F,
    ) -> Result<usize, EE> {
        let mut iter = trailers.into_iter();
        let Some(first) = iter.next() else { return encode_chunk_end(out) };
        let (lo, _) = iter.size_hint();
        let est = 9usize.saturating_add(first.0.len()).saturating_add(first.1.len()).saturating_add(lo.min(1024).saturating_mul(32)).min(64 * 1024);
        let start = out.len();
        out.reserve(est);
        let res = (|| -> Result<(), EE> {
            out.try_extend_from_slice(b"0\r\n")?;
            let mut total_bytes = 0usize;
            let line_len = validate_outbound_trailer(1, &mut total_bytes, first.0, first.1, &mut check)?;
            write_trailer_line_to(out, first.0, first.1, line_len)?;
            for (idx, (name, value)) in iter.enumerate() {
                let line_len = validate_outbound_trailer(idx + 2, &mut total_bytes, name, value, &mut check)?;
                write_trailer_line_to(out, name, value, line_len)?;
            }
            out.try_extend_from_slice(b"\r\n")?;
            Ok(())
        })();
        match res {
            Ok(()) => Ok(out.len() - start),
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }
    #[doc = "Writes the terminating chunk (`0\\r\\n`), validated RFC 9110 trailer lines, and final `\\r\\n` into `out`."]
    #[inline]
    pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EE> {
        encode_chunk_end_with_trailers_checked(trailers, out, |_, _, _, _, _| Ok(()))
    }
    #[doc = "Zero-copy, stack-allocated vectored HTTP/1.1 trailer frame (`[prefix, name, sep, value, suffix]`)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct VectoredTrailer<'a> {
        parts: [&'a [u8]; 5],
    }
    impl<'a> VectoredTrailer<'a> {
        #[inline(always)]
        const fn empty() -> Self {
            Self { parts: [b""; 5] }
        }
        #[inline(always)]
        const fn literal(lit: &'static [u8]) -> Self {
            Self { parts: [lit, b"", b"", b"", b""] }
        }
        #[inline(always)]
        const fn line(prefix: &'static [u8], name: &'a [u8], value: &'a [u8], suffix: &'static [u8]) -> Self {
            Self { parts: [prefix, name, b": ", value, suffix] }
        }
        #[doc = "Returns the 5 borrowed byte slices (`[prefix, name, sep, value, suffix]`)."]
        #[inline(always)]
        pub const fn slices(&self) -> [&'a [u8]; 5] {
            self.parts
        }
        #[doc = "Returns `[IoSlice; 5]` ready for `std::io::Write::write_vectored`."]
        #[cfg(feature = "std")]
        #[inline(always)]
        pub fn io_slices(&self) -> [std::io::IoSlice<'a>; 5] {
            self.parts.map(std::io::IoSlice::new)
        }
        #[doc = "Returns remaining unconsumed wire byte length in this frame."]
        #[inline(always)]
        pub const fn wire_len(&self) -> usize {
            self.parts[0].len() + self.parts[1].len() + self.parts[2].len() + self.parts[3].len() + self.parts[4].len()
        }
        #[doc = "Returns `true` when all bytes in this frame have been consumed."]
        #[inline(always)]
        pub const fn is_empty(&self) -> bool {
            self.wire_len() == 0
        }
        #[doc = "Advances this frame's cursor by `n` written bytes in O(1) across short writes."]
        #[inline(always)]
        pub const fn advance(&mut self, mut n: usize) {
            let mut i = 0;
            while i < 5 && n > 0 {
                let len = self.parts[i].len();
                (self.parts[i], n) = if n >= len { (b"".as_slice(), n - len) } else { (self.parts[i].split_at(n).1, 0) };
                i += 1;
            }
        }
        #[doc = "Writes as many remaining bytes as fit into `dst`, advancing the cursor, and returns bytes written."]
        #[inline]
        pub fn write_to(&mut self, dst: &mut [u8]) -> usize {
            let mut written = 0usize;
            for p in &mut self.parts {
                if p.is_empty() {
                    continue;
                }
                let avail = dst.len() - written;
                if avail == 0 {
                    break;
                }
                let n = p.len().min(avail);
                dst[written..written + n].copy_from_slice(&p[..n]);
                written += n;
                *p = &p[n..];
                if n < avail {
                    continue;
                }
                if !p.is_empty() {
                    break;
                }
            }
            written
        }
        #[doc = "Writes as many remaining bytes as fit into `out` without failing on small sinks, advancing the cursor."]
        #[inline]
        pub fn write_partial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> usize {
            let mut written = 0usize;
            for p in &mut self.parts {
                if p.is_empty() {
                    continue;
                } else if out.try_extend_from_slice(p).is_ok() {
                    (written, *p) = (written + p.len(), b"");
                    continue;
                }
                let mut pushed = 0usize;
                if p.len() > 1 {
                    let mut step = 1usize << (usize::BITS - 1 - (p.len() - 1).leading_zeros());
                    while step > 0 {
                        if pushed + step < p.len() && out.try_extend_from_slice(&p[pushed..pushed + step]).is_ok() {
                            pushed += step;
                        }
                        step >>= 1;
                    }
                }
                *p = &p[pushed..];
                return written + pushed;
            }
            written
        }
    }
    const RT_FINISHED: u8 = 1;
    const RT_VALIDATED: u8 = 2;
    #[doc = "Resumable, zero-allocation outbound chunked trailer encoder for fixed/small-buffer sinks and vectored I/O."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ResumableTrailerEncoder<'a, P = ()> {
        trailers: &'a [(&'a [u8], &'a [u8])],
        index: usize,
        wire_written: u64,
        current: VectoredTrailer<'a>,
        flags: u8,
        policy: P,
    }
    impl<'a> ResumableTrailerEncoder<'a, ()> {
        #[doc = "Creates a new resumable outbound trailer encoder over `trailers` with default syntax validation."]
        #[inline(always)]
        pub const fn new(trailers: &'a [(&'a [u8], &'a [u8])]) -> Self {
            Self::with_policy(trailers, ())
        }
    }
    impl<'a, P: EncodePolicy> ResumableTrailerEncoder<'a, P> {
        #[doc = "Creates a new resumable outbound trailer encoder over `trailers` enforcing `policy`."]
        #[inline(always)]
        pub const fn with_policy(trailers: &'a [(&'a [u8], &'a [u8])], policy: P) -> Self {
            Self { trailers, index: 0, wire_written: 0, current: VectoredTrailer::empty(), flags: 0, policy }
        }
        #[doc = "Returns `true` once the terminating `0\\r\\n...\\r\\n` trailer block has been fully emitted."]
        #[inline(always)]
        pub const fn is_finished(&self) -> bool {
            (self.flags & RT_FINISHED) != 0
        }
        #[doc = "Returns total wire bytes written so far by [`Self::step`] / [`Self::write_to`]."]
        #[inline(always)]
        pub const fn wire_written(&self) -> u64 {
            self.wire_written
        }
        #[inline]
        fn validate_all(&mut self) -> Result<(), EE> {
            let (mut tb, p) = (0usize, &self.policy);
            for (i, &(n, v)) in self.trailers.iter().enumerate() {
                validate_outbound_trailer(i + 1, &mut tb, n, v, &mut |c, t, nm, vl, us| p.check_trailer(c, t, nm, vl, us))?;
            }
            self.flags |= RT_VALIDATED;
            Ok(())
        }
        #[inline]
        fn load_next(&mut self) -> Result<bool, EE> {
            if !self.current.is_empty() {
                return Ok(true);
            } else if self.is_finished() {
                return Ok(false);
            } else if (self.flags & RT_VALIDATED) == 0 {
                self.validate_all()?;
            }
            if self.trailers.is_empty() {
                (self.current, self.index) = (VectoredTrailer::literal(b"0\r\n\r\n"), 1);
                return Ok(true);
            } else if self.index >= self.trailers.len() {
                self.flags |= RT_FINISHED;
                return Ok(false);
            }
            let ((n, v), pre, suf) =
                (self.trailers[self.index], if self.index == 0 { b"0\r\n".as_slice() } else { b"".as_slice() }, if self.index + 1 == self.trailers.len() { b"\r\n\r\n".as_slice() } else { b"\r\n".as_slice() });
            (self.index, self.current) = (self.index + 1, VectoredTrailer::line(pre, n, v, suf));
            Ok(true)
        }
        #[doc = "Returns the next validated [`VectoredTrailer`] frame, or `Ok(None)` when finished."]
        #[inline]
        pub fn next_vectored(&mut self) -> Result<Option<VectoredTrailer<'a>>, EE> {
            if !self.load_next()? {
                return Ok(None);
            }
            let f = self.current;
            (self.current, self.wire_written) = (VectoredTrailer::empty(), self.wire_written.saturating_add(f.wire_len() as u64));
            if self.index >= self.trailers.len() {
                self.flags |= RT_FINISHED;
            }
            Ok(Some(f))
        }
        #[doc = "Streams validated trailer bytes incrementally into `out` without failing on small sinks."]
        #[inline]
        pub fn step<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> {
            let mut total = 0usize;
            while self.load_next()? {
                let n = self.current.write_partial(out);
                (total, self.wire_written) = (total + n, self.wire_written.saturating_add(n as u64));
                if !self.current.is_empty() {
                    return Ok(total);
                } else if self.index >= self.trailers.len() {
                    self.flags |= RT_FINISHED;
                    return Ok(total);
                }
            }
            Ok(total)
        }
        #[doc = "Streams validated trailer bytes incrementally into `dst`, returning bytes written."]
        #[inline]
        pub fn write_to(&mut self, dst: &mut [u8]) -> Result<usize, EE> {
            self.step(&mut SliceSink::new(dst))
        }
    }
    #[doc(hidden)]
    pub trait EncodePolicy: Copy {
        #[doc = "Validates one outbound trailer `(count, total_bytes, name, value, has_underscore)` after syntax checks."]
        fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EE>;
    }
    impl EncodePolicy for () {
        #[inline(always)]
        fn check_trailer(&self, _: usize, _: usize, _: &[u8], _: &[u8], _: bool) -> Result<(), EE> {
            Ok(())
        }
    }
    #[doc = "Stateful, zero-allocation HTTP/1.1 chunked transfer-encoding writer parameterized by [`EncodePolicy`]."]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ChunkedEncoder<P = ()> {
        payload_written: u64,
        wire_written: u64,
        finished: bool,
        policy: P,
    }
    impl ChunkedEncoder<()> {
        #[doc = "Creates a new chunked encoder."]
        #[inline(always)]
        pub const fn new() -> Self {
            Self::with_policy(())
        }
    }
    impl<P: Copy> ChunkedEncoder<P> {
        #[doc = "Replaces the active encoding policy with `policy`, returning the updated encoder and previous policy."]
        #[inline(always)]
        pub const fn swap_policy<Q>(self, policy: Q) -> (ChunkedEncoder<Q>, P) {
            let Self { payload_written, wire_written, finished, policy: old } = self;
            (ChunkedEncoder { payload_written, wire_written, finished, policy }, old)
        }
    }
    impl<P: EncodePolicy> ChunkedEncoder<P> {
        #[doc = "Creates a new chunked encoder with the given trailer [`EncodePolicy`]."]
        #[inline(always)]
        pub const fn with_policy(policy: P) -> Self {
            Self { payload_written: 0, wire_written: 0, finished: false, policy }
        }
        impl_encoder_policy!();
        #[doc = "Resets the encoder for reuse on a new message while preserving policy."]
        #[inline(always)]
        pub fn reset(&mut self) {
            (self.payload_written, self.wire_written, self.finished) = (0, 0, false);
        }
        #[doc = "Writes the terminating `0\\r\\n\\r\\n` frame into `out`, marking the encoder finished."]
        #[inline(always)]
        pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> {
            if self.finished {
                Err(EE::AlreadyFinished)
            } else {
                self.commit_finish(encode_chunk_end(out))
            }
        }
        #[doc(hidden)]
        #[inline(always)]
        pub fn finish_with_trailers_with_policy<'a, S: ByteSink + ?Sized, F: FnMut(&P, usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(
            &mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F,
        ) -> Result<usize, EE> {
            if self.finished {
                return Err(EE::AlreadyFinished);
            }
            let policy = &self.policy;
            let n = encode_chunk_end_with_trailers_checked(trailers, out, |c, tb, name, val, has_us| check(policy, c, tb, name, val, has_us))?;
            (self.wire_written, self.finished) = (self.wire_written + n as u64, true);
            Ok(n)
        }
        #[doc = "Transitions this encoder into finished state and returns a [`ResumableTrailerEncoder`]."]
        #[inline(always)]
        pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EE> {
            bail_if!(self.finished, EE::AlreadyFinished);
            self.finished = true;
            Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy))
        }
        #[doc = "Returns remaining payload size bounds (`0..=0` once finished, otherwise `0..`)."]
        #[inline(always)]
        pub const fn size_hint(&self) -> SizeHint {
            if self.finished {
                SizeHint::with_exact(0)
            } else {
                SizeHint::new(0, None)
            }
        }
        #[doc = "Encodes `data` as one chunk frame into `out`, returning wire bytes written."]
        #[inline(always)]
        pub fn write_chunk<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> {
            bail_if!(self.finished, EE::AlreadyFinished);
            let n = encode_chunk(data, out)?;
            (self.payload_written, self.wire_written) = (self.payload_written + data.len() as u64, self.wire_written + n as u64);
            Ok(n)
        }
        #[inline(always)]
        fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EE> {
            bail_if!(self.finished, EE::AlreadyFinished);
            let frame = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) };
            (self.payload_written, self.wire_written, self.finished) = (self.payload_written + payload.len() as u64, self.wire_written + frame.wire_len() as u64, self.finished | is_final);
            Ok(frame)
        }
        #[inline(always)]
        fn commit_finish(&mut self, n: Result<usize, EE>) -> Result<usize, EE> {
            let n = n?;
            (self.wire_written, self.finished) = (self.wire_written + n as u64, true);
            Ok(n)
        }
        #[doc = "Returns total unframed payload bytes written so far."]
        #[inline(always)]
        pub const fn total_payload(&self) -> u64 {
            self.payload_written
        }
        #[doc = "Returns total framed wire bytes written so far."]
        #[inline(always)]
        pub const fn wire_written(&self) -> u64 {
            self.wire_written
        }
        #[doc = "Returns `true` once the terminating `0\\r\\n...\\r\\n` block has been written."]
        #[inline(always)]
        pub const fn is_finished(&self) -> bool {
            self.finished
        }
    }
    #[doc = "Stateful, zero-allocation HTTP/1.1 `Content-Length` body framing helper."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ClEncoder {
        remaining: u64,
        written: u64,
    }
    impl ClEncoder {
        #[doc = "Creates a new `Content-Length` encoder expecting exactly `content_length` bytes."]
        #[inline(always)]
        pub const fn new(content_length: u64) -> Self {
            Self { remaining: content_length, written: 0 }
        }
        #[doc = "Resets the encoder for a new `content_length` byte body."]
        #[inline(always)]
        pub fn reset(&mut self, content_length: u64) {
            *self = Self::new(content_length);
        }
        #[doc = "Writes `data` into `out`, rejecting writes that would exceed `Content-Length`."]
        #[inline(always)]
        pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> {
            let len = data.len() as u64;
            bail_if!(len > self.remaining, EE::LengthOverflow);
            if !data.is_empty() {
                out.try_extend_from_slice(data)?;
                (self.remaining, self.written) = (self.remaining - len, self.written + len);
            }
            Ok(data.len())
        }
        #[doc = "Returns the number of payload bytes still expected."]
        #[inline(always)]
        pub const fn remaining(&self) -> u64 {
            self.remaining
        }
        #[doc = "Returns total payload bytes written so far."]
        #[inline(always)]
        pub const fn total_written(&self) -> u64 {
            self.written
        }
        #[doc = "Returns `true` when all declared `Content-Length` bytes have been written."]
        #[inline(always)]
        pub const fn is_finished(&self) -> bool {
            self.remaining == 0
        }
        #[doc = "Verifies that all declared `Content-Length` bytes have been written."]
        #[inline(always)]
        pub const fn finish(&self) -> Result<(), EE> {
            if self.remaining == 0 {
                Ok(())
            } else {
                Err(EE::IncompleteBody)
            }
        }
        #[doc = "Returns exact remaining payload size bounds."]
        #[inline(always)]
        pub const fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.remaining)
        }
    }
    const BE_NO_BODY: u8 = 0;
    const BE_CL: u8 = 1;
    const BE_CHUNKED: u8 = 2;
    const BE_CLOSE: u8 = 3;
    const BE_KIND_MASK: u8 = 3;
    const BE_FINISHED: u8 = 4;
    #[doc = "Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`] parameterized by [`EncodePolicy`]."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BodyEncoder<P = ()> {
        a: u64,
        b: u64,
        state: u8,
        policy: P,
    }
    const _: () = assert!(core::mem::size_of::<BodyEncoder<()>>() <= 24);
    impl BodyEncoder<()> {
        #[doc = "Creates a new unified body encoder for `framing`."]
        #[inline(always)]
        pub const fn new(framing: Framing) -> Self {
            Self::with_policy(framing, ())
        }
        #[doc = "Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`]."]
        #[inline(always)]
        pub const fn for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EE> {
            Self::for_response_with_policy(version, status, method, content_length, ())
        }
        #[doc = "Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`]."]
        #[inline(always)]
        pub const fn for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EE> {
            Self::for_request_with_policy(version, content_length, chunked, ())
        }
    }
    impl<P: Copy> BodyEncoder<P> {
        #[doc = "Replaces the active encoding policy with `policy`, returning the updated encoder and previous policy."]
        #[inline(always)]
        pub const fn swap_policy<Q>(self, policy: Q) -> (BodyEncoder<Q>, P) {
            let Self { a, b, state, policy: old } = self;
            (BodyEncoder { a, b, state, policy }, old)
        }
    }
    impl<P: EncodePolicy> BodyEncoder<P> {
        #[inline(always)]
        const fn init_state(framing: Framing) -> (u64, u64, u8) {
            match framing {
                Framing::NoBody => (0, 0, BE_NO_BODY),
                Framing::ContentLength(n) => (0, n, BE_CL),
                Framing::Chunked => (0, 0, BE_CHUNKED),
                Framing::CloseDelimited => (0, 0, BE_CLOSE),
            }
        }
        #[inline(always)]
        const fn kind(&self) -> u8 {
            self.state & BE_KIND_MASK
        }
        #[cfg(feature = "std")]
        #[inline(always)]
        pub(crate) const fn is_chunked(&self) -> bool {
            self.kind() == BE_CHUNKED
        }
        #[cfg(feature = "std")]
        #[inline(always)]
        pub(crate) fn check_raw_write(&self, len: usize) -> Result<(), EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            match self.kind() {
                BE_NO_BODY if len > 0 => Err(EE::LengthOverflow),
                BE_CL if (len as u64) > self.b => Err(EE::LengthOverflow),
                _ => Ok(()),
            }
        }
        #[cfg(feature = "std")]
        #[inline(always)]
        pub(crate) fn account_raw_write(&mut self, len: usize) {
            let n = len as u64;
            match self.kind() {
                BE_CL => (self.a, self.b) = (self.a + n, self.b - n),
                BE_CLOSE => self.a += n,
                _ => {}
            }
        }
        #[cfg(feature = "std")]
        #[inline(always)]
        pub(crate) fn write_small_chunk(&mut self, payload: &[u8], is_final: bool, dst: &mut [u8]) -> Result<usize, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            let frame = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) };
            let total = frame.write_into(dst).unwrap_or(0);
            (self.a, self.b) = (self.a + payload.len() as u64, self.b + total as u64);
            if is_final {
                self.state |= BE_FINISHED;
            }
            Ok(total)
        }
        #[cfg(feature = "std")]
        #[inline(always)]
        pub(crate) fn begin_vectored_chunk(&mut self, payload_len: usize) -> Result<([u8; 18], u8, usize), EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            let (hdr, hdr_start) = format_chunk_header(payload_len);
            let hdr_len = 18 - usize::from(hdr_start);
            let wire_len = hdr_len.checked_add(payload_len).and_then(|n| n.checked_add(2)).ok_or(EE::SinkOverflow)?;
            (self.a, self.b) = (self.a + payload_len as u64, self.b + wire_len as u64);
            Ok((hdr, hdr_start, wire_len))
        }
        #[cfg(feature = "std")]
        #[inline]
        pub(crate) fn validate_and_finish_trailers<'a>(&mut self, trailers: &[(&'a [u8], &'a [u8])]) -> Result<usize, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            bail_if!(self.kind() != BE_CHUNKED, EE::InvalidFraming);
            let policy = &self.policy;
            let mut total_bytes = 0usize;
            for (idx, &(name, value)) in trailers.iter().enumerate() {
                let _ = validate_outbound_trailer(idx + 1, &mut total_bytes, name, value, &mut |cnt, tb, n, v, has_us| policy.check_trailer(cnt, tb, n, v, has_us))?;
            }
            let wire_len = total_bytes.checked_add(5).ok_or(EE::SinkOverflow)?;
            (self.b, self.state) = (self.b + wire_len as u64, self.state | BE_FINISHED);
            Ok(wire_len)
        }
        #[doc = "Creates a new unified body encoder for `framing` and trailer [`EncodePolicy`]."]
        #[inline(always)]
        pub const fn with_policy(framing: Framing, policy: P) -> Self {
            let (a, b, state) = Self::init_state(framing);
            Self { a, b, state, policy }
        }
        #[doc = "Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`] with `policy`."]
        #[inline(always)]
        pub const fn for_response_with_policy(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, policy: P) -> Result<Self, EE> {
            match outbound_response_framing(version, status, method, content_length) {
                Ok(f) => Ok(Self::with_policy(f, policy)),
                Err(e) => Err(e),
            }
        }
        #[doc = "Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`] with `policy`."]
        #[inline(always)]
        pub const fn for_request_with_policy(version: u8, content_length: Option<u64>, chunked: bool, policy: P) -> Result<Self, EE> {
            match outbound_request_framing(version, content_length, chunked) {
                Ok(f) => Ok(Self::with_policy(f, policy)),
                Err(e) => Err(e),
            }
        }
        impl_encoder_policy!();
        #[doc = "Resets the encoder for a new `framing` mode while preserving policy."]
        #[inline(always)]
        pub fn reset(&mut self, framing: Framing) {
            (self.a, self.b, self.state) = Self::init_state(framing);
        }
        #[inline]
        fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            let frame = match self.kind() {
                BE_CHUNKED => {
                    let f = if is_final { VectoredChunk::new_final(payload) } else { VectoredChunk::new(payload) };
                    (self.a, self.b) = (self.a + payload.len() as u64, self.b + f.wire_len() as u64);
                    f
                }
                BE_NO_BODY if !payload.is_empty() => return Err(EE::LengthOverflow),
                BE_NO_BODY => VectoredChunk::raw(b""),
                BE_CL => {
                    let len = payload.len() as u64;
                    bail_if!(len > self.b, EE::LengthOverflow);
                    bail_if!(is_final && len < self.b, EE::IncompleteBody);
                    (self.a, self.b) = (self.a + len, self.b - len);
                    VectoredChunk::raw(payload)
                }
                _ => {
                    self.a += payload.len() as u64;
                    VectoredChunk::raw(payload)
                }
            };
            if is_final {
                self.state |= BE_FINISHED;
            }
            Ok(frame)
        }
        #[doc = "Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written."]
        #[inline]
        pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            match self.kind() {
                BE_NO_BODY if !data.is_empty() => Err(EE::LengthOverflow),
                BE_NO_BODY => Ok(0),
                BE_CL => {
                    let len = data.len() as u64;
                    bail_if!(len > self.b, EE::LengthOverflow);
                    if !data.is_empty() {
                        out.try_extend_from_slice(data)?;
                        (self.a, self.b) = (self.a + len, self.b - len);
                    }
                    Ok(data.len())
                }
                BE_CHUNKED => {
                    let n = encode_chunk(data, out)?;
                    (self.a, self.b) = (self.a + data.len() as u64, self.b + n as u64);
                    Ok(n)
                }
                _ => {
                    if !data.is_empty() {
                        out.try_extend_from_slice(data)?;
                        self.a += data.len() as u64;
                    }
                    Ok(data.len())
                }
            }
        }
        #[doc = "Finishes the body (writing `0\\r\\n\\r\\n` for chunked, or checking `Content-Length` completion)."]
        #[inline]
        pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            let n = match self.kind() {
                BE_CHUNKED => {
                    let n = encode_chunk_end(out)?;
                    self.b += n as u64;
                    n
                }
                BE_CL => {
                    bail_if!(self.b != 0, EE::IncompleteBody);
                    0
                }
                _ => 0,
            };
            self.state |= BE_FINISHED;
            Ok(n)
        }
        #[doc(hidden)]
        #[inline]
        pub fn finish_with_trailers_with_policy<'a, S: ByteSink + ?Sized, F: FnMut(&P, usize, usize, &[u8], &[u8], bool) -> Result<(), EE>>(
            &mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F,
        ) -> Result<usize, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            if self.kind() == BE_CHUNKED {
                let policy = &self.policy;
                let n = encode_chunk_end_with_trailers_checked(trailers, out, |cnt, tb, name, val, has_us| check(policy, cnt, tb, name, val, has_us))?;
                (self.b, self.state) = (self.b + n as u64, self.state | BE_FINISHED);
                Ok(n)
            } else if trailers.into_iter().next().is_some() {
                Err(EE::InvalidFraming)
            } else {
                self.finish(out)
            }
        }
        #[doc = "Transitions a chunked [`BodyEncoder`] into finished state and returns a [`ResumableTrailerEncoder`]."]
        #[inline(always)]
        pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EE> {
            bail_if!(self.is_finished(), EE::AlreadyFinished);
            bail_if!(self.kind() != BE_CHUNKED, EE::InvalidFraming);
            self.state |= BE_FINISHED;
            Ok(ResumableTrailerEncoder::with_policy(trailers, self.policy))
        }
        #[doc = "Returns remaining payload size bounds."]
        #[inline(always)]
        pub const fn size_hint(&self) -> SizeHint {
            if self.is_finished() {
                return SizeHint::with_exact(0);
            }
            match self.kind() {
                BE_NO_BODY => SizeHint::with_exact(0),
                BE_CL => SizeHint::with_exact(self.b),
                _ => SizeHint::new(0, None),
            }
        }
        #[doc = "Returns the active [`Framing`] mode of this encoder."]
        #[inline(always)]
        pub const fn framing(&self) -> Framing {
            match self.kind() {
                BE_NO_BODY => Framing::NoBody,
                BE_CL => Framing::ContentLength(self.a + self.b),
                BE_CHUNKED => Framing::Chunked,
                _ => Framing::CloseDelimited,
            }
        }
        #[doc = "Returns total unframed payload bytes written so far."]
        #[inline(always)]
        pub const fn total_payload(&self) -> u64 {
            self.a
        }
        #[doc = "Returns total wire bytes written so far (including chunked framing overhead)."]
        #[inline(always)]
        pub const fn wire_written(&self) -> u64 {
            if self.kind() == BE_CHUNKED {
                self.b
            } else {
                self.a
            }
        }
        #[doc = "Returns `true` when the outbound body has been explicitly finished."]
        #[inline(always)]
        pub const fn is_finished(&self) -> bool {
            (self.state & BE_FINISHED) != 0
        }
    }
}

use {BodyError as BE, ChunkPullState as PS};
type R<T> = Result<T, BodyError>;
define_body_error!(
    /// Errors returned by the syntax-level HTTP body decoders.
    BodyError {
        Incomplete => "incomplete HTTP body",
        MalformedChunkSize => "malformed chunk size",
        ChunkSizeOverflow => "chunk size overflow",
        MalformedChunkExtension => "malformed chunk extension",
        MissingChunkTerminator => "missing chunk terminator",
        MalformedTrailer => "malformed trailer",
        BodyTooLarge => "body exceeds configured maximum size",
        MalformedContentLength => "malformed Content-Length header",
        FramingConflict => "conflicting HTTP body framing headers",
        OverheadTooLarge => "chunked framing overhead exceeds limit",
        ExpectationFailed => "unsupported HTTP Expect header (417 Expectation Failed)",
    }
);
define_config_builders!(
    /// Secure-by-default limits for body decoding.
    BodyConfig {
        max_body: u64 = 16 * 1024 * 1024 => with_max_body : "Maximum decoded body size in bytes (default: 16 MiB).",
        max_extension: usize = 1024 => with_max_extension : "Maximum chunk-extension byte length per chunk (default: 1024).",
        max_total_ext_bytes: usize = 16 * 1024 => with_max_total_ext_bytes : "Maximum cumulative chunk-extension bytes across an entire chunked body (default: 16 KiB).",
        strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
        max_trailers: usize = 64 => with_max_trailers : "Maximum number of trailer header lines (default: 64).",
        max_trailer_line: usize = 8192 => with_max_trailer_line : "Maximum byte length of a single trailer line excluding line terminator (default: 8192).",
        max_total_trailer_bytes: usize = 16 * 1024 => with_max_total_trailer_bytes : "Maximum cumulative byte length of all trailer lines across a chunked body (default: 16 KiB).",
        allow_te_list: bool = false => with_allow_te_list : "Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).",
    }
);
#[doc = "Remaining decoded/outbound body payload size bounds (`lower`..=`upper`)."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SizeHint {
    #[doc = "Guaranteed minimum remaining payload bytes."]
    pub lower: u64,
    #[doc = "Optional guaranteed maximum remaining payload bytes."]
    pub upper: Option<u64>,
}
impl SizeHint {
    #[doc = "Creates a new [`SizeHint`] with explicit `lower` and optional `upper` bounds."]
    #[inline(always)]
    pub const fn new(lower: u64, upper: Option<u64>) -> Self {
        Self { lower, upper }
    }
    #[doc = "Creates an exact [`SizeHint`] where `lower == upper == Some(exact)`."]
    #[inline(always)]
    pub const fn with_exact(exact: u64) -> Self {
        Self { lower: exact, upper: Some(exact) }
    }
    #[doc = "Returns the lower bound of remaining payload bytes."]
    #[inline(always)]
    pub const fn lower(&self) -> u64 {
        self.lower
    }
    #[doc = "Returns the optional upper bound of remaining payload bytes."]
    #[inline(always)]
    pub const fn upper(&self) -> Option<u64> {
        self.upper
    }
    #[doc = "Returns `Some(n)` if `lower == upper == Some(n)`, otherwise `None`."]
    #[inline(always)]
    pub const fn exact(&self) -> Option<u64> {
        match self.upper {
            Some(u) if u == self.lower => Some(u),
            _ => None,
        }
    }
}
doc_struct_enum!(#[doc = "One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum Step<'a> {
    Data => "Decoded payload slice and total wire bytes consumed." { data: &'a [u8] => "Zero-copy slice of decoded body bytes.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
    End => "Body finished; carries raw trailer block slice and total wire bytes consumed." {
        trailers: &'a [u8] => "Raw validated trailer block slice (empty if none).",
        consumed: usize => "Number of input bytes to advance past the body terminator.",
    }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input bytes already consumed before stalling.", }
});
#[doc = "Outcome of a zero-copy vectored batch decode call on [`BodyDecoder::decode_batch_slices`] or `BodyDecoder::decode_batch_io_slices`."]
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BatchDecodeStep<'a> {
    #[doc = "Number of non-empty body data slices written into the caller's output slice array."]
    pub slices: usize,
    #[doc = "Total wire bytes consumed from the input buffer."]
    pub consumed: usize,
    #[doc = "Raw validated trailer block slice when `finished` is `true` (empty otherwise)."]
    pub trailers: &'a [u8],
    #[doc = "`true` when the body reached its framing end within the input buffer."]
    pub finished: bool,
}
doc_struct_enum!(#[doc = "Outcome of a bounded [`BodyDecoder::drain`] call."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum DrainStep {
    Done => "Body finished cleanly within the drain budget; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
    Incomplete => "More input bytes are needed to finish draining; advance caller buffer by `consumed`." { consumed: usize => "Total input wire bytes consumed from `buf`.", }
    LimitExceeded => "Drain budget was exhausted (or body is close-delimited / errored) before completion; close the connection." { consumed: usize => "Total input wire bytes consumed from `buf` before stopping.", }
});
doc_struct_enum!(#[doc = "One step from [`InPlaceChunkedDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum InPlaceStep {
    Incomplete => "Need more input bytes; decoded payload is compacted into `&buf[..written]`." {
        written: usize => "Decoded payload bytes compacted at the start of the buffer.",
        consumed: usize => "Input wire bytes consumed from the start of the buffer.",
    }
    End => "Body finished; payload is in `&buf[..written]` and raw trailers in `&buf[trailers_start..trailers_end]`." {
        written: usize => "Decoded payload bytes compacted at the start of the buffer.",
        consumed: usize => "Total input wire bytes consumed from the buffer.",
        trailers_start: usize => "Start byte offset of raw trailers in the buffer.",
        trailers_end: usize => "End byte offset of raw trailers in the buffer.",
    }
});
#[doc = "Result of buffered chunked decoding with `consumed` bytes and raw `trailers` slice."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedChunked<'a> {
    #[doc = "Total wire bytes consumed from the input buffer."]
    pub consumed: usize,
    #[doc = "Raw validated trailer block slice (empty if none)."]
    pub trailers: &'a [u8],
}
#[doc = "One parsed HTTP trailer header (`name` and OWS-trimmed `value`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Trailer<'a> {
    #[doc = "Trailer field name bytes."]
    pub name: &'a [u8],
    #[doc = "OWS-trimmed trailer field value bytes."]
    pub value: &'a [u8],
}
/// Result of one-shot in-place chunked decoding with decoded body, consumed, and trailer offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
impl_body_policy!(
    BodyConfig,
    BodyError,
    |s| s,
    |s, buf, pos, nc| if nc > s.max_trailers {
        Err(BE::MalformedTrailer)
    } else {
        scan_trailer_line(buf, pos, s.strict_crlf, s.max_trailer_line)
    },
    |s, buf, pos, eol, nc| {
        bail_if!(nc > s.max_trailers || eol - pos > s.max_trailer_line, BE::MalformedTrailer);
        let col = find_colon_swar(&buf[pos..eol]);
        bail_if!(col == 0 || col >= eol - pos, BE::MalformedTrailer);
        Ok(col)
    },
    |_s, _n| true,
    |s, headers, version| framing_keep_alive_expect_from_pairs(
        headers.into_iter().map(|h| Ok(h.into_header_pair())),
        version,
        None,
        Framing::NoBody,
        s.allow_te_list,
        s.max_body
    ),
    |s, headers, version, code, method| wrap_response_framing_ka(code, method, s.max_body, |lim| {
        framing_and_keep_alive_from_pairs(
            headers.into_iter().map(|h| Ok(h.into_header_pair())),
            version,
            Some(code),
            Framing::CloseDelimited,
            s.allow_te_list,
            lim,
        )
    }),
    max_name: |s| s.max_trailer_line,
    ctl: false
);
define_decode_wrappers!(BodyConfig, BodyError, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_with_trailer_cb, decode_chunked_in_place);
/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;
macro_rules! define_chunked_wrapper {
    ($(#[$m:meta])* $name:ident { $($step:tt)* }) => {
        $(#[$m])*
        #[derive(Clone, Debug)]
        pub struct $name<P = BodyConfig> {
            core: ChunkedPullCore,
            config: P,
        }
        impl<P: BodyPolicy> $name<P> {
            /// Creates a new decoder with the given configuration.
            #[inline(always)]
            pub const fn new(config: P) -> Self {
                Self { core: ChunkedPullCore::new(), config }
            }
            /// Resets the decoder to its initial state while preserving configuration.
            #[inline(always)]
            pub fn reset(&mut self) {
                self.core.reset();
            }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)]
            pub fn total_decoded(&self) -> u64 {
                self.core.total
            }
            /// Returns total wire bytes consumed so far (including chunked framing overhead).
            #[inline(always)]
            pub fn wire_read(&self) -> u64 {
                self.core.wire_read()
            }
            /// Alias for [`Self::wire_read`].
            #[inline(always)]
            pub fn total_read(&self) -> u64 {
                self.core.wire_read()
            }
            /// Returns `true` once the complete chunked body and trailers have been decoded.
            #[inline(always)]
            pub fn is_done(&self) -> bool {
                self.core.is_done()
            }
            /// Returns a copy of the decoder's configuration.
            #[inline(always)]
            pub const fn config(&self) -> P {
                self.config
            }
            /// Returns remaining decoded payload size bounds (`lower`..=`upper`).
            #[inline(always)]
            pub fn size_hint(&self) -> SizeHint {
                self.core.size_hint(self.config.max_body())
            }
            /// Verifies that the body has reached a valid end-of-stream state on EOF.
            #[inline(always)]
            pub fn finish_eof(&mut self) -> Result<(), P::Error> {
                self.core.finish_eof::<P>()
            }
            $($step)*
        }
    };
}
define_chunked_wrapper!(
    /// Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`.
    ChunkedDecoder {
        /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
        #[inline(always)]
        pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
            self.core.step_with(buf, &self.config)
        }
        /// Advances decoding on `buf`, delivering complete trailer lines incrementally to `on_trailer` with constant memory.
        #[inline]
        pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> {
            self.core.step_with_trailers(buf, &self.config, on_trailer)
        }
    }
);
define_chunked_wrapper!(
    /// Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`.
    InPlaceChunkedDecoder {
        /// Decodes chunked bytes in place, compacting payload into `&buf[..written]`.
        #[inline]
        pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, P::Error> {
            self.core.in_place_step_with(buf, &self.config)
        }
        /// Decodes chunked bytes in place, compacting payload into `&buf[..written]` and delivering complete trailer lines incrementally to `on_trailer` with constant memory.
        #[inline]
        pub fn step_with_trailers<F: FnMut(Trailer<'_>)>(&mut self, buf: &mut [u8], on_trailer: F) -> Result<InPlaceStep, P::Error> {
            self.core.in_place_step_with_trailers(buf, &self.config, on_trailer)
        }
    }
);
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
const CRLF_U16: u16 = u16::from_le_bytes(*b"\r\n");
const UNBOUNDED_FRAMING_CFG: BodyConfig = BodyConfig::new().with_max_body(u64::MAX);
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClState {
    Active,
    ErroredTooLarge,
    ErroredIncomplete,
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseState {
    Active,
    Done,
    Errored,
}
#[doc(hidden)]
#[inline(always)]
pub const fn starts_with_crlf(s: &[u8]) -> bool {
    match s {
        [b0, b1, ..] => u16::from_le_bytes([*b0, *b1]) == CRLF_U16,
        _ => false,
    }
}
#[doc(hidden)]
pub use marbhttp_header_secure::_swar::validate_token_name;
impl InPlaceDecoded {
    #[doc = "Returns the byte range of the raw trailer block within the input buffer."]
    #[inline(always)]
    pub const fn trailers_range(&self) -> core::ops::Range<usize> {
        self.trailers_start..self.trailers_end
    }
    #[doc = "Returns the compacted decoded body slice from `b`."]
    #[inline(always)]
    pub fn body<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[..self.decoded_len]
    }
    #[doc = "Returns the raw validated trailer block slice from `b`."]
    #[inline(always)]
    pub fn trailers<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.trailers_start..self.trailers_end]
    }
    #[doc = "Returns any unconsumed pipelined bytes following the decoded body in `b`."]
    #[inline(always)]
    pub fn remaining<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.consumed..]
    }
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkPullState {
    Size,
    SizeCached,
    Data,
    DataCrlf,
    Trailers,
    Done,
    Errored,
    Fixed,
}
#[doc = "Converts a header item (`(&[u8], &[u8])`, `&(&[u8], &[u8])`, `(&str, &[u8])`, or `&(&str, &[u8])`) into a raw `(name, value)` byte-slice pair."]
pub trait IntoHeaderPair<'a> {
    #[doc = "Returns the `(name, value)` byte slices for this header."]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]);
}
impl<'a> IntoHeaderPair<'a> for (&'a [u8], &'a [u8]) {
    #[inline(always)]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
        self
    }
}
impl<'a> IntoHeaderPair<'a> for &(&'a [u8], &'a [u8]) {
    #[inline(always)]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
        *self
    }
}
impl<'a> IntoHeaderPair<'a> for (&'a str, &'a [u8]) {
    #[inline(always)]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
        (self.0.as_bytes(), self.1)
    }
}
impl<'a> IntoHeaderPair<'a> for &(&'a str, &'a [u8]) {
    #[inline(always)]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
        (self.0.as_bytes(), self.1)
    }
}
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastTrailerScan {
    #[doc = "Complete trailer block."]
    Complete {
        #[doc = "End."]
        end: usize,
        #[doc = "Consumed."]
        consumed: usize,
    },
    #[doc = "Partial progress."]
    Partial {
        #[doc = "Pos."]
        pos: usize,
        #[doc = "Count."]
        count: usize,
        #[doc = "Bytes."]
        bytes: usize,
    },
}
#[doc = "Zero-cost policy trait parameterizing body decoding limits, error type, framing, and trailer validation."]
pub trait BodyPolicy: Copy {
    #[doc = "Error type returned by decoders and iterators using this policy."]
    type Error: From<BodyError>;
    #[doc = "Maximum decoded body size in bytes."]
    #[inline(always)]
    fn max_body(&self) -> u64 {
        self.limits().0
    }
    #[doc = "Returns `(max_body, max_extension, strict_crlf)` limits for chunk decoding."]
    fn limits(&self) -> (u64, usize, bool);
    #[doc = "Returns `(max_total_ext_bytes, max_total_trailer_bytes)` cumulative body budgets."]
    #[inline(always)]
    fn total_budgets(&self) -> (usize, usize) {
        (usize::MAX, usize::MAX)
    }
    #[doc = "Returns `(max_trailers, max_trailer_line)` limits for incremental trailer scanning."]
    #[inline(always)]
    fn trailer_limits(&self) -> (usize, usize) {
        (usize::MAX, usize::MAX)
    }
    #[doc = "Maximum byte length of a single trailer field name (defaults to `max_trailer_line`)."]
    #[inline(always)]
    fn max_trailer_name(&self) -> usize {
        self.trailer_limits().1
    }
    #[doc = "Scans and validates one trailer line starting at `buf[pos..]` with 1-based trailer index `next_count`."]
    fn trailer_line(&self, buf: &[u8], pos: usize, next_count: usize) -> Result<Option<(usize, usize, usize)>, Self::Error>;
    #[doc = "Decides request body framing, authoritative RFC 9112 keep-alive, and `Expect: 100-continue` flag from header pairs under this policy."]
    #[inline]
    fn framing_keep_alive_and_expect_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<(Framing, bool, bool), Self::Error> {
        let (f, ka) = self.framing_and_keep_alive_from_request_headers(headers, version)?;
        Ok((f, ka, false))
    }
    #[doc = "Decides request body framing and authoritative RFC 9112 keep-alive from header pairs under this policy."]
    #[inline]
    fn framing_and_keep_alive_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<(Framing, bool), Self::Error> {
        Ok((self.framing_from_request_headers(headers, version)?, version >= 1))
    }
    #[doc = "Decides response body framing and authoritative RFC 9112 keep-alive from header pairs, status `code`, and `method` under this policy."]
    #[inline]
    fn framing_and_keep_alive_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<(Framing, bool), Self::Error> {
        let f = self.framing_from_response_headers(headers, version, code, method)?;
        Ok((f, version >= 1 && !response_disables_keep_alive(code, method) && f != Framing::CloseDelimited))
    }
    #[doc = "Decides request body framing from header pairs under this policy."]
    #[inline]
    fn framing_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8) -> Result<Framing, Self::Error> {
        self.framing_and_keep_alive_from_request_headers(headers, version).map(|(f, _)| f)
    }
    #[doc = "Decides response body framing from header pairs, status `code`, and originating `method` under this policy."]
    #[inline]
    fn framing_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<Framing, Self::Error> {
        self.framing_and_keep_alive_from_response_headers(headers, version, code, method).map(|(f, _)| f)
    }
    #[doc = "Parses one trailer line from a standalone raw trailer block where incomplete input is malformed."]
    #[inline(always)]
    fn trailer_iter_line<'a>(&self, raw: &'a [u8], pos: usize, next_count: usize) -> Result<(Trailer<'a>, usize), Self::Error> {
        self.trailer_line(raw, pos, next_count)?.map_or_else(|| Err(Self::Error::from(BE::MalformedTrailer)), |(c, e, a)| Ok((Trailer { name: &raw[pos..pos + c], value: trim_ows(&raw[pos + c + 1..e]) }, a)))
    }
    #[doc(hidden)]
    #[inline(always)]
    fn validate_trailer_with_eol(&self, buf: &[u8], pos: usize, _eol: usize, next_count: usize) -> Result<usize, Self::Error> {
        self.trailer_line(buf, pos, next_count)?.map_or_else(|| Err(Self::Error::from(BE::MalformedTrailer)), |(c, _, _)| Ok(c))
    }
    #[doc = "Optional pure-safe SWAR fast path to validate a trailer block starting at `buf[pos..]`."]
    #[inline(always)]
    fn scan_trailers_fast(&self, _buf: &[u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize) -> FastTrailerScan {
        FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }
    }
    #[doc = "Optional pure-safe SWAR fast path validating a trailer block and delivering parsed trailers to `on_trl`."]
    #[inline(always)]
    fn scan_trailers_fast_cb<'a, F: FnMut(Trailer<'a>)>(&self, _buf: &'a [u8], pos: usize, cnt: usize, _lim: usize, _rem_bytes: usize, _on_trl: F) -> FastTrailerScan {
        FastTrailerScan::Partial { pos, count: cnt, bytes: 0 }
    }
    #[doc(hidden)]
    #[inline(always)]
    fn scan_standalone_trailers_fold<'a, B, F: FnMut(B, Trailer<'a>) -> B>(&self, _raw: &'a [u8], init: B, _on_trl: F) -> (usize, usize, B) {
        (0, 0, init)
    }
    #[doc(hidden)]
    #[inline(always)]
    fn encode_error(_err: &Self::Error) -> u8 {
        BE::MalformedTrailer as u8
    }
    #[doc(hidden)]
    #[inline(always)]
    fn decode_error(code: u8) -> Self::Error {
        Self::Error::from(BE::_from_u8(code).unwrap_or(BE::FramingConflict))
    }
}
#[inline(always)]
pub(crate) fn mask32(c: &[u8; 32], f: impl Fn(u8) -> bool) -> u32 {
    let mut flags = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        flags[i] = u8::from(f(c[i]));
        i += 1;
    }
    let (mut m, mut j) = (0u32, 0);
    while j < 32 {
        m |= (flags[j] as u32) << j;
        j += 1;
    }
    m
}
#[inline(always)]
pub(crate) fn mask16(c: &[u8; 16], f: impl Fn(u8) -> bool) -> u16 {
    let (mut m, mut i) = (0u16, 0);
    while i < 16 {
        m |= u16::from(f(c[i])) << i;
        i += 1;
    }
    m
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BomCheck {
    None,
    Incomplete,
    Strip,
}

#[inline(always)]
pub(crate) fn check_utf8_bom(buf: &[u8]) -> BomCheck {
    if buf.is_empty() {
        BomCheck::Incomplete
    } else if buf[0] != 0xEF {
        BomCheck::None
    } else if buf.len() < 3 {
        if buf.len() == 2 && buf[1] != 0xBB {
            BomCheck::None
        } else {
            BomCheck::Incomplete
        }
    } else if buf[1] == 0xBB && buf[2] == 0xBF {
        BomCheck::Strip
    } else {
        BomCheck::None
    }
}

#[inline(always)]
pub(crate) fn find_byte_simd(s: &[u8], needle: u8) -> Option<usize> {
    let mut i = find_simd_swar(s, |b| b == needle, |w| word_has_mask(w, needle));
    while i < s.len() {
        if s[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
#[inline(always)]
pub(crate) fn find_two_bytes_simd(s0: &[u8], b0: u8, s1: &[u8], b1: u8) -> Option<usize> {
    let (n, mut base) = (s0.len().min(s1.len()), 0usize);
    for (a, b) in s0[..n].as_chunks::<32>().0.iter().zip(s1[..n].as_chunks::<32>().0.iter()) {
        let m = mask32(a, |x| x == b0) & mask32(b, |x| x == b1);
        if m != 0 {
            return Some(base + m.trailing_zeros() as usize);
        }
        base += 32;
    }
    for (a, b) in s0[base..n].as_chunks::<8>().0.iter().zip(s1[base..n].as_chunks::<8>().0.iter()) {
        let m = word_has_mask(u64::from_le_bytes(*a), b0) & word_has_mask(u64::from_le_bytes(*b), b1);
        if m != 0 {
            return Some(base + (m.trailing_zeros() >> 3) as usize);
        }
        base += 8;
    }
    while base < n {
        if s0[base] == b0 && s1[base] == b1 {
            return Some(base);
        }
        base += 1;
    }
    None
}
#[inline(always)]
pub(crate) fn find_simd_32_16(s: &[u8], f: impl Fn(u8) -> bool + Copy) -> usize {
    let (mut base, (c32, r32)) = (0usize, s.as_chunks::<32>());
    for c in c32 {
        let m = mask32(c, f);
        if m != 0 {
            return base + m.trailing_zeros() as usize;
        }
        base += 32;
    }
    if let Some(c) = r32.as_chunks::<16>().0.first() {
        let m = mask16(c, f);
        if m != 0 {
            return base + m.trailing_zeros() as usize;
        }
        base += 16;
    }
    base
}
#[inline(always)]
pub(crate) fn find_simd_swar(s: &[u8], f: impl Fn(u8) -> bool + Copy, mut swar: impl FnMut(u64) -> u64) -> usize {
    let (mut base, (c32, r32)) = (0usize, s.as_chunks::<32>());
    for c in c32 {
        let m = mask32(c, f);
        if m != 0 {
            return base + m.trailing_zeros() as usize;
        }
        base += 32;
    }
    let (c16, r16) = r32.as_chunks::<16>();
    if let Some(c) = c16.first() {
        let m = mask16(c, f);
        if m != 0 {
            return base + m.trailing_zeros() as usize;
        }
        base += 16;
    }
    if let Some(c) = r16.as_chunks::<8>().0.first() {
        let m = swar(u64::from_le_bytes(*c));
        if m != 0 {
            return base + (m.trailing_zeros() >> 3) as usize;
        }
        base += 8;
    }
    base
}
#[inline(always)]
fn swar_val_ctl(w: u64) -> u64 {
    (w | w.wrapping_add(SWAR_LO) | !w.wrapping_add(SWAR_0X60)) & SWAR_HI
}
#[doc(hidden)]
#[inline(always)]
pub fn scan_val_ctl_or_eol(v: &[u8]) -> Result<Option<usize>, usize> {
    let mut i = 0usize;
    loop {
        i += find_simd_swar(&v[i..], |b| (b < 0x20) | (b == 0x7F), swar_val_ctl);
        while i < v.len() {
            let b = v[i];
            if b == b'\r' || b == b'\n' {
                return Ok(Some(i));
            } else if b == b'\t' {
                i += 1;
                break;
            } else if b < 0x20 || b == 0x7F {
                return Err(i);
            }
            i += 1;
        }
        if i >= v.len() {
            return Ok(None);
        }
    }
}
#[inline(always)]
fn scan_eol_tail<const CHECK_CTL: bool>(lim: &[u8], mut base: usize) -> usize {
    while let Some(c) = lim.get(base..).and_then(|s| s.first_chunk::<32>()) {
        let m = mask_eol32::<CHECK_CTL>(c);
        if m != 0 {
            return base + m.trailing_zeros() as usize;
        }
        base += 32;
    }
    if base < lim.len()
        && let Some(c) = lim.last_chunk::<32>()
    {
        let m = mask_eol32::<CHECK_CTL>(c);
        if m != 0 {
            return lim.len() - 32 + m.trailing_zeros() as usize;
        }
    }
    usize::MAX
}
#[inline(always)]
pub(crate) fn is_common_hdr_byte(b: u8) -> bool {
    (((b | 0x20).wrapping_add(31) as i8) < -102i8) | ((b.wrapping_add(80) as i8) < -118i8) | (b == b'-')
}
#[cold]
#[inline(never)]
fn find_col_slow<const CHECK_CTL: bool>(lim: &[u8], start: usize, eol: usize, max_name: usize) -> Option<usize> {
    let cap = eol.min(max_name.saturating_add(1));
    if CHECK_CTL {
        let mut i = start;
        while i < cap {
            let b = lim[i];
            if b == b':' {
                return (i > 0).then_some(i);
            } else if !TE_TOKEN_CHARS_STATIC[b as usize] || b == b'_' {
                return None;
            }
            i += 1;
        }
        None
    } else {
        let c = start + find_colon_swar(&lim[start..cap]);
        (c > 0 && c < cap).then_some(c)
    }
}
#[inline(always)]
fn mask_eol32<const CHECK_CTL: bool>(c: &[u8; 32]) -> u32 {
    if CHECK_CTL {
        mask32(c, |b| (b.wrapping_add(1) as i8) < 0x21i8)
    } else {
        mask32(c, |b| (b == b'\r') | (b == b'\n'))
    }
}
#[inline(always)]
fn mask_eol16<const CHECK_CTL: bool>(c: &[u8; 16]) -> u16 {
    if CHECK_CTL {
        mask16(c, |b| (b.wrapping_add(1) as i8) < 0x21i8)
    } else {
        mask16(c, |b| (b == b'\r') | (b == b'\n'))
    }
}
#[cold]
#[inline(never)]
fn scan_short_trailer_line<const CHECK_CTL: bool>(lim: &[u8]) -> Option<(usize, usize)> {
    if let (Some(c0), Some(c1)) = (lim.first_chunk::<16>(), lim.last_chunk::<16>()) {
        let (tail, m0) = (lim.len() - 16, mask_eol16::<CHECK_CTL>(c0));
        let eol = if m0 != 0 {
            m0.trailing_zeros() as usize
        } else {
            let m1 = mask_eol16::<CHECK_CTL>(c1);
            if m1 == 0 {
                return None;
            }
            tail + m1.trailing_zeros() as usize
        };
        let col = if CHECK_CTL {
            let c = mask16(c0, |b| !is_common_hdr_byte(b)).trailing_zeros() as usize;
            if c > 0 && c < 16 && c0[c] == b':' {
                c
            } else if c == 16 {
                let c1_idx = mask16(c1, |b| !is_common_hdr_byte(b)).trailing_zeros() as usize;
                if c1_idx < 16 && c1[c1_idx] == b':' {
                    tail + c1_idx
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            let m0_col = mask16(c0, |b| b == b':');
            let c = if m0_col != 0 {
                m0_col.trailing_zeros() as usize
            } else {
                let m1_col = mask16(c1, |b| b == b':');
                if m1_col == 0 {
                    return None;
                }
                tail + m1_col.trailing_zeros() as usize
            };
            if c < eol {
                c
            } else {
                return None;
            }
        };
        return Some((col, eol));
    }
    let mut i = 0usize;
    while i < lim.len() && if CHECK_CTL { is_common_hdr_byte(lim[i]) } else { lim[i] != b':' && lim[i] != b'\r' && lim[i] != b'\n' } {
        i += 1;
    }
    if i == 0 || i >= lim.len() || lim[i] != b':' {
        return None;
    }
    let mut e = i + 1;
    while e < lim.len() && if CHECK_CTL { (lim[e].wrapping_add(1) as i8) >= 0x21i8 } else { lim[e] != b'\r' && lim[e] != b'\n' } {
        e += 1;
    }
    (e < lim.len()).then_some((i, e))
}
#[inline]
fn scan_eol_beyond_64<const CHECK_CTL: bool>(lim: &[u8], c_last: &[u8; 32]) -> Option<usize> {
    if let Some(c2) = lim[64..].first_chunk::<32>() {
        let m2 = mask_eol32::<CHECK_CTL>(c2);
        if m2 != 0 {
            return Some(64 + m2.trailing_zeros() as usize);
        }
        let p = scan_eol_tail::<CHECK_CTL>(lim, 96);
        (p != usize::MAX).then_some(p)
    } else {
        let m1 = mask_eol32::<CHECK_CTL>(c_last);
        (m1 != 0).then_some(lim.len() - 32 + m1.trailing_zeros() as usize)
    }
}
#[inline(always)]
fn scan_trailer_line_fast_inner<const CHECK_CTL: bool, const STRICT_CRLF: bool>(rem: &[u8], max_line: usize, max_name: usize) -> Option<(usize, usize, usize)> {
    let lim = if rem.len() <= max_line { rem } else { &rem[..max_line + 1] };
    let (col, eol) = if let (Some(c0), Some(c_last)) = (lim.first_chunk::<32>(), lim.last_chunk::<32>()) {
        let eol = if let Some(c1) = lim[32..].first_chunk::<32>() {
            let m64 = u64::from(mask_eol32::<CHECK_CTL>(c0)) | (u64::from(mask_eol32::<CHECK_CTL>(c1)) << 32);
            if m64 != 0 {
                m64.trailing_zeros() as usize
            } else {
                scan_eol_beyond_64::<CHECK_CTL>(lim, c_last)?
            }
        } else {
            let m0 = mask_eol32::<CHECK_CTL>(c0);
            if m0 != 0 {
                m0.trailing_zeros() as usize
            } else {
                let m1 = mask_eol32::<CHECK_CTL>(c_last);
                if m1 == 0 {
                    return None;
                }
                lim.len() - 32 + m1.trailing_zeros() as usize
            }
        };
        let col = if CHECK_CTL {
            let (chunks16, _) = c0.as_chunks::<16>();
            let c = mask16(&chunks16[0], |b| !is_common_hdr_byte(b)).trailing_zeros() as usize;
            if c > 0 && c0[c] == b':' {
                c
            } else if c == 16 {
                let c2 = 16 + mask16(&chunks16[1], |b| !is_common_hdr_byte(b)).trailing_zeros() as usize;
                if c2 < 32 && c0[c2] == b':' {
                    c2
                } else {
                    find_col_slow::<true>(lim, c2, eol, max_name)?
                }
            } else {
                find_col_slow::<true>(lim, c, eol, max_name)?
            }
        } else {
            let m_col = mask32(c0, |b| b == b':');
            if m_col != 0 {
                let c = m_col.trailing_zeros() as usize;
                if c < eol {
                    c
                } else {
                    return None;
                }
            } else if eol > 32 {
                find_col_slow::<false>(lim, 32, eol, max_name)?
            } else {
                return None;
            }
        };
        (col, eol)
    } else {
        scan_short_trailer_line::<CHECK_CTL>(lim)?
    };
    if col == 0 || col > max_name {
        return None;
    }
    let after = if rem.get(eol..eol + 2) == Some(b"\r\n") {
        eol + 2
    } else if !STRICT_CRLF && rem.get(eol) == Some(&b'\n') {
        eol + 1
    } else {
        return None;
    };
    Some((col, eol, after))
}
#[doc(hidden)]
#[inline]
pub fn scan_trailer_line_fast<const CHECK_CTL: bool>(rem: &[u8], max_line: usize, max_name: usize, strict_crlf: bool) -> Option<(usize, usize, usize)> {
    if strict_crlf {
        scan_trailer_line_fast_inner::<CHECK_CTL, true>(rem, max_line, max_name)
    } else {
        scan_trailer_line_fast_inner::<CHECK_CTL, false>(rem, max_line, max_name)
    }
}
#[doc(hidden)]
#[inline(always)]
pub fn find_colon_swar(s: &[u8]) -> usize {
    marbhttp_header_secure::_swar::find_colon_swar(s, 0).unwrap_or(s.len())
}
#[inline(always)]
fn scan_trailer_lines_core<'a, const HAS_CB: bool, const CHECK_CTL: bool, const STOP_CRLF: bool, B, F: FnMut(&[u8]) -> bool, T: FnMut(B, Trailer<'a>) -> B>(
    s: &'a [u8], (mut count, max_trailers): (usize, usize), (max_line, max_name): (usize, usize), (max_consumed, hard_end): (usize, usize), mut check_name: F, mut init: B, mut on_trl: T,
) -> (usize, usize, Option<(usize, usize)>, B) {
    let mut cur = 0usize;
    while cur < s.len() {
        let rem = &s[cur..];
        if STOP_CRLF && starts_with_crlf(rem) {
            let c = cur + 2;
            if c < max_consumed {
                return (cur, count, Some((cur, c)), init);
            }
            break;
        }
        if count >= max_trailers {
            break;
        }
        let Some((col, eol, line_len)) = scan_trailer_line_fast_inner::<CHECK_CTL, true>(rem, max_line, max_name) else { break };
        let Some(name) = rem.get(..col) else { break };
        if (STOP_CRLF && cur + line_len > hard_end) || !check_name(name) {
            break;
        }
        count += 1;
        if HAS_CB {
            init = on_trl(init, Trailer { name, value: trim_ows(&rem[col + 1..eol]) });
        }
        cur += line_len;
    }
    (cur, count, None, init)
}
/// Single-pass pure-safe AVX2+SWAR trailer scanner for chunked trailer blocks.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailers_block<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
    buf: &'a [u8], (pos, cnt, lim, rem_bytes): (usize, usize, usize, usize), strict_crlf: bool, (max_trailers, max_line, max_name): (usize, usize, usize), check_name: F, mut on_trl: T,
) -> FastTrailerScan {
    let Some(s) = (strict_crlf && max_name >= 16).then(|| buf.get(pos..)).flatten() else {
        return FastTrailerScan::Partial { pos, count: cnt, bytes: 0 };
    };
    let max_consumed = lim.saturating_sub(pos);
    let hard_end = max_consumed.saturating_sub(1).min(rem_bytes);
    let (cur, count, done, ()) = scan_trailer_lines_core::<HAS_CB, CHECK_CTL, true, (), _, _>(s, (cnt, max_trailers), (max_line, max_name), (max_consumed, hard_end), check_name, (), |(), t| on_trl(t));
    match done {
        Some((end, c)) => FastTrailerScan::Complete { end: pos + end, consumed: pos + c },
        None => FastTrailerScan::Partial { pos: pos + cur, count, bytes: cur },
    }
}
#[doc(hidden)]
#[inline(always)]
pub fn scan_standalone_trailers_fast<'a, const HAS_CB: bool, const CHECK_CTL: bool, F: FnMut(&[u8]) -> bool, T: FnMut(Trailer<'a>)>(
    raw: &'a [u8], strict_crlf: bool, limits: (usize, usize, usize, usize), check_name: F, mut on_trl: T,
) -> (usize, usize) {
    let (cur, count, ()) = scan_standalone_trailers_fast_fold::<HAS_CB, CHECK_CTL, (), F, _>(raw, strict_crlf, limits, check_name, (), |(), t| on_trl(t));
    (cur, count)
}
#[doc(hidden)]
#[inline(always)]
pub fn scan_standalone_trailers_fast_fold<'a, const HAS_CB: bool, const CHECK_CTL: bool, B, F: FnMut(&[u8]) -> bool, T: FnMut(B, Trailer<'a>) -> B>(
    raw: &'a [u8], strict_crlf: bool, (max_trailers, max_line, max_name, max_total_bytes): (usize, usize, usize, usize), check_name: F, init: B, on_trl: T,
) -> (usize, usize, B) {
    if !strict_crlf || max_name < 16 || raw.is_empty() || raw.len() > max_total_bytes {
        return (0, 0, init);
    }
    let (cur, count, _, acc) = scan_trailer_lines_core::<HAS_CB, CHECK_CTL, false, B, _, _>(raw, (0, max_trailers), (max_line, max_name), (0, usize::MAX), check_name, init, on_trl);
    (cur, count, acc)
}
#[doc(hidden)]
#[inline(always)]
pub fn find_eol_simd(s: &[u8]) -> Option<usize> {
    let idx = scan_bytes_swar::<false>(s);
    (idx != usize::MAX).then_some(idx)
}
#[doc(hidden)]
#[inline(always)]
pub fn scan_bytes_swar<const COLON: bool>(s: &[u8]) -> usize {
    let mut i = if COLON {
        let (mut base, (c16, r16)) = (0usize, s.as_chunks::<16>());
        'find_col: {
            for c in c16 {
                let m = mask16(c, |b| (b == b':') | (b == b'\r') | (b == b'\n'));
                if m != 0 {
                    break 'find_col base + m.trailing_zeros() as usize;
                }
                base += 16;
            }
            if let Some(c) = r16.as_chunks::<8>().0.first() {
                let w = u64::from_le_bytes(*c);
                let m = (w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI) | word_has_mask(w, b':');
                if m != 0 {
                    break 'find_col base + (m.trailing_zeros() >> 3) as usize;
                }
                base += 8;
            }
            base
        }
    } else {
        find_simd_swar(s, |b| (b == b'\r') | (b == b'\n'), |w| w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI)
    };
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
fn scan_trailer_line_malformed(s: &[u8], lim_s: &[u8], col: usize, max_line: usize) -> R<Option<(usize, usize, usize, bool)>> {
    if lim_s[col] == b':' && scan_bytes_swar::<false>(&lim_s[1..]) == usize::MAX && s.len() <= max_line {
        return Ok(None);
    }
    Err(BE::MalformedTrailer)
}
#[cold]
#[inline(never)]
fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], bool> {
    match s.first() {
        None => Err(true),
        Some(&b'\r') => Err(s.len() < 2),
        Some(&b'\n') if !st => Ok(&s[1..]),
        _ => Err(false),
    }
}
#[inline(always)]
fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], bool> {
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
        Err(true) => Ok(None),
        Err(false) => Err(BE::MalformedTrailer),
    }
}
#[doc(hidden)]
#[inline]
pub fn scan_trailer_line_checked<const CHECK_CTL: bool>(buf: &[u8], pos: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize, bool)>> {
    let Some(s) = buf.get(pos..) else { return Ok(None) };
    let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
    let col = scan_bytes_swar::<true>(lim_s);
    if col == usize::MAX {
        return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
    }
    if col == 0 || lim_s[col] != b':' {
        return scan_trailer_line_malformed(s, lim_s, col, max_line);
    }
    let (er, val_ok) = if CHECK_CTL {
        match scan_val_ctl_or_eol(&lim_s[col + 1..]) {
            Ok(Some(rel)) => (col + 1 + rel, true),
            Ok(None) => return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) },
            Err(ctl) => {
                let rel = scan_bytes_swar::<false>(&lim_s[col + 2 + ctl..]);
                if rel == usize::MAX {
                    return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
                }
                (col + 2 + ctl + rel, false)
            }
        }
    } else {
        let rel_eol = scan_bytes_swar::<false>(&lim_s[col + 1..]);
        if rel_eol == usize::MAX {
            return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
        }
        (col + 1 + rel_eol, true)
    };
    let after = if starts_with_crlf(&s[er..]) {
        pos + er + 2
    } else if let Some(a) = eol_after(buf, s, er, strict_crlf)? {
        a
    } else {
        return Ok(None);
    };
    Ok(Some((col, pos + er, after, val_ok)))
}
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailer_line(buf: &[u8], pos: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
    if let Some(s) = buf.get(pos..)
        && let Some((col, eol, after)) = scan_trailer_line_fast::<false>(s, max_line, max_line, strict_crlf)
    {
        return Ok(Some((col, pos + eol, pos + after)));
    }
    scan_trailer_line_checked::<false>(buf, pos, strict_crlf, max_line).map(|o| o.map(|(c, e, a, _)| (c, e, a)))
}
#[inline(always)]
fn scan_simple_ext_end(s: &[u8], start: usize, lim: usize) -> Option<usize> {
    let slice = &s[..lim];
    let mut p = start;
    while p < slice.len() && TE_TOKEN_CHARS_STATIC[slice[p] as usize] {
        p += 1;
    }
    if p == start {
        return None;
    }
    if p < slice.len() && slice[p] == b'=' {
        p += 1;
        let vs = p;
        while p < slice.len() && TE_TOKEN_CHARS_STATIC[slice[p] as usize] {
            p += 1;
        }
        if p == vs {
            return None;
        }
    }
    starts_with_crlf(&s[p..]).then_some(p)
}
#[cold]
#[inline(never)]
fn parse_chunk_size_slow_ext(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8], usize)> {
    let (len, mut pos, mut sz) = (s.len(), 0usize, 0u64);
    while pos < len {
        let d = HEX_LUT[s[pos] as usize];
        if d == 0xFF {
            break;
        }
        bail_if!(pos >= 16, BE::ChunkSizeOverflow);
        (sz, pos) = ((sz << 4) | d as u64, pos + 1);
    }
    if pos >= len {
        return Err(BE::Incomplete);
    }
    bail_if!(pos == 0, BE::MalformedChunkSize);
    if starts_with_crlf(&s[pos..]) {
        return Ok((sz, &s[pos + 2..], 0));
    }
    let ext_start = pos;
    let (eol, ext_bytes) = match s[pos] {
        b'\r' => return Err(if pos + 1 >= len { BE::Incomplete } else { BE::MalformedChunkSize }),
        b'\n' => {
            bail_if!(st, BE::MalformedChunkSize);
            return Ok((sz, &s[pos + 1..], 0));
        }
        b';' | b' ' | b'\t' => {
            let bws_end = skip_ows(&s[..len.min(ext_start.saturating_add(me))], ext_start);
            if bws_end >= len {
                return Err(BE::Incomplete);
            }
            bail_if!(s[bws_end] != b';', BE::MalformedChunkSize);
            let bws_len = bws_end - ext_start;
            bail_if!(bws_len >= me, BE::MalformedChunkExtension);
            match validate_chunk_ext(s, bws_end, Some(me - bws_len - 1)) {
                Ok(Some(eol)) => (eol, eol - ext_start),
                Ok(None) => return Err(BE::Incomplete),
                Err(_) => return Err(BE::MalformedChunkExtension),
            }
        }
        _ => return Err(BE::MalformedChunkSize),
    };
    if s[eol] == b'\r' {
        if eol + 1 >= len {
            Err(BE::Incomplete)
        } else if s[eol + 1] == b'\n' {
            Ok((sz, &s[eol + 2..], ext_bytes))
        } else {
            Err(BE::MalformedChunkSize)
        }
    } else if !st {
        Ok((sz, &s[eol + 1..], ext_bytes))
    } else {
        Err(BE::MalformedChunkSize)
    }
}
#[inline(always)]
fn maybe_long_chunk_hdr(s: &[u8]) -> bool {
    let Some(c) = s.first_chunk::<7>() else { return false };
    c[0] != b'0' && (HEX_LUT[c[0] as usize] | HEX_LUT[c[1] as usize] | HEX_LUT[c[2] as usize] | HEX_LUT[c[3] as usize] | HEX_LUT[c[4] as usize]) != 0xFF
}
#[cold]
#[inline(never)]
fn parse_chunk_hdr_long(s: &[u8], eff_me: usize) -> Option<(u64, usize, usize)> {
    let mut n = 0usize;
    let mut sz = 0u64;
    let cap = s.len().min(16);
    while n < cap {
        let d = HEX_LUT[s[n] as usize];
        if d == 0xFF {
            break;
        }
        sz = (sz << 4) | d as u64;
        n += 1;
    }
    if n < 5 || (n == 16 && s.get(16).is_some_and(|&b| HEX_LUT[b as usize] != 0xFF)) {
        return None;
    }
    if starts_with_crlf(&s[n..]) {
        return Some((sz, n + 2, 0));
    }
    if eff_me >= 2 && s.get(n) == Some(&b';') {
        scan_simple_ext_end(s, n + 1, s.len().min(n.saturating_add(eff_me))).map(|p| (sz, p + 2, p - n))
    } else {
        None
    }
}
#[inline(always)]
fn parse_chunk_hdr_fast(s: &[u8], eff_me: usize) -> Option<(usize, usize, usize, usize)> {
    let w = u64::from_le_bytes(*s.first_chunk::<8>()?);
    let d0 = HEX_LUT[(w as u8) as usize];
    if d0 == 0 || d0 == 0xFF {
        return None;
    }
    if (w >> 8) as u16 == CRLF_U16 {
        return Some((d0 as usize, 3, 1, 0));
    }
    let d1 = HEX_LUT[((w >> 8) as u8) as usize];
    let (sz, n) = if d1 == 0xFF {
        (d0 as usize, 1usize)
    } else {
        let v1 = ((d0 as usize) << 4) | d1 as usize;
        if (w >> 16) as u16 == CRLF_U16 {
            return Some((v1, 4, 2, 0));
        }
        let d2 = HEX_LUT[((w >> 16) as u8) as usize];
        if d2 == 0xFF {
            (v1, 2)
        } else {
            let v2 = (v1 << 4) | d2 as usize;
            if (w >> 24) as u16 == CRLF_U16 {
                return Some((v2, 5, 3, 0));
            }
            let d3 = HEX_LUT[((w >> 24) as u8) as usize];
            if d3 == 0xFF {
                (v2, 3)
            } else {
                let v3 = (v2 << 4) | d3 as usize;
                if (w >> 32) as u16 == CRLF_U16 {
                    return Some((v3, 6, 4, 0));
                }
                (v3, 4)
            }
        }
    };
    if eff_me >= 2 && ((w >> (n * 8)) as u8) == b';' {
        scan_simple_ext_end(s, n + 1, s.len().min(n.saturating_add(eff_me))).map(|p| (sz, p + 2, n, p - n))
    } else {
        None
    }
}
#[inline(always)]
fn is_zero_chunk_end(s: &[u8]) -> bool {
    s.first_chunk::<5>().is_some_and(|c| c[0] == b'0' && u32::from_le_bytes([c[1], c[2], c[3], c[4]]) == u32::from_le_bytes(*b"\r\n\r\n"))
}
#[inline(always)]
fn is_crlf_zero_end(s: &[u8]) -> bool {
    s.first_chunk::<7>().is_some_and(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == u32::from_le_bytes(*b"\r\n0\r") && u32::from_le_bytes([c[3], c[4], c[5], c[6]]) == u32::from_le_bytes(*b"\r\n\r\n"))
}
#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    if let Some((sz, hdr, _, _)) = parse_chunk_hdr_fast(s, me) {
        return Ok((sz as u64, &s[hdr..]));
    }
    parse_chunk_size_slow_ext(s, me, st).map(|(sz, r, _)| (sz, r))
}
#[doc = "Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`."]
#[inline(always)]
pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> {
    let s = buf.get(pos..).ok_or(BE::Incomplete)?;
    let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?;
    Ok((sz, pos + s.len() - rest.len()))
}
#[doc = "Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyPolicy`] limits and OWS trimming."]
#[derive(Clone, Debug)]
pub struct TrailerIter<'a, P = BodyConfig> {
    raw: &'a [u8],
    pos: usize,
    count: usize,
    config: P,
    done: bool,
}
impl<'a, P> TrailerIter<'a, P> {
    #[doc = "Creates a new iterator over raw trailer block `raw` enforcing `config`."]
    #[inline(always)]
    pub const fn new(raw: &'a [u8], config: P) -> Self {
        Self { raw, pos: 0, count: 0, config, done: false }
    }
}
impl<'a, P: BodyPolicy> TrailerIter<'a, P> {
    #[inline(always)]
    fn step_line(config: &P, raw: &'a [u8], pos: &mut usize, count: &mut usize, max_total: usize) -> Result<Trailer<'a>, P::Error> {
        let (trl, np) = config.trailer_iter_line(raw, *pos, *count + 1)?;
        bail_if!(np > max_total, P::Error::from(BE::MalformedTrailer));
        (*count, *pos) = (*count + 1, np);
        Ok(trl)
    }
    #[cold]
    #[inline(never)]
    fn fold_slow<B, F: FnMut(B, Result<Trailer<'a>, P::Error>) -> B>(config: &P, raw: &'a [u8], mut pos: usize, mut count: usize, max_total: usize, mut init: B, mut f: F) -> B {
        while pos < raw.len() {
            match Self::step_line(config, raw, &mut pos, &mut count, max_total) {
                Ok(trl) => init = f(init, Ok(trl)),
                Err(e) => return f(init, Err(e)),
            }
        }
        init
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
        let res = Self::step_line(&self.config, self.raw, &mut self.pos, &mut self.count, self.config.total_budgets().1);
        if res.is_err() {
            self.done = true;
        }
        Some(res)
    }
    #[inline(always)]
    fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
        if self.done || self.pos >= self.raw.len() {
            return init;
        }
        let (raw, mut pos, mut count, config) = (self.raw, self.pos, self.count, &self.config);
        if pos == 0 && count == 0 {
            (pos, count, init) = config.scan_standalone_trailers_fold(raw, init, |a, trl| f(a, Ok(trl)));
            if pos >= raw.len() {
                return init;
            }
        }
        Self::fold_slow(config, raw, pos, count, config.total_budgets().1, init, f)
    }
}
impl<P: BodyPolicy> core::iter::FusedIterator for TrailerIter<'_, P> {}
type TrailerScanOut = (Option<(usize, usize)>, usize, usize, usize);
#[cold]
#[inline(never)]
fn scan_trailers<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], mut pos: usize, mut cnt: usize, lim: usize, mut rem_bytes: usize, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<TrailerScanOut, P::Error> {
    let st = policy.limits().2;
    while pos < buf.len() {
        if buf[pos] == b'\r' || buf[pos] == b'\n' {
            return match consume_crlf(&buf[pos..], st) {
                Ok(r) => Ok((Some((pos, buf.len() - r.len())), pos, cnt, rem_bytes)),
                Err(true) => Ok((None, pos, cnt, rem_bytes)),
                Err(false) => Err(P::Error::from(BE::MalformedTrailer)),
            };
        }
        match policy.trailer_line(buf, pos, cnt + 1)? {
            Some((_, _, a)) if a >= lim => return Err(P::Error::from(BE::OverheadTooLarge)),
            Some((_, _, a)) if a - pos > rem_bytes => return Err(P::Error::from(BE::MalformedTrailer)),
            Some((c, e, a)) => {
                rem_bytes -= a - pos;
                on_trl(Trailer { name: &buf[pos..pos + c], value: trim_ows(&buf[pos + c + 1..e]) });
                (cnt, pos) = (cnt + 1, a);
            }
            None => {
                let rem_len = buf.len() - pos;
                bail_if!(rem_len > 0 && rem_len.saturating_add((if st { 2usize } else { 1usize }) - usize::from(buf.last() == Some(&b'\r'))) > rem_bytes, P::Error::from(BE::MalformedTrailer));
                break;
            }
        }
    }
    Ok((None, pos, cnt, rem_bytes))
}
#[inline(never)]
fn trailers_slice_inner<'a, const HAS_CB: bool, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, P::Error> {
    let lim = if buf.len() < 102_400 { usize::MAX } else { trailer_overhead_limit(buf.len() as u64, tot, 0) };
    let max_total = policy.total_budgets().1;
    let (pos, cnt, rem_bytes) = match if HAS_CB { policy.scan_trailers_fast_cb(buf, start, 0, lim, max_total, &mut on_trl) } else { policy.scan_trailers_fast(buf, start, 0, lim, max_total) } {
        FastTrailerScan::Complete { end, consumed } => return Ok(DecodedChunked { consumed, trailers: &buf[start..end] }),
        FastTrailerScan::Partial { pos, count, bytes } => (pos, count, max_total.saturating_sub(bytes)),
    };
    match scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, on_trl)?.0 {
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
fn finish_zero_chunk<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8], rem: &'a [u8], dec: u64, on_empty: &mut impl FnMut(usize) -> Out, on_trl: &mut impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Option<Result<Out, E>> {
    if rem.first() != Some(&b'0') {
        return None;
    }
    if is_zero_chunk_end(rem) {
        let end = buf.len() - rem.len() + 5;
        return Some(if CHK && overhead_exceeded(end as u64, dec) { Err(E::from(BE::OverheadTooLarge)) } else { Ok(on_empty(end)) });
    }
    (rem.len() >= 3 && starts_with_crlf(&rem[1..])).then(|| on_trl(buf, buf.len() - rem.len() + 3, dec))
}
enum SlowChunkEnd {
    Empty(usize),
    Trailers(usize, u64),
}

#[inline(always)]
fn noop_trailer(_: Trailer<'_>) {}

#[cold]
#[inline(never)]
fn parse_chunk_size_fallback(rem: &[u8], eff_me: usize, st: bool) -> R<(u64, &[u8], usize)> {
    if rem.len() >= 3 && rem[0] == b'0' && starts_with_crlf(&rem[1..]) {
        return Ok((0, &rem[3..], 0));
    }
    if maybe_long_chunk_hdr(rem)
        && let Some((sz, hdr, ext)) = parse_chunk_hdr_long(rem, eff_me)
    {
        return Ok((sz, &rem[hdr..], ext));
    }
    parse_chunk_size_slow_ext(rem, eff_me, st)
}
#[inline(always)]
fn consume_chunk_crlf<const CHK: bool, E: From<BE>>(rem: &[u8], st: bool, total_len: u64, decoded: u64) -> Result<&[u8], E> {
    if starts_with_crlf(rem) {
        return Ok(&rem[2..]);
    }
    match consume_crlf_slow(rem, st) {
        Ok(next) => Ok(next),
        Err(true) => Err(incomplete_err::<CHK, E>(total_len, decoded)),
        Err(false) => Err(E::from(BE::MissingChunkTerminator)),
    }
}
#[inline(never)]
fn decode_chunked_slow_core<'a>(
    chk: bool, buf: &'a [u8], mut rem: &'a [u8], (mb, me, mut rem_max, mut rem_ext_total, st, no_limit): (u64, usize, u64, usize, bool, bool), on_data: &mut dyn FnMut(&'a [u8]),
) -> Result<SlowChunkEnd, BE> {
    let inc_err = |read: u64, dec: u64| if chk && overhead_exceeded(read, dec) { BE::OverheadTooLarge } else { BE::Incomplete };
    loop {
        let dec = mb - rem_max;
        if chk && overhead_exceeded((buf.len() - rem.len()) as u64, dec) {
            return Err(BE::OverheadTooLarge);
        }
        if is_zero_chunk_end(rem) {
            let end = buf.len() - rem.len() + 5;
            return if chk && overhead_exceeded(end as u64, dec) { Err(BE::OverheadTooLarge) } else { Ok(SlowChunkEnd::Empty(end)) };
        }
        if let Some((sz, hdr, _, ext_used)) = parse_chunk_hdr_fast(rem, me.min(rem_ext_total)) {
            let (end, step) = (hdr + sz, hdr + sz + 2);
            if (no_limit || (sz as u64) <= rem_max) && step <= rem.len() && u16::from_le_bytes([rem[end], rem[end + 1]]) == CRLF_U16 {
                rem_ext_total -= ext_used;
                rem_max -= sz as u64;
                on_data(&rem[hdr..end]);
                rem = &rem[step..];
                continue;
            }
        }
        let (sz, after, ext_used) = match parse_chunk_size_fallback(rem, me.min(rem_ext_total), st) {
            Ok(v) => v,
            Err(BE::Incomplete) => return Err(inc_err(buf.len() as u64, dec)),
            Err(e) => return Err(e),
        };
        rem_ext_total = rem_ext_total.saturating_sub(ext_used);
        bail_if!(sz > rem_max, BE::BodyTooLarge);
        rem = after;
        if sz == 0 {
            if starts_with_crlf(rem) {
                let end = buf.len() - rem.len() + 2;
                bail_if!(chk && overhead_exceeded(end as u64, dec), BE::OverheadTooLarge);
                return Ok(SlowChunkEnd::Empty(end));
            }
            return Ok(SlowChunkEnd::Trailers(buf.len() - rem.len(), dec));
        }
        rem_max -= sz;
        if sz > rem.len() as u64 {
            bail_if!(usize::try_from(sz).is_err(), BE::ChunkSizeOverflow);
            return Err(inc_err((buf.len() - rem.len()) as u64, mb - rem_max - sz));
        }
        let (data, after_data) = rem.split_at(sz as usize);
        on_data(data);
        rem = if chk { consume_chunk_crlf::<true, BE>(after_data, st, buf.len() as u64, mb - rem_max)? } else { consume_chunk_crlf::<false, BE>(after_data, st, buf.len() as u64, mb - rem_max)? };
    }
}
#[inline(always)]
fn hdr_xor0(s: &[u8], ch: u64) -> u64 {
    match s.first_chunk::<8>() {
        Some(c) => u64::from_le_bytes(*c) ^ ch,
        None => u64::MAX,
    }
}
#[derive(Clone, Copy)]
struct UniformChunkMatcher {
    ch: u64,
    cmask: u64,
    p0: usize,
    step: usize,
}
impl UniformChunkMatcher {
    #[inline(always)]
    fn try_new<const CHK: bool>(rem: &[u8], n_hex: usize, sz: usize, consumed: u64, decoded: u64) -> Option<Self> {
        if (1..=4).contains(&n_hex)
            && sz >= 4
            && (!CHK || (sz >= 16 && decoded >= (consumed >> 2)))
            && let Some(h8) = rem.first_chunk::<8>()
        {
            let (u_hdr, step) = (n_hex + 2, n_hex + sz + 4);
            let h = (u64::from_le_bytes(*h8) & ((1u64 << (n_hex * 8)) - 1)) | ((CRLF_U16 as u64) << (n_hex * 8));
            Some(Self { ch: (CRLF_U16 as u64) | (h << 16), cmask: u64::MAX >> ((6 - u_hdr) * 8), p0: u_hdr + 2, step })
        } else {
            None
        }
    }
    #[inline(always)]
    fn match_crlf_zero_end<const CHK: bool, E: From<BE>>(tail: &[u8], consumed_before_tail: u64, decoded: u64) -> Result<bool, E> {
        if !is_crlf_zero_end(tail) {
            return Ok(false);
        }
        if CHK && overhead_exceeded(consumed_before_tail + 7, decoded) {
            return Err(E::from(BE::OverheadTooLarge));
        }
        Ok(true)
    }
    #[inline(always)]
    fn split4(s: &[u8], step: usize) -> (&[u8], &[u8], &[u8], &[u8]) {
        let (c0, r) = s.split_at(step);
        let (c1, r) = r.split_at(step);
        let (c2, c3) = r.split_at(step);
        (c0, c1, c2, c3)
    }
    #[inline(always)]
    fn xor4_chunks(c: (&[u8], &[u8], &[u8], &[u8]), ch: u64) -> u64 {
        (hdr_xor0(c.0, ch) | hdr_xor0(c.1, ch)) | (hdr_xor0(c.2, ch) | hdr_xor0(c.3, ch))
    }
    #[inline(always)]
    fn valid_step(self, sz: usize) -> bool {
        (9..=0x10010).contains(&self.step) && self.p0 <= 8 && self.p0 + sz == self.step
    }
    #[inline(always)]
    fn matches_n<const N: usize>(self, s: &[u8]) -> bool {
        let (ch, cmask, step) = (self.ch, self.cmask, self.step);
        let x = match N {
            8 => {
                let (lo, hi) = s.split_at(step * 4);
                Self::xor4_chunks(Self::split4(lo, step), ch) | Self::xor4_chunks(Self::split4(hi, step), ch)
            }
            4 => Self::xor4_chunks(Self::split4(s, step), ch),
            2 => {
                let (c0, c1) = s.split_at(step);
                hdr_xor0(c0, ch) | hdr_xor0(c1, ch)
            }
            _ => hdr_xor0(s, ch),
        };
        (x & cmask) == 0
    }
    #[inline(always)]
    fn emit4<'a>(a: (&'a [u8], &'a [u8], &'a [u8], &'a [u8]), p0: usize, on_chunk: &mut impl FnMut(&'a [u8])) {
        on_chunk(&a.0[p0..]);
        on_chunk(&a.1[p0..]);
        on_chunk(&a.2[p0..]);
        on_chunk(&a.3[p0..]);
    }
    #[inline(always)]
    fn scan_uniform_run<'a, const TRACK_MAX: bool, const CHECK_LIMIT: bool>(self, mut rem: &'a [u8], sz: usize, rem_max: &mut u64, mut on_chunk: impl FnMut(&'a [u8])) -> &'a [u8] {
        let (ch, cmask, p0, step) = (self.ch, self.cmask, self.p0, self.step);
        if !self.valid_step(sz) {
            return rem;
        }
        let (step2, step4, step8, sz64) = (step * 2, step * 4, step * 8, sz as u64);
        while rem.len() >= step8 + 2 && (!CHECK_LIMIT || sz64 * 8 <= *rem_max) {
            let (s0, rest) = rem.split_at(step8);
            let (lo, hi) = s0.split_at(step4);
            let (a, b) = (Self::split4(lo, step), Self::split4(hi, step));
            if ((Self::xor4_chunks(a, ch) | Self::xor4_chunks(b, ch)) & cmask) != 0 {
                break;
            }
            if TRACK_MAX {
                *rem_max -= sz64 * 8;
            }
            Self::emit4(a, p0, &mut on_chunk);
            Self::emit4(b, p0, &mut on_chunk);
            rem = rest;
        }
        if rem.len() >= step4 + 2 && (!CHECK_LIMIT || sz64 * 4 <= *rem_max) {
            let (s0, rest) = rem.split_at(step4);
            let a = Self::split4(s0, step);
            if (Self::xor4_chunks(a, ch) & cmask) == 0 {
                if TRACK_MAX {
                    *rem_max -= sz64 * 4;
                }
                Self::emit4(a, p0, &mut on_chunk);
                rem = rest;
            }
        }
        if rem.len() >= step2 + 2 && (!CHECK_LIMIT || sz64 * 2 <= *rem_max) {
            let (s0, rest) = rem.split_at(step2);
            let (c0, c1) = s0.split_at(step);
            if ((hdr_xor0(c0, ch) | hdr_xor0(c1, ch)) & cmask) == 0 {
                if TRACK_MAX {
                    *rem_max -= sz64 * 2;
                }
                on_chunk(&c0[p0..]);
                on_chunk(&c1[p0..]);
                rem = rest;
            }
        }
        if rem.len() >= step + 2 && (!CHECK_LIMIT || sz64 <= *rem_max) {
            let (c0, rest) = rem.split_at(step);
            if (hdr_xor0(c0, ch) & cmask) == 0 {
                if TRACK_MAX {
                    *rem_max -= sz64;
                }
                on_chunk(&c0[p0..]);
                rem = rest;
            }
        }
        rem
    }
    #[inline(always)]
    fn copy_n<const N: usize>(buf: &mut [u8], mut de: usize, mut w: usize, p0: usize, step: usize, sz: usize) -> (usize, usize) {
        for _ in 0..N {
            buf.copy_within(de + p0..de + step, w);
            (w, de) = (w + sz, de + step);
        }
        (de, w)
    }
    #[inline(always)]
    fn scan_uniform_run_in_place<const CHECK_LIMIT: bool>(self, buf: &mut [u8], mut de: usize, mut w: usize, sz: usize, rem_max: &mut u64) -> (usize, usize) {
        let (p0, step, len, sz64) = (self.p0, self.step, buf.len(), sz as u64);
        if !self.valid_step(sz) {
            return (de, w);
        }
        while len - de >= step * 8 + 2 && (!CHECK_LIMIT || sz64 * 8 <= *rem_max) && self.matches_n::<8>(&buf[de..de + step * 8]) {
            *rem_max -= sz64 * 8;
            (de, w) = Self::copy_n::<8>(buf, de, w, p0, step, sz);
        }
        if len - de >= step * 4 + 2 && (!CHECK_LIMIT || sz64 * 4 <= *rem_max) && self.matches_n::<4>(&buf[de..de + step * 4]) {
            *rem_max -= sz64 * 4;
            (de, w) = Self::copy_n::<4>(buf, de, w, p0, step, sz);
        }
        if len - de >= step * 2 + 2 && (!CHECK_LIMIT || sz64 * 2 <= *rem_max) && self.matches_n::<2>(&buf[de..de + step * 2]) {
            *rem_max -= sz64 * 2;
            (de, w) = Self::copy_n::<2>(buf, de, w, p0, step, sz);
        }
        if len - de >= step + 2 && (!CHECK_LIMIT || sz64 <= *rem_max) && self.matches_n::<1>(&buf[de..de + step]) {
            *rem_max -= sz64;
            (de, w) = Self::copy_n::<1>(buf, de, w, p0, step, sz);
        }
        (de, w)
    }
}
#[cold]
#[inline(never)]
fn decode_chunked_slow_shim<'a, F: FnMut(&'a [u8])>(chk: bool, buf: &'a [u8], rem: &'a [u8], cfg: (u64, usize, u64, usize, bool, bool), mut on_data: F) -> Result<SlowChunkEnd, BE> {
    decode_chunked_slow_core(chk, buf, rem, cfg, &mut on_data)
}
#[inline(always)]
fn decode_chunked_driver<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8], (mb, me, mut rem_ext_total, st): (u64, usize, usize, bool), mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    let (mut rem, mut rem_max, no_limit) = (buf, mb, (buf.len() as u64) <= mb);
    if no_limit {
        while let Some((sz_raw, hdr, n_hex_raw, ext_used)) = parse_chunk_hdr_fast(rem, me.min(rem_ext_total)) {
            let (n_hex, sz) = (n_hex_raw & 7, sz_raw & 0xFFFF);
            let (end, step_cur) = (hdr + sz, hdr + sz + 2);
            if step_cur > rem.len() {
                break;
            }
            if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) {
                return Err(E::from(BE::OverheadTooLarge));
            }
            if let Some(m) = UniformChunkMatcher::try_new::<CHK>(rem, n_hex, sz, (buf.len() - rem.len()) as u64, mb - rem_max) {
                rem_ext_total -= ext_used;
                if CHK {
                    rem_max -= sz as u64;
                }
                on_data(&rem[hdr..end]);
                rem = m.scan_uniform_run::<CHK, false>(&rem[end..], sz, &mut rem_max, &mut on_data);
                let pos = buf.len() - rem.len();
                if UniformChunkMatcher::match_crlf_zero_end::<CHK, E>(rem, pos as u64, mb - rem_max)? {
                    return Ok(on_empty(pos + 7));
                }
                if rem.first_chunk::<5>() == Some(b"\r\n0\r\n") {
                    return on_trl(buf, pos + 5, mb - rem_max);
                }
                rem = consume_chunk_crlf::<CHK, E>(rem, st, buf.len() as u64, mb - rem_max)?;
            } else {
                if !starts_with_crlf(&rem[end..]) {
                    break;
                }
                rem_ext_total -= ext_used;
                if CHK {
                    rem_max -= sz as u64;
                }
                on_data(&rem[hdr..end]);
                rem = &rem[step_cur..];
            }
        }
        if let Some(res) = finish_zero_chunk::<CHK, Out, E>(buf, rem, mb - rem_max, &mut on_empty, &mut on_trl) {
            return res;
        }
    }
    match decode_chunked_slow_shim(CHK, buf, rem, (mb, me, rem_max, rem_ext_total, st, no_limit), on_data) {
        Ok(SlowChunkEnd::Empty(end)) => Ok(on_empty(end)),
        Ok(SlowChunkEnd::Trailers(pos, dec)) => on_trl(buf, pos, dec),
        Err(e) => Err(E::from(e)),
    }
}
#[inline(never)]
fn decode_chunked_driver_checked<'a, Out, E: From<BE>>(
    buf: &'a [u8], cfg: (u64, usize, usize, bool), on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    decode_chunked_driver::<true, Out, E>(buf, cfg, on_data, on_empty, on_trl)
}
#[inline(always)]
fn dispatch_chunked<'a, Out, P: BodyPolicy>(
    buf: &'a [u8], policy: &P, on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, P::Error>,
) -> Result<Out, P::Error> {
    let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
    if buf.len() < 102_400 {
        decode_chunked_driver::<false, Out, P::Error>(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl)
    } else {
        decode_chunked_driver_checked(buf, (mb, me, max_ext_total, st), on_data, on_empty, on_trl)
    }
}
#[derive(Clone, Debug)]
struct ChunkedPullCore {
    remaining: u64,
    total: u64,
    read: u64,
    trailer_cursor: u32,
    trailer_count: u32,
    budget_bytes: u32,
    state: ChunkPullState,
    scan_phase: u8,
    hex_digits: u8,
    flags: u8,
}
impl ChunkedPullCore {
    #[inline(always)]
    fn set_hdr_cache(&mut self, buf: &[u8], n: usize, sz: usize) {
        let (hdr, step) = (n + 2, n + sz + 4);
        if self.state == PS::Size
            && (3..=6).contains(&hdr)
            && (4..=0xFFFF).contains(&sz)
            && step >= 9
            && self.total <= u32::MAX as u64
            && let Some(h8) = buf.first_chunk::<8>()
        {
            let (raw, shift) = ((u64::from_le_bytes(*h8) & ((1u64 << (n * 8)) - 1)) | ((CRLF_U16 as u64) << (n * 8)), ((8 - hdr) * 8) as u8);
            (self.remaining, self.trailer_cursor, self.trailer_count, self.hex_digits, self.scan_phase, self.state) = (raw << (shift as u32), (step - 9) as u32, self.total as u32, hdr as u8, shift, PS::SizeCached);
        } else {
            (self.trailer_cursor, self.remaining, self.hex_digits) = (0, 0, 0);
        }
    }
    #[inline(never)]
    fn save_partial_hdr_cache(&mut self, buf: &[u8], n: usize, sz: usize) {
        let (hdr, step) = (n + 2, n + sz + 4);
        if (3..=6).contains(&hdr)
            && (4..=0xFFFF).contains(&sz)
            && step >= 10
            && self.total <= u32::MAX as u64
            && let Some(h4) = buf.first_chunk::<4>()
        {
            let mask = if n == 4 { u32::MAX } else { (1u32 << (n * 8)) - 1 };
            let hex_u32 = u32::from_le_bytes(*h4) & mask;
            let shift = ((8 - hdr) * 8) as u8;
            (self.trailer_cursor, self.trailer_count, self.hex_digits, self.scan_phase) = ((step - 9) as u32, hex_u32, (hdr as u8) | 0x80, shift);
        } else {
            self.hex_digits = 0;
        }
    }
    #[inline(always)]
    fn wire_read(&self) -> u64 {
        if self.state != PS::SizeCached {
            return self.read;
        }
        let delta = self.total - self.trailer_count as u64;
        if delta == 0 {
            return self.read;
        }
        let step = (self.trailer_cursor as u64) + 9;
        let sz = step - (self.hex_digits as u64) - 2;
        let chunks = if delta == sz {
            1
        } else if sz.is_power_of_two() {
            delta >> sz.trailing_zeros()
        } else if delta <= u32::MAX as u64 {
            ((delta as u32) / (sz as u32)) as u64
        } else {
            delta / sz
        };
        self.read + chunks * step
    }
    #[inline(always)]
    fn flush_cached_read(&mut self) {
        if self.state == PS::SizeCached {
            self.read = self.wire_read();
            (self.state, self.trailer_cursor, self.trailer_count, self.remaining, self.hex_digits) = (PS::Size, 0, 0, 0, 0);
        }
    }
    #[inline(always)]
    fn clear_aux(&mut self) {
        (self.trailer_cursor, self.trailer_count, self.budget_bytes, self.remaining, self.hex_digits) = (0, 0, 0, 0, 0);
    }
    #[inline(always)]
    fn finish_done(&mut self, read: u64) {
        self.clear_aux();
        (self.read, self.state) = (read, PS::Done);
    }
    #[inline(always)]
    const fn new() -> Self {
        Self { remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0, budget_bytes: 0, state: PS::Size, scan_phase: 0, hex_digits: 0, flags: 0 }
    }
    #[inline(always)]
    fn reset(&mut self) {
        *self = Self::new();
    }
    #[inline(always)]
    fn is_done(&self) -> bool {
        self.state == PS::Done
    }
    #[inline(always)]
    fn is_errored(&self) -> bool {
        self.state == PS::Errored
    }
    #[inline(always)]
    fn size_hint(&self, max_body: u64) -> SizeHint {
        match self.state {
            PS::Done | PS::Trailers => SizeHint::with_exact(0),
            PS::Data => SizeHint::new(self.remaining, Some(max_body.saturating_sub(self.total))),
            _ => SizeHint::new(0, Some(max_body.saturating_sub(self.total))),
        }
    }
    #[inline(always)]
    fn latched_error<P: BodyPolicy>(&self) -> P::Error {
        P::decode_error(self.scan_phase)
    }
    #[cold]
    #[inline(never)]
    fn latch_if_needed<P: BodyPolicy>(&mut self, e: P::Error) -> P::Error {
        if self.state != PS::Errored {
            (self.state, self.scan_phase) = (PS::Errored, P::encode_error(&e));
        }
        e
    }
    #[inline(always)]
    fn latch_result<P: BodyPolicy, T>(&mut self, res: Result<T, P::Error>) -> Result<T, P::Error> {
        match res {
            Ok(v) => Ok(v),
            Err(e) => Err(self.latch_if_needed::<P>(e)),
        }
    }
    #[inline(always)]
    fn finish_eof<P: BodyPolicy>(&mut self) -> Result<(), P::Error> {
        if self.is_errored() {
            Err(self.latched_error::<P>())
        } else if self.is_done() {
            Ok(())
        } else {
            self.latch_result::<P, _>(Err(P::Error::from(BE::Incomplete)))
        }
    }
    #[inline(always)]
    fn pull_trailers_in_place<const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, policy: &P, b: &[u8], w: usize, read: usize, ds: usize, on_trailer: F) -> Result<InPlaceStep, P::Error> {
        Ok(match self.pull_trailers_inner::<STREAM, P, F>(policy, &b[read..], ds - read, on_trailer)? {
            Step::End { trailers, consumed } => {
                let (ts, te) = if STREAM { (w, w) } else { (ds, ds + trailers.len()) };
                InPlaceStep::End { written: w, consumed: read + consumed, trailers_start: ts, trailers_end: te }
            }
            Step::Incomplete { consumed } | Step::Data { consumed, .. } => InPlaceStep::Incomplete { written: w, consumed: read + consumed },
        })
    }
    #[inline(always)]
    fn step_fast_data<'a>(&mut self, buf: &'a [u8]) -> Option<Step<'a>> {
        let (total, read) = (self.total, self.read);
        if read - total >= 102_390 {
            return None;
        }
        let len = buf.len();
        if len == 0 {
            return Some(Step::Incomplete { consumed: 0 });
        }
        let want = self.remaining;
        if (len as u64) < want {
            self.remaining = want - len as u64;
            self.total = total + len as u64;
            self.read = read + len as u64;
            return Some(Step::Data { data: buf, consumed: len });
        }
        let w = want as usize;
        let (data, rest) = buf.split_at(w);
        let crlf = starts_with_crlf(rest);
        let consumed = w + usize::from(crlf) * 2;
        self.remaining = 0;
        self.total = total + want;
        self.read = read + consumed as u64;
        self.state = if crlf { PS::Size } else { PS::DataCrlf };
        Some(Step::Data { data, consumed })
    }
    #[inline(always)]
    fn step_fast_partial_hdr<'a>(&mut self, buf: &'a [u8], max_body: u64) -> Option<Step<'a>> {
        if self.trailer_cursor == 0 || self.read - self.total >= 102_390 {
            return None;
        }
        let (base, s) = match self.state {
            PS::Size => (0usize, buf),
            PS::DataCrlf => {
                if let [b'\r', b'\n', rest @ ..] = buf {
                    (2, rest)
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let h8 = s.first_chunk::<8>()?;
        let hdr = (self.hex_digits & 7) as usize;
        let raw = u64::from(self.trailer_count) | ((CRLF_U16 as u64) << ((hdr - 2) * 8));
        let shift = self.scan_phase as u32;
        if ((u64::from_le_bytes(*h8) << shift) ^ (raw << shift)) != 0 {
            return None;
        }
        let sz = (self.trailer_cursor as usize) + 7 - hdr;
        let nt_full = self.total + sz as u64;
        if nt_full > max_body {
            return None;
        }
        let after = &s[hdr..];
        if after.len() < sz {
            self.total += after.len() as u64;
            self.read += buf.len() as u64;
            self.remaining = (sz - after.len()) as u64;
            self.state = PS::Data;
            return Some(Step::Data { data: after, consumed: buf.len() });
        }
        let (data, rest) = after.split_at(sz);
        let hit = starts_with_crlf(rest);
        let adv = base + hdr + sz + usize::from(hit) * 2;
        let new_read = self.read + adv as u64;
        self.total = nt_full;
        self.read = new_read;
        if hit && nt_full <= u32::MAX as u64 && nt_full >= (new_read >> 2) {
            (self.remaining, self.trailer_count, self.hex_digits, self.state) = (raw << shift, nt_full as u32, hdr as u8, PS::SizeCached);
        } else {
            self.remaining = 0;
            self.state = if hit { PS::Size } else { PS::DataCrlf };
        }
        Some(Step::Data { data, consumed: adv })
    }
    #[inline(always)]
    fn step_with_mode<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
        if self.state == PS::SizeCached
            && let Some((data, consumed)) = self.step_fast_cached(buf, policy.max_body())
        {
            return Ok(Step::Data { data, consumed });
        }
        if self.state == PS::Data
            && let Some(step) = self.step_fast_data(buf)
        {
            return Ok(step);
        }
        if STREAM && self.state == PS::Trailers {
            return self.pull_trailers_inner::<true, P, F>(policy, buf, 0, on_trailer);
        }
        self.step_slow_size::<STREAM, P, F>(buf, policy, on_trailer)
    }
    #[inline(always)]
    fn step_with<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
        self.step_with_mode::<false, P, _>(buf, policy, noop_trailer)
    }
    #[inline(always)]
    fn step_with_trailers<'a, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, mut on_trailer: F) -> Result<Step<'a>, P::Error> {
        self.step_with_mode::<true, P, _>(buf, policy, &mut on_trailer as &mut dyn FnMut(Trailer<'a>))
    }
    #[inline(always)]
    fn add_ext_budget(&mut self, ext: usize) {
        if ext != 0 {
            self.budget_bytes = self.budget_bytes.saturating_add(ext.min(u32::MAX as usize) as u32);
        }
    }
    #[inline(always)]
    fn parse_streaming_size<'a>(&mut self, rem: &'a [u8], me: usize, max_ext_total: usize, st: bool) -> R<(u64, &'a [u8])> {
        if rem.is_empty() {
            return Err(BE::Incomplete);
        }
        let eff_me = me.min(max_ext_total.saturating_sub(self.budget_bytes as usize));
        let (sz, rest, ext) = if let Some((sz, hdr, _, ext)) = parse_chunk_hdr_fast(rem, eff_me) { (sz as u64, &rem[hdr..], ext) } else { parse_chunk_size_fallback(rem, eff_me, st)? };
        self.add_ext_budget(ext);
        Ok((sz, rest))
    }
    #[inline(always)]
    fn commit_advance(&mut self, adv: usize) -> R<usize> {
        self.read += adv as u64;
        if self.state == PS::Size && self.total < (self.read >> 2) {
            self.trailer_cursor = 0;
        }
        (!overhead_exceeded(self.read, self.total)).then_some(adv).ok_or(BE::OverheadTooLarge)
    }
    #[inline(always)]
    fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize {
        let hit = starts_with_crlf(after);
        self.state = if hit { PS::Size } else { PS::DataCrlf };
        base + usize::from(hit) * 2
    }
    #[inline(always)]
    fn crlf_step<'a>(&mut self, s: &'a [u8], st: bool) -> R<Option<&'a [u8]>> {
        match consume_crlf(s, st) {
            Ok(rest) => {
                self.state = PS::Size;
                Ok(Some(rest))
            }
            Err(true) if overhead_exceeded(self.read.saturating_add(s.len() as u64), self.total) => Err(BE::OverheadTooLarge),
            Err(true) => Ok(None),
            Err(false) => Err(BE::MissingChunkTerminator),
        }
    }
    #[cold]
    #[inline(never)]
    fn pull_trailers_inner<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, on_trailer: F) -> Result<Step<'a>, P::Error> {
        let res = self.pull_trailers_tx::<STREAM, P, F>(policy, buf, ts, on_trailer);
        self.latch_result::<P, _>(res)
    }
    #[inline]
    fn pull_trailers_tx<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, policy: &P, buf: &'a [u8], ts: usize, mut on_trailer: F) -> Result<Step<'a>, P::Error> {
        let (lim, max_total) = (trailer_overhead_limit(self.read.saturating_add(buf.len() as u64), self.total, self.read), policy.total_budgets().1);
        let mut rem_bytes = max_total.saturating_sub(self.budget_bytes as usize);
        let done_end = |s: &mut Self, te, consumed| -> Result<Step<'a>, P::Error> {
            let nr = s.read.saturating_add(consumed as u64);
            bail_if!(overhead_exceeded(nr, s.total), P::Error::from(BE::OverheadTooLarge));
            s.finish_done(nr);
            Ok(Step::End { trailers: if STREAM { &[] } else { &buf[ts..te] }, consumed })
        };
        let done_inc = |s: &mut Self, adv: usize, rem: u64, cur: usize, cnt: usize, rem_b: usize| -> Result<Step<'a>, P::Error> {
            let nr = s.read.saturating_add(adv as u64);
            bail_if!(overhead_exceeded(nr.saturating_add((buf.len() - adv) as u64), s.total), P::Error::from(BE::OverheadTooLarge));
            (s.trailer_cursor, s.trailer_count, s.budget_bytes, s.remaining, s.read) = (cur as u32, cnt as u32, max_total.saturating_sub(rem_b).min(u32::MAX as usize) as u32, rem, nr);
            Ok(Step::Incomplete { consumed: adv })
        };
        let (mut pos, mut cnt, st, max_content) = (ts.saturating_add(self.trailer_cursor as usize), self.trailer_count as usize, policy.limits().2, policy.trailer_limits().1);
        if self.remaining != 0 {
            let s = buf.get(pos..).unwrap_or(&[]);
            let lim_s = &s[..s.len().min(max_content.saturating_add(1))];
            let from = (self.remaining as usize).min(lim_s.len());
            let (rel, adv, cur, min_eol) = (scan_bytes_swar::<false>(&lim_s[from..]), if STREAM { pos } else { ts }, if STREAM { 0 } else { pos - ts }, if st { 2usize } else { 1usize });
            if rel == usize::MAX {
                return if s.len() > max_content || s.len().saturating_add(min_eol) > rem_bytes { Err(P::Error::from(BE::MalformedTrailer)) } else { done_inc(self, adv, lim_s.len() as u64, cur, cnt, rem_bytes) };
            }
            let eol = from + rel;
            match consume_crlf(&s[eol..], st) {
                Ok(rest) => {
                    let after = buf.len() - rest.len();
                    let line_len = after - pos;
                    bail_if!(after >= lim, P::Error::from(BE::OverheadTooLarge));
                    bail_if!(eol > max_content || line_len > rem_bytes, P::Error::from(BE::MalformedTrailer));
                    let col = policy.validate_trailer_with_eol(buf, pos, pos + eol, cnt + 1)?;
                    on_trailer(Trailer { name: &buf[pos..pos + col], value: trim_ows(&buf[pos + col + 1..pos + eol]) });
                    (cnt, pos, rem_bytes, self.remaining) = (cnt + 1, after, rem_bytes - line_len, 0);
                }
                Err(true) => {
                    bail_if!(eol > max_content || s.len().saturating_add(1) > rem_bytes, P::Error::from(BE::MalformedTrailer));
                    let col = find_colon_swar(&s[..eol]);
                    bail_if!(col == 0 || col >= eol, P::Error::from(BE::MalformedTrailer));
                    return done_inc(self, adv, eol as u64, cur, cnt, rem_bytes);
                }
                Err(false) => return Err(P::Error::from(BE::MalformedTrailer)),
            }
        }
        match if STREAM { policy.scan_trailers_fast_cb(buf, pos, cnt, lim, rem_bytes, &mut on_trailer) } else { policy.scan_trailers_fast(buf, pos, cnt, lim, rem_bytes) } {
            FastTrailerScan::Complete { end, consumed } => return done_end(self, end, consumed),
            FastTrailerScan::Partial { pos: np, count: nc, bytes } => (pos, cnt, rem_bytes) = (np, nc, rem_bytes.saturating_sub(bytes)),
        }
        let (done, next_pos, next_cnt, next_rem_bytes) = scan_trailers(policy, buf, pos, cnt, lim, rem_bytes, on_trailer)?;
        match done {
            Some((te, consumed)) => done_end(self, te, consumed),
            None => {
                let rem = buf.get(next_pos..).unwrap_or(&[]);
                let scanned = if rem.is_empty() || rem[0] == b'\r' || rem[0] == b'\n' { 0 } else { rem.len().min(max_content.saturating_add(1)) - usize::from(rem.last() == Some(&b'\r')) };
                let (adv, cur) = if STREAM { (next_pos, 0) } else { (ts, next_pos - ts) };
                done_inc(self, adv, scanned as u64, cur, next_cnt, next_rem_bytes)
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn in_place_size_loop_checked<const ONESHOT: bool, P: BodyPolicy>(&mut self, b: &mut [u8], rw: (usize, usize), policy: &P) -> Result<InPlaceLoopOut, P::Error> {
        self.in_place_size_loop::<true, ONESHOT, P>(b, rw, policy)
    }
    #[inline]
    fn in_place_step_with<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> {
        let res = self.in_place_step_tx::<false, P, _>(b, policy, noop_trailer);
        self.latch_result::<P, _>(res)
    }
    #[inline]
    fn in_place_step_with_trailers<P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, b: &mut [u8], policy: &P, mut on_trailer: F) -> Result<InPlaceStep, P::Error> {
        let res = self.in_place_step_tx::<true, P, _>(b, policy, &mut on_trailer as &mut dyn FnMut(Trailer<'_>));
        self.latch_result::<P, _>(res)
    }
    #[inline]
    fn in_place_step_tx<const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'_>)>(&mut self, b: &mut [u8], policy: &P, on_trailer: F) -> Result<InPlaceStep, P::Error> {
        let rw = match self.state {
            PS::Errored => return Err(self.latched_error::<P>()),
            PS::Size | PS::SizeCached => {
                self.flush_cached_read();
                (0usize, 0usize)
            }
            PS::Data | PS::DataCrlf => {
                let take = if self.state == PS::Data {
                    if b.is_empty() {
                        return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 });
                    }
                    let t = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r));
                    (self.remaining, self.total) = (self.remaining - t as u64, self.total + t as u64);
                    if self.remaining != 0 {
                        self.commit_advance(t)?;
                        return Ok(InPlaceStep::Incomplete { written: t, consumed: t });
                    }
                    t
                } else {
                    0
                };
                match self.crlf_step(&b[take..], policy.limits().2)? {
                    Some(rest) => {
                        let n = b.len() - rest.len();
                        self.commit_advance(n)?;
                        (n, take)
                    }
                    None => {
                        self.state = PS::DataCrlf;
                        if take != 0 {
                            self.commit_advance(take)?;
                        }
                        return Ok(InPlaceStep::Incomplete { written: take, consumed: take });
                    }
                }
            }
            PS::Trailers => return self.pull_trailers_in_place::<STREAM, P, F>(policy, b, 0, 0, 0, on_trailer),
            PS::Done | PS::Fixed => return Ok(InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }),
        };
        match if (self.read - self.total).saturating_add(b.len() as u64) < 102_400 { self.in_place_size_loop::<false, false, P>(b, rw, policy)? } else { self.in_place_size_loop_checked::<false, P>(b, rw, policy)? } {
            InPlaceLoopOut::Step(step) => Ok(step),
            InPlaceLoopOut::Trailers { w, read, ds } => self.pull_trailers_in_place::<STREAM, P, F>(policy, b, w, read, ds, on_trailer),
        }
    }
    #[inline]
    fn try_fast_chunk<'a>(&mut self, buf: &'a [u8], base: usize, s: &'a [u8], mb: u64, me: usize, max_ext_total: usize) -> Option<Step<'a>> {
        let (total, read) = (self.total, self.read);
        let eff_me = me.min(max_ext_total.saturating_sub(self.budget_bytes as usize));
        let (sz_u64, hdr, n_hex, ext) = if let Some((sz, hdr, n_hex, ext)) = parse_chunk_hdr_fast(s, eff_me) {
            (sz as u64, hdr, n_hex, ext)
        } else if maybe_long_chunk_hdr(s)
            && let Some((sz, hdr, ext)) = parse_chunk_hdr_long(s, eff_me)
        {
            (sz, hdr, 0, ext)
        } else {
            return None;
        };
        if sz_u64 > mb.saturating_sub(total) {
            return None;
        }
        let after = &s[hdr..];
        if sz_u64 <= after.len() as u64 {
            let sz = sz_u64 as usize;
            let (data, rest) = after.split_at(sz);
            let hit = starts_with_crlf(rest);
            let adv = base + hdr + sz + usize::from(hit) * 2;
            let (new_total, new_read) = (total + sz_u64, read + adv as u64);
            if (ext != 0 || n_hex == 0) && overhead_exceeded(new_read, new_total) {
                return None;
            }
            self.add_ext_budget(ext);
            (self.total, self.read, self.state) = (new_total, new_read, if hit { PS::Size } else { PS::DataCrlf });
            if n_hex != 0 && ext == 0 && new_total >= (new_read >> 2) {
                if hit {
                    self.set_hdr_cache(s, n_hex, sz);
                } else {
                    self.save_partial_hdr_cache(s, n_hex, sz);
                }
            } else {
                (self.trailer_cursor, self.remaining, self.hex_digits) = (0, 0, 0);
            }
            return Some(Step::Data { data, consumed: adv });
        }
        let (new_read, new_total) = (read + buf.len() as u64, total + after.len() as u64);
        if (ext != 0 || n_hex == 0) && overhead_exceeded(new_read, new_total) {
            return None;
        }
        self.add_ext_budget(ext);
        (self.read, self.state) = (new_read, PS::Data);
        let full_total = total + sz_u64;
        let full_read = read + (base + hdr) as u64 + sz_u64 + 2;
        if n_hex != 0 && ext == 0 && full_total >= (full_read >> 2) {
            self.save_partial_hdr_cache(s, n_hex, sz_u64 as usize);
        } else {
            self.hex_digits = 0;
        }
        if !after.is_empty() {
            (self.remaining, self.total) = (sz_u64 - after.len() as u64, new_total);
            Some(Step::Data { data: after, consumed: buf.len() })
        } else {
            self.remaining = sz_u64;
            Some(Step::Incomplete { consumed: buf.len() })
        }
    }
    #[inline(always)]
    fn is_incomplete_fast_hdr(s: &[u8]) -> bool {
        if s.is_empty() {
            return true;
        }
        if s.len() > 5 {
            return false;
        }
        let body = if s[s.len() - 1] == b'\r' { &s[..s.len() - 1] } else { s };
        !body.is_empty() && body.len() <= 4 && body.iter().all(u8::is_ascii_hexdigit)
    }
    #[inline(never)]
    fn step_slow_size<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
        if (self.hex_digits & 0x80) != 0
            && let Some(step) = self.step_fast_partial_hdr(buf, policy.max_body())
        {
            return Ok(step);
        }
        let ((mb, me, _), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
        if let Some(st) = self.step_non_cached_fast(buf, mb, me, max_ext_total) {
            return Ok(st);
        }
        self.step_slow_rare::<STREAM, P, F>(buf, policy, on_trailer)
    }
    #[cold]
    #[inline(never)]
    fn step_non_cached_fast<'a>(&mut self, buf: &'a [u8], max_body: u64, max_ext: usize, max_ext_total: usize) -> Option<Step<'a>> {
        self.flush_cached_read();
        let (total, read) = (self.total, self.read);
        if read - total >= 102_390 {
            return None;
        }
        if buf.is_empty() && matches!(self.state, PS::Size | PS::DataCrlf) {
            return Some(Step::Incomplete { consumed: 0 });
        }
        let (base, s) = match self.state {
            PS::Size => (0usize, buf),
            PS::DataCrlf => {
                if let [b'\r', b'\n', rest @ ..] = buf {
                    (2, rest)
                } else if buf == b"\r" {
                    return Some(Step::Incomplete { consumed: 0 });
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        if is_zero_chunk_end(s) {
            self.finish_done(read + (base + 5) as u64);
            return Some(Step::End { trailers: &[], consumed: base + 5 });
        }
        if let Some(st) = self.try_fast_chunk(buf, base, s, max_body, max_ext, max_ext_total) {
            return Some(st);
        }
        if Self::is_incomplete_fast_hdr(s) {
            if base == 2 {
                (self.read, self.state) = (read + 2, PS::Size);
                return Some(Step::Incomplete { consumed: 2 });
            }
            return Some(Step::Incomplete { consumed: 0 });
        }
        None
    }
    #[cold]
    #[inline(never)]
    fn step_slow_rare<'a, const STREAM: bool, P: BodyPolicy, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], policy: &P, on_trailer: F) -> Result<Step<'a>, P::Error> {
        let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
        match self.step_slow_rare_core(buf, mb, me, max_ext_total, st) {
            Ok(step) => Ok(step),
            Err(SlowErr::Errored) => Err(self.latched_error::<P>()),
            Err(SlowErr::Trailers(ts)) => self.pull_trailers_inner::<STREAM, P, F>(policy, buf, ts, on_trailer),
            Err(SlowErr::Body(e)) => Err(self.latch_if_needed::<P>(P::Error::from(e))),
        }
    }
    #[cold]
    #[inline(never)]
    fn step_slow_rare_core<'a>(&mut self, buf: &'a [u8], mb: u64, me: usize, max_ext_total: usize, st: bool) -> Result<Step<'a>, SlowErr> {
        self.step_slow_tx_core(buf, mb, me, max_ext_total, st)
    }
    #[inline]
    fn step_slow_tx_core<'a>(&mut self, buf: &'a [u8], mb: u64, me: usize, max_ext_total: usize, st: bool) -> Result<Step<'a>, SlowErr> {
        let (total, read) = (self.total, self.read);
        if read - total < 102_390 && self.state == PS::Size && buf.len() >= 3 && buf[0] == b'0' && starts_with_crlf(&buf[1..]) {
            self.clear_aux();
            self.state = PS::Trailers;
            return Err(SlowErr::Trailers(3));
        }
        let rem = match self.state {
            PS::Errored => return Err(SlowErr::Errored),
            PS::Data if buf.is_empty() => return Ok(Step::Incomplete { consumed: 0 }),
            PS::Data => {
                let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                let (data, after) = buf.split_at(take);
                (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                let adv = if self.remaining != 0 {
                    take
                } else {
                    self.trailer_cursor = 0;
                    self.finish_crlf(take, after)
                };
                return Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(SlowErr::Body)? });
            }
            PS::Size | PS::SizeCached => buf,
            PS::DataCrlf => match self.crlf_step(buf, st).map_err(SlowErr::Body)? {
                Some(rest) => rest,
                None => return Ok(Step::Incomplete { consumed: 0 }),
            },
            PS::Trailers => return Err(SlowErr::Trailers(0)),
            PS::Done | PS::Fixed => return Ok(Step::End { trailers: &[], consumed: 0 }),
        };
        let prev_ext = self.budget_bytes;
        let (sz, after_hdr) = match self.parse_streaming_size(rem, me, max_ext_total, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                let pos = buf.len() - rem.len();
                self.read += pos as u64;
                if self.state == PS::Size && self.total < (self.read >> 2) {
                    self.trailer_cursor = 0;
                }
                bail_if!(overhead_exceeded(self.read.saturating_add(rem.len() as u64), self.total), SlowErr::Body(BE::OverheadTooLarge));
                return Ok(Step::Incomplete { consumed: pos });
            }
            Err(e) => return Err(SlowErr::Body(e)),
        };
        bail_if!(sz > mb.saturating_sub(self.total), SlowErr::Body(BE::BodyTooLarge));
        let hdr = buf.len() - after_hdr.len();
        if sz == 0 {
            self.clear_aux();
            if starts_with_crlf(after_hdr) {
                let consumed = self.commit_advance(hdr + 2).map_err(SlowErr::Body)?;
                self.state = PS::Done;
                return Ok(Step::End { trailers: &[], consumed });
            }
            self.state = PS::Trailers;
            return Err(SlowErr::Trailers(hdr));
        }
        if sz > after_hdr.len() as u64 {
            let av = after_hdr.len();
            self.trailer_cursor = 0;
            if av == 0 {
                (self.remaining, self.state) = (sz, PS::Data);
                return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len()).map_err(SlowErr::Body)? });
            }
            (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64);
            return Ok(Step::Data { data: after_hdr, consumed: self.commit_advance(buf.len()).map_err(SlowErr::Body)? });
        }
        let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
        self.total += rsz as u64;
        let adv = self.finish_crlf(hdr + rsz, after_data);
        let consumed = self.commit_advance(adv).map_err(SlowErr::Body)?;
        if self.state == PS::Size
            && self.budget_bytes == prev_ext
            && self.total >= (self.read >> 2)
            && let Some(n) = (rem.len() - after_hdr.len()).checked_sub(2)
            && (1..=4).contains(&n)
            && starts_with_crlf(&rem[n..])
        {
            self.set_hdr_cache(rem, n, rsz);
        } else {
            self.trailer_cursor = 0;
        }
        Ok(Step::Data { data, consumed })
    }
    #[inline(always)]
    fn step_fast_cached<'a>(&mut self, buf: &'a [u8], max_body: u64) -> Option<(&'a [u8], usize)> {
        let step = (self.trailer_cursor as usize) + 9;
        let b = buf.get(..step)?;
        let (body, crlf) = b.split_last_chunk::<2>()?;
        let h = u64::from_le_bytes(*b.first_chunk::<8>()?) << (self.scan_phase as u32);
        if ((h ^ self.remaining) | ((u16::from_le_bytes(*crlf) ^ CRLF_U16) as u64)) != 0 {
            return None;
        }
        let data = &body[(self.hex_digits & 7) as usize..];
        let nt = self.total + data.len() as u64;
        if nt > max_body {
            return None;
        }
        self.total = nt;
        Some((data, step))
    }
    #[inline(always)]
    fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, P: BodyPolicy>(&mut self, buf: &mut [u8], rw: (usize, usize), policy: &P) -> Result<InPlaceLoopOut, P::Error> {
        let ((mb, me, st), (max_ext_total, _)) = (policy.limits(), policy.total_budgets());
        match self.in_place_size_loop_core::<CHK, ONESHOT>(buf, rw, (mb, me, st, max_ext_total)).map_err(P::Error::from)? {
            InPlaceCoreOut::Step(step) => Ok(InPlaceLoopOut::Step(step)),
            InPlaceCoreOut::Trailers { w, read, ds } => Ok(InPlaceLoopOut::Trailers { w, read, ds }),
            InPlaceCoreOut::OneshotTrailers { w, ds, tot } => {
                let d = trailers_slice_inner::<false, P>(policy, buf, ds, tot, noop_trailer)?;
                Ok(InPlaceLoopOut::Step(InPlaceStep::End { written: w, consumed: d.consumed, trailers_start: ds, trailers_end: ds + d.trailers.len() }))
            }
        }
    }
    #[inline(never)]
    fn in_place_size_loop_core<const CHK: bool, const ONESHOT: bool>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), (mb, me, st, max_ext_total): (u64, usize, bool, usize)) -> Result<InPlaceCoreOut, BE> {
        let (len, base, mut read, mut w, mut rem_max, mut rem_ext_total) = (
            buf.len(),
            if ONESHOT { 0 } else { self.read - sr as u64 },
            sr,
            sw,
            if ONESHOT { mb } else { mb.saturating_sub(self.total) },
            if ONESHOT { max_ext_total } else { max_ext_total.saturating_sub(self.budget_bytes as usize) },
        );
        macro_rules! set { ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } }; }
        macro_rules! chk_ovh {
            ($r:expr, $d:expr) => {
                bail_if!(CHK && overhead_exceeded($r, $d), BE::OverheadTooLarge);
            };
        }
        loop {
            let rem = &buf[read..];
            let mut fast_u: Option<UniformChunkMatcher> = None;
            let (sz, ds) = if let Some((sz, hdr, n_hex, ext)) = parse_chunk_hdr_fast(rem, me.min(rem_ext_total)) {
                if ext != 0 {
                    rem_ext_total -= ext;
                    if !ONESHOT {
                        self.add_ext_budget(ext);
                    }
                } else {
                    fast_u = UniformChunkMatcher::try_new::<CHK>(rem, n_hex, sz, base + read as u64, mb - rem_max);
                }
                (sz as u64, read + hdr)
            } else if is_zero_chunk_end(rem) {
                let (ds, end, tot) = (read + 3, read + 5, mb - rem_max);
                chk_ovh!(base + end as u64, tot);
                set!(read = base + end as u64, total = tot, budget_bytes = 0, state = PS::Done);
                return Ok(InPlaceCoreOut::Step(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds }));
            } else {
                let parsed = if ONESHOT {
                    parse_chunk_size_fallback(rem, me.min(rem_ext_total), st).map(|(sz, a, ext)| {
                        rem_ext_total = rem_ext_total.saturating_sub(ext);
                        (sz, a)
                    })
                } else {
                    let r = self.parse_streaming_size(rem, me, max_ext_total, st);
                    rem_ext_total = max_ext_total.saturating_sub(self.budget_bytes as usize);
                    r
                };
                match parsed {
                    Ok((sz, after)) => (sz, len - after.len()),
                    Err(e) => {
                        set!(read = base + read as u64, total = mb - rem_max);
                        bail_if!(e != BE::Incomplete, e);
                        chk_ovh!(base + len as u64, mb - rem_max);
                        return if ONESHOT { Err(BE::Incomplete) } else { Ok(InPlaceCoreOut::Step(InPlaceStep::Incomplete { written: w, consumed: read })) };
                    }
                }
            };
            if sz > rem_max {
                set!(read = base + read as u64, total = mb - rem_max);
                return Err(BE::BodyTooLarge);
            }
            if sz == 0 {
                let tot = mb - rem_max;
                if starts_with_crlf(&buf[ds..]) {
                    let end = ds + 2;
                    chk_ovh!(base + end as u64, tot);
                    set!(read = base + end as u64, total = tot, budget_bytes = 0, state = PS::Done);
                    return Ok(InPlaceCoreOut::Step(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds }));
                }
                if ONESHOT {
                    return Ok(InPlaceCoreOut::OneshotTrailers { w, ds, tot });
                }
                set!(read = base + read as u64, total = tot, trailer_cursor = 0, trailer_count = 0, budget_bytes = 0, remaining = 0, state = PS::Trailers);
                return Ok(InPlaceCoreOut::Trailers { w, read, ds });
            }
            let av = len - ds;
            if sz > av as u64 {
                bail_if!(usize::try_from(sz).is_err(), BE::ChunkSizeOverflow);
                if ONESHOT {
                    return Err(incomplete_err::<CHK, BE>(ds as u64, mb - rem_max));
                }
                if av > 0 && ds != w {
                    buf.copy_within(ds..len, w);
                }
                (w, rem_max) = (w + av, rem_max - av as u64);
                set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data);
                chk_ovh!(self.read, self.total);
                return Ok(InPlaceCoreOut::Step(InPlaceStep::Incomplete { written: w, consumed: len }));
            }
            let (szu, mut de) = (sz as usize, ds + sz as usize);
            if ds != w {
                buf.copy_within(ds..de, w);
            }
            (w, rem_max) = (w + szu, rem_max - sz);
            if let Some(m) = fast_u {
                (de, w) = if ((len - de) as u64) <= rem_max { m.scan_uniform_run_in_place::<false>(buf, de, w, szu, &mut rem_max) } else { m.scan_uniform_run_in_place::<true>(buf, de, w, szu, &mut rem_max) };
                if UniformChunkMatcher::match_crlf_zero_end::<CHK, BE>(&buf[de..], base + de as u64, mb - rem_max)? {
                    let (ts, end, tot) = (de + 5, de + 7, mb - rem_max);
                    set!(read = base + end as u64, total = tot, budget_bytes = 0, state = PS::Done);
                    return Ok(InPlaceCoreOut::Step(InPlaceStep::End { written: w, consumed: end, trailers_start: ts, trailers_end: ts }));
                }
            }
            read = if starts_with_crlf(&buf[de..]) {
                de + 2
            } else {
                match consume_crlf_slow(&buf[de..], st) {
                    Ok(next) => len - next.len(),
                    Err(inc) => {
                        let tot = mb - rem_max;
                        set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
                        chk_ovh!(base + de as u64, tot);
                        bail_if!(!inc, BE::MissingChunkTerminator);
                        chk_ovh!(base + len as u64, tot);
                        return if ONESHOT { Err(BE::Incomplete) } else { Ok(InPlaceCoreOut::Step(InPlaceStep::Incomplete { written: w, consumed: de })) };
                    }
                }
            };
            if CHK && overhead_exceeded(base + read as u64, mb - rem_max) {
                set!(read = base + read as u64, total = mb - rem_max);
                return Err(BE::OverheadTooLarge);
            }
        }
    }
}
enum SlowErr {
    Errored,
    Trailers(usize),
    Body(BE),
}
enum InPlaceCoreOut {
    Step(InPlaceStep),
    Trailers { w: usize, read: usize, ds: usize },
    OneshotTrailers { w: usize, ds: usize, tot: u64 },
}
enum InPlaceLoopOut {
    Step(InPlaceStep),
    Trailers { w: usize, read: usize, ds: usize },
}
const FA_CLOSE: u16 = 1 << 0;
const FA_KEEP_ALIVE: u16 = 1 << 1;
const FA_EXP_100: u16 = 1 << 2;
const FA_EXP_FAIL: u16 = 1 << 3;
const FA_RESP: u16 = 1 << 4;
const FA_ALLOW_TE_LIST: u16 = 1 << 5;
const FA_CL: u16 = 1 << 6;
const FA_TE: u16 = 1 << 7;
const FA_CHUNK: u16 = 1 << 8;
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct FramingAccum {
    max_body: u64,
    cl_value: u64,
    flags: u16,
}
impl FramingAccum {
    #[inline(always)]
    pub const fn new(response: bool, allow_te_list: bool, max_body: u64) -> Self {
        Self { max_body, cl_value: 0, flags: (if response { FA_RESP } else { 0 }) | (if allow_te_list { FA_ALLOW_TE_LIST } else { 0 }) }
    }
    #[inline(always)]
    pub fn push_connection_token(&mut self, tok: &[u8]) {
        if tok.len() == 5 && tok.eq_ignore_ascii_case(b"close") {
            self.flags |= FA_CLOSE;
        } else if tok.len() == 10 && tok.eq_ignore_ascii_case(b"keep-alive") {
            self.flags |= FA_KEEP_ALIVE;
        }
    }
    #[inline]
    pub fn push_connection_value(&mut self, val: &[u8]) {
        for tok in val.split(|&b| b == b',').map(trim_ows) {
            self.push_connection_token(tok);
        }
    }
    #[inline(always)]
    pub fn push_expect_value(&mut self, val: &[u8]) {
        if (self.flags & FA_RESP) != 0 {
            return;
        }
        let mut saw_any = false;
        for tok in val.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
            saw_any = true;
            self.flags |= if tok.eq_ignore_ascii_case(b"100-continue") { FA_EXP_100 } else { FA_EXP_FAIL };
        }
        if !saw_any {
            self.flags |= FA_EXP_FAIL;
        }
    }
    #[inline]
    pub fn push_known_framing(&mut self, header: KnownHeader, val: &[u8], version: u8) -> R<()> {
        match header {
            KnownHeader::ContentLength => {
                bail_if!((self.flags & FA_CL) != 0, BE::FramingConflict);
                let cl = parse_content_length(trim_ows(val)).ok_or(BE::MalformedContentLength)?;
                bail_if!(cl > self.max_body, BE::BodyTooLarge);
                (self.flags, self.cl_value) = (self.flags | FA_CL, cl);
                Ok(())
            }
            KnownHeader::TransferEncoding => {
                let vb = trim_ows(val);
                if (self.flags & FA_ALLOW_TE_LIST) == 0 {
                    bail_if!((self.flags & FA_TE) != 0 || version == 0 || !vb.eq_ignore_ascii_case(b"chunked"), BE::FramingConflict);
                    self.flags |= FA_TE | FA_CHUNK;
                    return Ok(());
                }
                bail_if!(version == 0 || (self.flags & FA_CHUNK) != 0, BE::FramingConflict);
                self.flags |= FA_TE;
                if vb.eq_ignore_ascii_case(b"chunked") || marbhttp_header_secure::_swar::te_list_line(vb).ok_or(BE::FramingConflict)? {
                    self.flags |= FA_CHUNK;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    #[inline(always)]
    pub fn push_framing_pair(&mut self, name: &[u8], val: &[u8], version: u8) -> R<()> {
        match classify_known_header(name) {
            Some(kh @ (KnownHeader::ContentLength | KnownHeader::TransferEncoding)) => self.push_known_framing(kh, val, version),
            _ => Ok(()),
        }
    }
    #[inline(always)]
    pub fn push_header(&mut self, name: &[u8], val: &[u8], version: u8) -> R<()> {
        match classify_known_header(name) {
            Some(kh @ (KnownHeader::ContentLength | KnownHeader::TransferEncoding)) => self.push_known_framing(kh, val, version)?,
            Some(KnownHeader::Connection) => self.push_connection_value(val),
            Some(KnownHeader::Expect) => self.push_expect_value(val),
            _ => {}
        }
        Ok(())
    }
    #[inline(always)]
    pub const fn persists(&self, version: u8) -> bool {
        (self.flags & FA_CLOSE) == 0 && (version >= 1 || (self.flags & FA_KEEP_ALIVE) != 0)
    }
    #[inline(always)]
    pub fn finish_with_keep_alive_and_expect(self, version: u8, status: Option<u16>, default: Framing) -> R<(Framing, bool, bool)> {
        bail_if!(version > 1, BE::FramingConflict);
        bail_if!((self.flags & (FA_RESP | FA_EXP_FAIL)) == FA_EXP_FAIL, BE::ExpectationFailed);
        let (cl, te, ch) = ((self.flags & FA_CL) != 0, (self.flags & FA_TE) != 0, (self.flags & FA_CHUNK) != 0);
        bail_if!(cl && te || (te && !ch), BE::FramingConflict);
        if (self.flags & FA_RESP) != 0 {
            bail_if!(matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), BE::FramingConflict);
        }
        let (ka, exp) = (self.persists(version), version >= 1 && (self.flags & FA_EXP_100) != 0);
        Ok((decide_framing(cl.then_some(self.cl_value), ch, default)?, ka, exp))
    }
}
#[inline]
fn framing_keep_alive_expect_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool, bool)> {
    let mut acc = FramingAccum::new(status.is_some(), allow_te_list, max_body);
    for pair in pairs {
        let (name, val) = pair?;
        acc.push_header(name, val, version)?;
    }
    acc.finish_with_keep_alive_and_expect(version, status, default)
}
#[inline]
fn framing_and_keep_alive_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> {
    framing_keep_alive_expect_from_pairs(pairs, version, status, default, allow_te_list, max_body).map(|(f, ka, _)| (f, ka))
}
#[inline]
fn framing_keep_alive_expect_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool, bool)> {
    let span = |s: Span| (s.off as usize).checked_add(s.len as usize).and_then(|e| buf.get(s.off as usize..e)).ok_or(BE::Incomplete);
    framing_keep_alive_expect_from_pairs(headers.iter().map(|h| Ok((span(h.name)?, span(h.value)?))), version, status, default, allow_te_list, max_body)
}
#[inline]
fn framing_and_keep_alive_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, status: Option<u16>, default: Framing, allow_te_list: bool, max_body: u64) -> R<(Framing, bool)> {
    framing_keep_alive_expect_from_span_headers_inner(buf, headers, version, status, default, allow_te_list, max_body).map(|(f, ka, _)| (f, ka))
}
#[inline(always)]
pub(crate) const fn forbids_response_framing(code: u16, method: RequestMethod) -> bool {
    code < 200 || code == 204 || (matches!(method, RequestMethod::Connect) && code < 300)
}
#[doc(hidden)]
#[inline(always)]
pub fn wrap_response_framing_ka<E: From<BE>>(code: u16, method: RequestMethod, max_body: u64, f: impl FnOnce(u64) -> Result<(Framing, bool), E>) -> Result<(Framing, bool), E> {
    bail_if!(!(100..=999).contains(&code), E::from(BE::FramingConflict));
    let no_body = matches!(marbhttp_header_secure::binary_http::response_framing(code, None, method), marbhttp_header_secure::binary_http::Framing::NoBody);
    let (res, ka) = f(if no_body { u64::MAX } else { max_body })?;
    bail_if!((forbids_response_framing(code, method) && res != Framing::CloseDelimited) || (code == 304 && res == Framing::Chunked), E::from(BE::FramingConflict));
    let final_framing = if no_body { Framing::NoBody } else { res };
    Ok((final_framing, ka && !response_disables_keep_alive(code, method) && final_framing != Framing::CloseDelimited))
}
macro_rules! framing_wrappers {
    (
        $(
            $name:ident / $cfg_name:ident $([$($g:tt)*])? ($($p:ident: $pt:ty),*) : $doc:literal / $cdoc:literal => |$c:ident| $body:expr;
        )*
    ) => {
        $(
            #[doc = $doc]
            pub fn $name $(<$($g)*>)? ($($p: $pt),*) -> R<Framing> {
                $cfg_name($($p),*, &UNBOUNDED_FRAMING_CFG)
            }
            #[doc = $cdoc]
            pub fn $cfg_name $(<$($g)*>)? ($($p: $pt,)* $c: &BodyConfig) -> R<Framing> {
                $body
            }
        )*
    };
}
framing_wrappers!(
    framing_from_request_span_headers / framing_from_request_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8)
        : "Determines HTTP request body framing from a raw buffer and `&[marbhttp_header_secure::Header]` slice."
        / "Determines HTTP request body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, and `cfg`."
        => |cfg| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, Framing::NoBody, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f);
    framing_from_response_span_headers / framing_from_response_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod)
        : "Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, and `method`."
        / "Determines HTTP response body framing from a raw buffer, `&[marbhttp_header_secure::Header]` slice, status `code`, `method`, and `cfg`."
        => |cfg| wrap_response_framing_ka(code, method, cfg.max_body, |lim| {
            framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)
        }).map(|(f, _)| f);
    framing_from_headers / framing_from_headers_with_config['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: Framing)
        : "Determines HTTP body framing from header pairs, HTTP minor `version`, and fallback `default`."
        / "Determines HTTP body framing from header pairs, HTTP minor `version`, fallback `default`, and `cfg`."
        => |cfg| framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f);
    framing_from_request_headers / framing_from_request_headers_with_config['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8)
        : "Determines HTTP request body framing from header pairs and HTTP minor `version`."
        / "Determines HTTP request body framing from header pairs, HTTP minor `version`, and `cfg`."
        => |cfg| framing_from_headers_with_config(headers, version, Framing::NoBody, cfg);
    framing_from_response_headers / framing_from_response_headers_with_config['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RequestMethod)
        : "Determines HTTP response body framing from header pairs, `version`, status `code`, and `method`."
        / "Determines HTTP response body framing from header pairs, `version`, status `code`, `method`, and `cfg`."
        => |cfg| wrap_response_framing_ka(code, method, cfg.max_body, |lim| {
            framing_and_keep_alive_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim)
        }).map(|(f, _)| f);
    framing_from_span_headers / framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing)
        : "Determines HTTP body framing from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice."
        / "Determines HTTP body framing from a raw buffer, dynamic `&[marbhttp_header_secure::Header]` slice, and `cfg`."
        => |cfg| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body).map(|(f, _)| f);
);
#[doc = "Policy-generic buffered Content-Length decode returning the first `cl` bytes without copying."]
#[inline(always)]
pub fn decode_cl_with_policy<'a, P: BodyPolicy>(buf: &'a [u8], cl: u64, policy: &P) -> Result<&'a [u8], P::Error> {
    bail_if!(cl > policy.max_body(), P::Error::from(BE::BodyTooLarge));
    buf.get(..usize::try_from(cl).map_err(|_| P::Error::from(BE::BodyTooLarge))?).ok_or_else(|| P::Error::from(BE::Incomplete))
}
#[doc = "Policy-generic buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes."]
#[inline(always)]
pub fn decode_chunked_with_policy<P: BodyPolicy, F: FnMut(&[u8])>(buf: &[u8], policy: &P, f: F) -> Result<usize, P::Error> {
    dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, noop_trailer).map(|d| d.consumed))
}
#[doc = "Policy-generic buffered chunked decode returning total `consumed` bytes and raw `trailers` slice."]
#[inline(always)]
pub fn decode_chunked_with_trailers_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8])>(buf: &'a [u8], policy: &P, f: F) -> Result<DecodedChunked<'a>, P::Error> {
    dispatch_chunked(buf, policy, f, |e| DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| trailers_slice_inner::<false, P>(policy, b, pos, tot, noop_trailer))
}
#[doc = "Policy-generic single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`]."]
#[inline(always)]
pub fn decode_chunked_with_trailer_cb_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], policy: &P, f: F, mut on_trailer: T) -> Result<usize, P::Error> {
    dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_inner::<true, P>(policy, b, pos, tot, &mut on_trailer as &mut dyn FnMut(Trailer<'a>)).map(|d| d.consumed))
}
#[doc = "Policy-generic one-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`."]
#[inline(always)]
pub fn decode_chunked_in_place_policy<P: BodyPolicy>(buf: &mut [u8], policy: &P) -> Result<InPlaceDecoded, P::Error> {
    let mut core = ChunkedPullCore::new();
    match if buf.len() < 102_400 { core.in_place_size_loop::<false, true, P>(buf, (0, 0), policy)? } else { core.in_place_size_loop_checked::<true, P>(buf, (0, 0), policy)? } {
        InPlaceLoopOut::Step(InPlaceStep::End { written, consumed, trailers_start, trailers_end }) => Ok(InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }),
        InPlaceLoopOut::Step(InPlaceStep::Incomplete { .. }) | InPlaceLoopOut::Trailers { .. } => Err(P::Error::from(BE::Incomplete)),
    }
}
#[doc = "Zero-copy streaming / pull Content-Length decoder."]
#[derive(Clone, Debug)]
pub struct ClDecoder<P = BodyConfig> {
    remaining: u64,
    total: u64,
    state: ClState,
    _policy: PhantomData<P>,
}
impl<P: BodyPolicy> ClDecoder<P> {
    #[doc = "Creates a new Content-Length decoder for `cl` bytes under `config`."]
    #[inline(always)]
    pub fn new(cl: u64, config: P) -> Result<Self, P::Error> {
        if cl > config.max_body() {
            Err(P::Error::from(BE::BodyTooLarge))
        } else {
            Ok(Self { remaining: cl, total: 0, state: ClState::Active, _policy: PhantomData })
        }
    }
    #[cold]
    #[inline(never)]
    fn latched_err_cold(&self) -> P::Error {
        match self.state {
            ClState::ErroredTooLarge => P::Error::from(BE::BodyTooLarge),
            _ => P::Error::from(BE::Incomplete),
        }
    }
    #[inline(always)]
    fn latched_err(&self) -> Option<P::Error> {
        (self.state != ClState::Active).then(|| self.latched_err_cold())
    }
    #[doc = "Resets the decoder for a new `cl` byte length under `config`."]
    #[inline(always)]
    pub fn reset(&mut self, cl: u64, config: P) -> Result<(), P::Error> {
        match Self::new(cl, config) {
            Ok(d) => {
                *self = d;
                Ok(())
            }
            Err(e) => {
                *self = Self { remaining: 0, total: 0, state: ClState::ErroredTooLarge, _policy: PhantomData };
                Err(e)
            }
        }
    }
    #[doc = "Verifies that all expected Content-Length bytes were received before EOF."]
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        if let Some(e) = self.latched_err() {
            Err(e)
        } else if self.remaining == 0 {
            Ok(())
        } else {
            self.state = ClState::ErroredIncomplete;
            Err(P::Error::from(BE::Incomplete))
        }
    }
    #[doc = "Advances decoding on `buf`, returning the next [`Step`] and bytes consumed."]
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        if let Some(e) = self.latched_err() {
            return Err(e);
        }
        let take = self.remaining.min(buf.len() as u64) as usize;
        if take == 0 {
            return Ok(if self.remaining == 0 { Step::End { trailers: &[], consumed: 0 } } else { Step::Incomplete { consumed: 0 } });
        }
        (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
        Ok(Step::Data { data: &buf[..take], consumed: take })
    }
    #[doc = "Returns remaining unread body bytes."]
    #[inline(always)]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }
    #[doc = "Returns total decoded payload bytes emitted so far."]
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.total
    }
    #[doc = "Returns total wire bytes consumed so far."]
    #[inline(always)]
    pub const fn wire_read(&self) -> u64 {
        self.total
    }
    #[doc = "Returns `true` when all expected bytes have been decoded."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, ClState::Active) && self.remaining == 0
    }
    #[doc = "Returns exact remaining payload size bounds."]
    #[inline(always)]
    pub const fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}
#[doc = "Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`])."]
#[derive(Clone, Debug)]
pub struct CloseDelimitedDecoder<P = BodyConfig> {
    max_body: u64,
    remaining: u64,
    state: CloseState,
    _policy: PhantomData<P>,
}
impl<P: BodyPolicy> CloseDelimitedDecoder<P> {
    #[doc = "Creates a new close-delimited decoder under `config`."]
    #[inline(always)]
    pub fn new(config: P) -> Self {
        let max_body = config.max_body();
        Self { max_body, remaining: max_body, state: CloseState::Active, _policy: PhantomData }
    }
    #[doc = "Resets the decoder to its initial state while preserving `max_body`."]
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.remaining, self.state) = (self.max_body, CloseState::Active);
    }
    #[doc = "Marks the close-delimited body complete on connection EOF."]
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        bail_if!(self.state == CloseState::Errored, P::Error::from(BE::BodyTooLarge));
        self.state = CloseState::Done;
        Ok(())
    }
    #[doc = "Advances decoding on `buf`, enforcing `max_body`."]
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        match self.state {
            CloseState::Active => {
                if let Some(rem) = self.remaining.checked_sub(buf.len() as u64) {
                    self.remaining = rem;
                    Ok(if buf.is_empty() { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } })
                } else {
                    self.state = CloseState::Errored;
                    Err(P::Error::from(BE::BodyTooLarge))
                }
            }
            CloseState::Done => Ok(Step::End { trailers: &[], consumed: 0 }),
            CloseState::Errored => Err(P::Error::from(BE::BodyTooLarge)),
        }
    }
    #[doc = "Returns total decoded payload bytes emitted so far."]
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.max_body - self.remaining
    }
    #[doc = "Returns total wire bytes consumed so far."]
    #[inline(always)]
    pub const fn wire_read(&self) -> u64 {
        self.max_body - self.remaining
    }
    #[doc = "Returns `true` after [`Self::finish_eof`] has been called."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, CloseState::Done)
    }
    #[doc = "Returns remaining payload size bounds (`0..=max_body - total`, or `0..=0` once done)."]
    #[inline(always)]
    pub const fn size_hint(&self) -> SizeHint {
        if matches!(self.state, CloseState::Done) {
            SizeHint::with_exact(0)
        } else {
            SizeHint::new(0, Some(self.remaining))
        }
    }
}
const BD_NO_KEEP_ALIVE: u8 = 1 << 0;
const BD_EXPECT_100: u8 = 1 << 1;
const BD_100_SENT: u8 = 1 << 2;
const BD_KIND_SHIFT: u8 = 3;
const BD_KIND_MASK: u8 = 0x3 << BD_KIND_SHIFT;
const BD_NO_BODY: u8 = 0 << BD_KIND_SHIFT;
const BD_CL: u8 = 1 << BD_KIND_SHIFT;
const BD_CHUNKED: u8 = 2 << BD_KIND_SHIFT;
const BD_CLOSE: u8 = 3 << BD_KIND_SHIFT;
#[inline(always)]
const fn response_disables_keep_alive(code: u16, method: RequestMethod) -> bool {
    code == 101 || (matches!(method, RequestMethod::Connect) && code >= 200 && code < 300)
}
#[doc = "Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`]."]
#[derive(Clone, Debug)]
pub struct BodyDecoder<P = BodyConfig> {
    core: ChunkedPullCore,
    config: P,
}
impl<P: BodyPolicy> BodyDecoder<P> {
    #[inline(always)]
    const fn kind(&self) -> u8 {
        self.core.flags & BD_KIND_MASK
    }
    #[inline(always)]
    fn init_framing(&mut self, framing: Framing, base: u8) -> Result<(), P::Error> {
        self.core.flags = base
            | match framing {
                Framing::NoBody => {
                    self.core.state = PS::Done;
                    BD_NO_BODY
                }
                Framing::ContentLength(r) => {
                    if r > self.config.max_body() {
                        return Err(P::Error::from(BE::BodyTooLarge));
                    }
                    (self.core.remaining, self.core.state) = (r, if r == 0 { PS::Done } else { PS::Fixed });
                    BD_CL
                }
                Framing::Chunked => BD_CHUNKED,
                Framing::CloseDelimited => {
                    (self.core.remaining, self.core.state) = (self.config.max_body(), PS::Fixed);
                    BD_CLOSE
                }
            };
        Ok(())
    }
    #[doc = "Creates a new unified body decoder for `framing` and `config`."]
    #[inline(always)]
    pub fn new(framing: Framing, config: P) -> Result<Self, P::Error> {
        let mut d = Self { core: ChunkedPullCore::new(), config };
        d.init_framing(framing, 0)?;
        Ok(d)
    }
    #[doc = "Overrides whether head-level HTTP version / `Connection` signals allow keep-alive on this decoder."]
    #[inline(always)]
    pub const fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.core.flags = if keep_alive { self.core.flags & !BD_NO_KEEP_ALIVE } else { self.core.flags | BD_NO_KEEP_ALIVE };
        self
    }
    #[doc = "Configures whether the request head signaled `Expect: 100-continue`."]
    #[inline(always)]
    pub const fn with_expect_100_continue(mut self, expect: bool) -> Self {
        self.core.flags = if expect { (self.core.flags | BD_EXPECT_100) & !BD_100_SENT } else { self.core.flags & !(BD_EXPECT_100 | BD_100_SENT) };
        self
    }
    #[doc = "Returns `true` if `Expect: 100-continue` was observed on this request head."]
    #[inline(always)]
    pub const fn expects_100_continue(&self) -> bool {
        (self.core.flags & BD_EXPECT_100) != 0
    }
    /// Returns `true` when the server should emit `100 Continue` (or reject early) before reading body bytes:
    /// `Expect: 100-continue` was signaled, not yet marked sent, and no body bytes have been read or completed.
    #[inline(always)]
    pub fn needs_100_continue(&self) -> bool {
        (self.core.flags & (BD_EXPECT_100 | BD_100_SENT)) == BD_EXPECT_100 && !self.is_done() && !self.is_errored() && self.wire_read() == 0
    }
    #[doc = "Marks `100 Continue` as emitted (or acknowledged) so [`Self::needs_100_continue`] returns `false`."]
    #[inline(always)]
    pub fn mark_100_continue_sent(&mut self) {
        self.core.flags |= BD_100_SENT;
    }
    #[inline(never)]
    fn step_fixed<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        match self.core.state {
            PS::Errored => Err(self.core.latched_error::<P>()),
            PS::Done => Ok(Step::End { trailers: &[], consumed: 0 }),
            _ if self.kind() == BD_CLOSE => {
                let len = buf.len() as u64;
                if len <= self.core.remaining {
                    (self.core.remaining, self.core.total) = (self.core.remaining - len, self.core.total + len);
                    Ok(if len == 0 { Step::Incomplete { consumed: 0 } } else { Step::Data { data: buf, consumed: buf.len() } })
                } else {
                    self.core.remaining = 0;
                    Err(self.core.latch_if_needed::<P>(P::Error::from(BE::BodyTooLarge)))
                }
            }
            _ => {
                let take = self.core.remaining.min(buf.len() as u64) as usize;
                if take == 0 {
                    return Ok(if self.core.remaining == 0 {
                        self.core.state = PS::Done;
                        Step::End { trailers: &[], consumed: 0 }
                    } else {
                        Step::Incomplete { consumed: 0 }
                    });
                }
                (self.core.remaining, self.core.total) = (self.core.remaining - take as u64, self.core.total + take as u64);
                if self.core.remaining == 0 {
                    self.core.state = PS::Done;
                }
                Ok(Step::Data { data: &buf[..take], consumed: take })
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn step_slow<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        if self.core.state == PS::Done {
            return Ok(Step::End { trailers: &[], consumed: 0 });
        }
        match self.kind() {
            BD_CHUNKED => self.core.step_with(buf, &self.config),
            BD_NO_BODY => Ok(Step::End { trailers: &[], consumed: 0 }),
            _ => self.step_fixed(buf),
        }
    }
    #[cold]
    #[inline(never)]
    fn step_with_trailers_slow<'a>(&mut self, buf: &'a [u8], on_trailer: &mut dyn FnMut(Trailer<'a>)) -> Result<Step<'a>, P::Error> {
        if self.core.state == PS::Done {
            return Ok(Step::End { trailers: &[], consumed: 0 });
        }
        match self.kind() {
            BD_CHUNKED => self.core.step_with_trailers(buf, &self.config, on_trailer),
            BD_NO_BODY => Ok(Step::End { trailers: &[], consumed: 0 }),
            _ => self.step_fixed(buf),
        }
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn is_chunked_kind(&self) -> bool {
        self.kind() == BD_CHUNKED
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn is_cl_kind(&self) -> bool {
        self.kind() == BD_CL
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn step_chunked_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], on_trailer: F) -> Result<Step<'a>, P::Error> {
        self.core.step_with_trailers(buf, &self.config, on_trailer)
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn step_non_chunked<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        if self.kind() == BD_NO_BODY {
            Ok(Step::End { trailers: &[], consumed: 0 })
        } else {
            self.step_fixed(buf)
        }
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn direct_read_limit(&self) -> usize {
        match self.core.state {
            PS::Fixed | PS::Data => usize::try_from(self.core.remaining).unwrap_or(usize::MAX),
            _ => 0,
        }
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn direct_read_remaining_u64(&self) -> u64 {
        match self.core.state {
            PS::Fixed | PS::Data => self.core.remaining,
            _ => 0,
        }
    }
    #[cfg(feature = "std")]
    #[inline(always)]
    pub(crate) fn advance_direct(&mut self, n: usize) {
        let n64 = n as u64;
        (self.core.remaining, self.core.total, self.core.read) = (self.core.remaining - n64, self.core.total + n64, self.core.read + n64);
        if self.core.remaining == 0 {
            match self.kind() {
                BD_CL => self.core.state = PS::Done,
                BD_CHUNKED => self.core.state = PS::DataCrlf,
                _ => {}
            }
        }
    }
    #[inline(always)]
    fn step_fast_or<'a>(&mut self, buf: &'a [u8], slow: impl FnOnce(&mut Self, &'a [u8]) -> Result<Step<'a>, P::Error>) -> Result<Step<'a>, P::Error> {
        if self.core.state == PS::SizeCached {
            if let Some((data, consumed)) = self.core.step_fast_cached(buf, self.config.max_body()) {
                return Ok(Step::Data { data, consumed });
            }
        } else if self.core.state == PS::Fixed {
            let n = buf.len() as u64;
            if n == 0 {
                return Ok(if (self.core.remaining | ((self.core.flags & 0x10) as u64)) == 0 {
                    self.core.state = PS::Done;
                    Step::End { trailers: &[], consumed: 0 }
                } else {
                    Step::Incomplete { consumed: 0 }
                });
            }
            if n <= self.core.remaining {
                (self.core.remaining, self.core.total) = (self.core.remaining - n, self.core.total + n);
                return Ok(Step::Data { data: buf, consumed: buf.len() });
            }
        }
        slow(self, buf)
    }
    #[doc = "Advances decoding on `buf`, returning the next [`Step`] and bytes consumed."]
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        self.step_fast_or(buf, Self::step_slow)
    }
    #[doc = "Advances decoding on `buf`, delivering complete chunked trailer lines incrementally to `on_trailer` with constant memory."]
    #[inline(always)]
    pub fn step_with_trailers<'a, F: FnMut(Trailer<'a>)>(&mut self, buf: &'a [u8], mut on_trailer: F) -> Result<Step<'a>, P::Error> {
        self.step_fast_or(buf, |s, b| s.step_with_trailers_slow(b, &mut on_trailer))
    }
    #[doc = "Decodes up to `out.len()` non-empty zero-copy body slices from `buf` in a single call, returning a [`BatchDecodeStep`]."]
    #[inline]
    pub fn decode_batch_slices<'a>(&mut self, buf: &'a [u8], out: &mut [&'a [u8]]) -> Result<BatchDecodeStep<'a>, P::Error> {
        self.decode_batch_with(buf, out.len(), |i, s| out[i] = s)
    }
    #[cfg(feature = "std")]
    #[doc = "Decodes up to `out.len()` non-empty zero-copy [`std::io::IoSlice`] body slices from `buf` in a single call for `write_vectored`, returning a [`BatchDecodeStep`]."]
    #[inline]
    pub fn decode_batch_io_slices<'a>(&mut self, buf: &'a [u8], out: &mut [std::io::IoSlice<'a>]) -> Result<BatchDecodeStep<'a>, P::Error> {
        self.decode_batch_with(buf, out.len(), |i, s| out[i] = std::io::IoSlice::new(s))
    }
    #[inline(always)]
    fn decode_batch_with<'a>(&mut self, buf: &'a [u8], max_slices: usize, mut write_slice: impl FnMut(usize, &'a [u8])) -> Result<BatchDecodeStep<'a>, P::Error> {
        let (mut pos, mut count) = (0usize, 0usize);
        let max_body = self.config.max_body();
        while count < max_slices {
            if self.core.state == PS::SizeCached {
                while count < max_slices
                    && let Some((data, consumed)) = self.core.step_fast_cached(&buf[pos..], max_body)
                {
                    pos += consumed;
                    if !data.is_empty() {
                        write_slice(count, data);
                        count += 1;
                    }
                }
                if count == max_slices {
                    break;
                }
            }
            match self.step(&buf[pos..])? {
                Step::Data { data, consumed } => {
                    pos += consumed;
                    if !data.is_empty() {
                        write_slice(count, data);
                        count += 1;
                    }
                    if consumed == 0 {
                        break;
                    }
                }
                Step::End { trailers, consumed } => {
                    return Ok(BatchDecodeStep { slices: count, consumed: pos + consumed, trailers, finished: true });
                }
                Step::Incomplete { consumed } => {
                    return Ok(BatchDecodeStep { slices: count, consumed: pos + consumed, trailers: &[], finished: false });
                }
            }
        }
        Ok(BatchDecodeStep { slices: count, consumed: pos, trailers: &[], finished: false })
    }
    #[doc = "Verifies end-of-stream state on connection EOF (or completes a close-delimited body)."]
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        match self.kind() {
            BD_NO_BODY => Ok(()),
            BD_CHUNKED => self.core.finish_eof::<P>(),
            BD_CLOSE => {
                bail_if!(self.core.is_errored(), self.core.latched_error::<P>());
                (self.core.remaining, self.core.state) = (0, PS::Done);
                Ok(())
            }
            _ => {
                bail_if!(self.core.is_errored(), self.core.latched_error::<P>());
                if self.core.remaining == 0 {
                    Ok(())
                } else {
                    self.core.remaining = 0;
                    Err(self.core.latch_if_needed::<P>(P::Error::from(BE::Incomplete)))
                }
            }
        }
    }
    #[doc = "Returns `true` when the connection can safely be kept alive (reused) based on body state."]
    #[inline(always)]
    pub fn can_keep_alive(&self) -> bool {
        (self.core.flags & BD_NO_KEEP_ALIVE) == 0 && !self.is_errored() && self.kind() != BD_CLOSE && self.is_done()
    }
    #[doc = "Returns a copy of the decoder's configuration."]
    #[inline(always)]
    pub const fn config(&self) -> P {
        self.config
    }
    #[doc = "Drains unread body bytes (and chunked trailers line-by-line in constant memory) from `buf` up to `max_wire_bytes` without allocating, returning [`DrainStep`]."]
    #[inline]
    pub fn drain(&mut self, buf: &[u8], max_wire_bytes: usize) -> Result<DrainStep, P::Error> {
        if self.is_errored() || self.kind() == BD_CLOSE {
            return Ok(DrainStep::LimitExceeded { consumed: 0 });
        } else if self.is_done() {
            return Ok(DrainStep::Done { consumed: 0 });
        }
        let (limit, mut pos) = (buf.len().min(max_wire_bytes), 0usize);
        if self.kind() == BD_CL {
            let take = self.core.remaining.min(limit as u64) as usize;
            (self.core.remaining, self.core.total) = (self.core.remaining - take as u64, self.core.total + take as u64);
            return Ok(if self.core.remaining == 0 {
                self.core.state = PS::Done;
                DrainStep::Done { consumed: take }
            } else if take >= max_wire_bytes || buf.len() > max_wire_bytes {
                DrainStep::LimitExceeded { consumed: take }
            } else {
                DrainStep::Incomplete { consumed: take }
            });
        }
        loop {
            match self.core.step_with_trailers(&buf[pos..limit], &self.config, |_| {})? {
                Step::End { consumed, .. } => return Ok(DrainStep::Done { consumed: pos + consumed }),
                Step::Data { consumed, .. } if consumed != 0 => pos += consumed,
                Step::Data { consumed, .. } | Step::Incomplete { consumed } => {
                    pos += consumed;
                    return Ok(if pos >= max_wire_bytes || buf.len() > max_wire_bytes { DrainStep::LimitExceeded { consumed: pos } } else { DrainStep::Incomplete { consumed: pos } });
                }
            }
        }
    }
    #[cfg(feature = "alloc")]
    #[doc = "Collects the entire remaining body and validated trailers from `buf` into a bounded [`CollectedBody`] respecting `max_body` and trailer limits, returning `(collected, consumed)`."]
    pub fn collect_bounded(&mut self, buf: &[u8]) -> Result<(CollectedBody, usize), P::Error> {
        if self.kind() == BD_CHUNKED && self.core.state == PS::Size && self.core.total == 0 && self.core.read == 0 {
            let mut out = CollectedBody { body: alloc::vec::Vec::with_capacity((buf.len() as u64).min(self.config.max_body()) as usize), trailers: alloc::vec::Vec::new() };
            return match decode_chunked_with_trailer_cb_policy(buf, &self.config, |c| out.body.extend_from_slice(c), |t| out.trailers.push((t.name.to_vec(), t.value.to_vec()))) {
                Ok(consumed) => {
                    self.core.total = out.body.len() as u64;
                    self.core.finish_done(consumed as u64);
                    Ok((out, consumed))
                }
                Err(e) if P::encode_error(&e) == P::encode_error(&P::Error::from(BE::Incomplete)) => Err(e),
                Err(e) => Err(self.core.latch_if_needed::<P>(e)),
            };
        }
        let (mut out, mut pos) = (CollectedBody { body: alloc::vec::Vec::with_capacity(self.size_hint().exact().map_or(0, |n| n.min(buf.len() as u64) as usize)), trailers: alloc::vec::Vec::new() }, 0usize);
        match self.kind() {
            BD_NO_BODY => Ok((out, 0)),
            BD_CL | BD_CLOSE => match self.step_fixed(buf)? {
                Step::End { consumed, .. } => Ok((out, consumed)),
                Step::Data { data, consumed } => {
                    out.body.extend_from_slice(data);
                    if self.kind() == BD_CLOSE {
                        self.finish_eof()?;
                        Ok((out, consumed))
                    } else if self.core.state == PS::Done {
                        Ok((out, consumed))
                    } else {
                        Err(P::Error::from(BE::Incomplete))
                    }
                }
                Step::Incomplete { consumed } if self.kind() == BD_CLOSE => {
                    self.finish_eof()?;
                    Ok((out, consumed))
                }
                Step::Incomplete { .. } => Err(P::Error::from(BE::Incomplete)),
            },
            _ => loop {
                match self.core.step_with_trailers(&buf[pos..], &self.config, |t| out.trailers.push((t.name.to_vec(), t.value.to_vec())))? {
                    Step::Data { data, consumed } => {
                        out.body.extend_from_slice(data);
                        pos += consumed;
                    }
                    Step::End { consumed, .. } => return Ok((out, pos + consumed)),
                    Step::Incomplete { consumed } => {
                        pos += consumed;
                        if pos >= buf.len() || consumed == 0 {
                            return Err(P::Error::from(BE::Incomplete));
                        }
                    }
                }
            },
        }
    }
    #[doc = "Returns `true` if a decoding or EOF error has occurred since creation or last [`Self::reset`]."]
    #[inline(always)]
    pub fn is_errored(&self) -> bool {
        self.core.is_errored()
    }
    #[doc = "Returns `true` when the body has completed cleanly (never `true` after an error)."]
    #[inline(always)]
    pub fn is_done(&self) -> bool {
        self.core.is_done() || (self.core.state == PS::Fixed && self.kind() == BD_CL && self.core.remaining == 0)
    }
    #[doc = "Returns `true` when the decoder is close-delimited and awaiting connection EOF."]
    #[inline(always)]
    pub fn needs_eof(&self) -> bool {
        self.kind() == BD_CLOSE && !self.core.is_done() && !self.core.is_errored()
    }
    #[doc = "Returns total decoded payload bytes emitted so far."]
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 {
        self.core.total
    }
    #[doc = "Returns remaining body bytes if known (`Some(0)` once finished or for no-body, `None` while chunked or close-delimited is active)."]
    #[inline(always)]
    pub fn remaining(&self) -> Option<u64> {
        match self.kind() {
            BD_NO_BODY => Some(0),
            BD_CL => Some(self.core.remaining),
            _ => self.core.is_done().then_some(0),
        }
    }
    #[doc = "Returns total wire bytes consumed so far (including chunked framing overhead)."]
    #[inline(always)]
    pub fn wire_read(&self) -> u64 {
        if self.kind() == BD_CHUNKED {
            self.core.wire_read()
        } else {
            self.core.total
        }
    }
    #[doc = "Returns the active [`Framing`] mode of this decoder."]
    #[inline(always)]
    pub fn framing(&self) -> Framing {
        match self.kind() {
            BD_NO_BODY => Framing::NoBody,
            BD_CL => Framing::ContentLength(self.core.total + self.core.remaining),
            BD_CHUNKED => Framing::Chunked,
            _ => Framing::CloseDelimited,
        }
    }
    #[doc = "Returns remaining decoded payload size bounds (`lower`..=`upper`)."]
    #[inline(always)]
    pub fn size_hint(&self) -> SizeHint {
        match self.kind() {
            BD_NO_BODY => SizeHint::with_exact(0),
            BD_CL => SizeHint::with_exact(self.core.remaining),
            BD_CHUNKED => self.core.size_hint(self.config.max_body()),
            _ => {
                if self.core.is_done() {
                    SizeHint::with_exact(0)
                } else {
                    SizeHint::new(0, Some(self.core.remaining))
                }
            }
        }
    }
    #[doc = "Reinitializes the decoder for a new `framing` mode while preserving configuration (fails closed on error)."]
    #[inline(always)]
    pub fn reset(&mut self, framing: Framing) -> Result<(), P::Error> {
        self.reset_with_keep_alive_and_expect(framing, true, false)
    }
    #[doc = "Reinitializes the decoder for a new `framing` mode and explicit head-level `keep_alive` flag while preserving configuration (clears prior `Expect` state)."]
    #[inline(always)]
    pub fn reset_with_keep_alive(&mut self, framing: Framing, keep_alive: bool) -> Result<(), P::Error> {
        self.reset_with_keep_alive_and_expect(framing, keep_alive, false)
    }
    #[doc = "Reinitializes the decoder for a new `framing` mode, explicit `keep_alive` flag, and `expect_100_continue` flag while preserving configuration (fails closed on error)."]
    #[inline(always)]
    pub fn reset_with_keep_alive_and_expect(&mut self, framing: Framing, keep_alive: bool, expect_100_continue: bool) -> Result<(), P::Error> {
        self.core.reset();
        self.init_framing(framing, if keep_alive { 0 } else { BD_NO_KEEP_ALIVE } | if expect_100_continue { BD_EXPECT_100 } else { 0 }).map_err(|e| self.fail_closed_reset(e))
    }
    #[inline]
    fn fail_closed_reset(&mut self, err: P::Error) -> P::Error {
        self.core.reset();
        self.core.flags = BD_NO_KEEP_ALIVE | BD_CL;
        self.core.latch_if_needed::<P>(err)
    }
    #[inline]
    fn apply_reset(&mut self, res: Result<(Framing, bool, bool), P::Error>) -> Result<(), P::Error> {
        match res {
            Ok((f, ka, exp)) => self.reset_with_keep_alive_and_expect(f, ka, exp),
            Err(e) => Err(self.fail_closed_reset(e)),
        }
    }
    #[doc = "Reinitializes the decoder from request headers on a keep-alive connection (updating keep-alive and `Expect` state; fails closed on error including 417)."]
    #[inline]
    pub fn reset_from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&mut self, headers: I, version: u8) -> Result<(), P::Error> {
        let res = self.config.framing_keep_alive_and_expect_from_request_headers(headers, version);
        self.apply_reset(res)
    }
    #[doc = "Reinitializes the decoder from response headers on a keep-alive connection (clearing prior `Expect` state; fails closed on error)."]
    #[inline]
    pub fn reset_from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(&mut self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<(), P::Error> {
        let res = self.config.framing_and_keep_alive_from_response_headers(headers, version, code, method).map(|(f, ka)| (f, ka, false));
        self.apply_reset(res)
    }
    #[doc = "Reinitializes the decoder from a validated [`SecureOutcome`] on a keep-alive connection (fails closed on error)."]
    #[inline]
    pub fn reset_from_secure_outcome(&mut self, o: &SecureOutcome) -> Result<(), P::Error> {
        let res = decide_framing(o.content_length, o.is_chunked, Framing::NoBody).map(|f| (f, o.should_keep_alive(), o.has_expect_100_continue()));
        self.apply_reset(res)
    }
    #[doc = "Reinitializes the decoder from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`] on a keep-alive connection (fails closed on error)."]
    #[inline]
    pub fn reset_from_secure_response_outcome(&mut self, o: &SecureResponseOutcome, m: RequestMethod) -> Result<(), P::Error> {
        let res = decide_response_framing(o.content_length, o.is_chunked, o.code, m).map(|f| (f, o.should_keep_alive_for_method(m), false));
        self.apply_reset(res)
    }
    #[doc = "Constructs a [`BodyDecoder`] from a validated [`SecureOutcome`] with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."]
    #[inline(always)]
    pub fn from_secure_outcome(o: &SecureOutcome, cfg: P) -> Result<Self, P::Error> {
        Ok(Self::new(decide_framing(o.content_length, o.is_chunked, Framing::NoBody)?, cfg)?.with_keep_alive(o.should_keep_alive()).with_expect_100_continue(o.has_expect_100_continue()))
    }
    #[doc = "Constructs a [`BodyDecoder`] from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`] with authoritative RFC 9112 keep-alive tracking."]
    #[inline(always)]
    pub fn from_secure_response_outcome(o: &SecureResponseOutcome, m: RequestMethod, cfg: P) -> Result<Self, P::Error> {
        Ok(Self::new(decide_response_framing(o.content_length, o.is_chunked, o.code, m)?, cfg)?.with_keep_alive(o.should_keep_alive_for_method(m)))
    }
    #[doc = "Constructs a [`BodyDecoder`] from request headers under `cfg` with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."]
    #[inline(always)]
    pub fn from_request_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(headers: I, version: u8, cfg: P) -> Result<Self, P::Error> {
        let (f, ka, exp) = cfg.framing_keep_alive_and_expect_from_request_headers(headers, version)?;
        Ok(Self::new(f, cfg)?.with_keep_alive(ka).with_expect_100_continue(exp))
    }
    #[doc = "Constructs a [`BodyDecoder`] from response headers, `version`, status `code`, and `method` under `cfg` with authoritative RFC 9112 keep-alive tracking."]
    #[inline(always)]
    pub fn from_response_headers<'a, I: IntoIterator<Item: IntoHeaderPair<'a>>>(headers: I, version: u8, code: u16, method: RequestMethod, cfg: P) -> Result<Self, P::Error> {
        let (f, ka) = cfg.framing_and_keep_alive_from_response_headers(headers, version, code, method)?;
        Ok(Self::new(f, cfg)?.with_keep_alive(ka))
    }
}
impl BodyDecoder<BodyConfig> {
    #[doc = "Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."]
    pub fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> {
        let (f, ka, exp) = framing_keep_alive_expect_from_span_headers_inner(buf, headers, version, None, default, cfg.allow_te_list, cfg.max_body)?;
        Ok(Self::new(f, cfg)?.with_keep_alive(ka).with_expect_100_continue(exp))
    }
    #[doc = "Constructs a [`BodyDecoder`] from a raw buffer and request `&[marbhttp_header_secure::Header]` slice with authoritative RFC 9112 keep-alive and `Expect: 100-continue` tracking."]
    pub fn from_request_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, cfg: BodyConfig) -> R<Self> {
        Self::from_span_headers(buf, headers, version, Framing::NoBody, cfg)
    }
    #[doc = "Constructs a [`BodyDecoder`] from a raw buffer, response `&[marbhttp_header_secure::Header]` slice, `version`, status `code`, and `method`."]
    pub fn from_response_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, code: u16, method: RequestMethod, cfg: BodyConfig) -> R<Self> {
        let (f, ka) = wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_and_keep_alive_from_span_headers_inner(buf, headers, version, Some(code), Framing::CloseDelimited, cfg.allow_te_list, lim))?;
        Ok(Self::new(f, cfg)?.with_keep_alive(ka))
    }
}
#[cfg(feature = "alloc")]
#[doc = "Owned HTTP body payload and validated trailers collected under configured [`BodyPolicy`] bounds."]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CollectedBody {
    #[doc = "Decoded body payload bytes (bounded by `max_body`)."]
    pub body: alloc::vec::Vec<u8>,
    #[doc = "Validated HTTP trailer `(name, value)` pairs (bounded by trailer count and byte limits)."]
    pub trailers: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
}
#[cfg(feature = "alloc")]
#[doc = "Decodes and collects an HTTP body and validated trailers from `buf` into a bounded [`CollectedBody`], returning `(collected, consumed)`."]
#[inline]
pub fn collect_body_bounded<P: BodyPolicy>(framing: Framing, buf: &[u8], config: P) -> Result<(CollectedBody, usize), P::Error> {
    BodyDecoder::new(framing, config)?.collect_bounded(buf)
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
    bail_if!(!(100..=999).contains(&st), E::from(BE::FramingConflict));
    let f = decide_framing(cl, ch, Framing::CloseDelimited)?;
    bail_if!((forbids_response_framing(st, m) && (cl.is_some() || ch)) || (st == 304 && ch), E::from(BE::FramingConflict));
    Ok(if matches!(marbhttp_header_secure::binary_http::response_framing(st, None, m), marbhttp_header_secure::binary_http::Framing::NoBody) { Framing::NoBody } else { f })
}
