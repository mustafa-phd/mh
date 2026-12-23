//! marbhttp-body: zero-copy, zero-dependency, `no_std`-capable syntax-level HTTP/1.1 body decoder
//! coupled directly to `marbhttp-header` spans (CL slices, chunked pull/buffered/in-place, close-delimited).
//! Secure policy checks live exclusively in `marbhttp-body-secure`.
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
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use marbhttp_header::span::{Header as SpanHeader, RequestN, ResponseN};
use marbhttp_header::Header as SliceHeader;
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};
use {BodyError as BE, ChunkPullState as PS};
type R<T> = Result<T, BodyError>;

const HEX_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 10 {
        t[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut i = 0usize;
    while i < 6 {
        t[b'a' as usize + i] = (i + 10) as u8;
        t[b'A' as usize + i] = (i + 10) as u8;
        i += 1;
    }
    t
};

#[inline(always)]
const fn hex_val(b: u8) -> u8 {
    HEX_LUT[b as usize]
}
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;

#[doc(hidden)]
#[macro_export]
macro_rules! _guard {
    ($c:expr, $r:expr) => {
        if !($c) {
            return $r;
        }
    };
    (@e $c:expr, $e:expr) => {
        if !($c) {
            return Err($e);
        }
    };
}
macro_rules! m {
    (@e $c:expr, $e:expr) => { $crate::_guard!(@e $c, $e) };
    (@ov $chk:expr, $r:expr, $d:expr) => { m!(@e !($chk && overhead_exceeded($r, $d)), E::from(BE::OverheadTooLarge)) };
    (@seen $s:expr, $t:expr) => { m!(@e !overhead_exceeded($s, $t), E::from(BE::OverheadTooLarge)) };
    (@inc $w:expr, $c:expr) => { InPlaceStep::Incomplete { written: $w, consumed: $c } };
    (@end $w:expr, $c:expr, $ts:expr, $te:expr) => { InPlaceStep::End { written: $w, consumed: $c, trailers_start: $ts, trailers_end: $te } };
}

/// Leaf SWAR 8-byte scan for first `\r`/`\n` and (when `FIND_COLON`) first preceding `:`.
#[inline]
fn scan_eol_and_colon<const FIND_COLON: bool>(s: &[u8]) -> (usize, usize) {
    let (mut col, (chunks, rem), mut idx) = (usize::MAX, s.as_chunks::<8>(), 0usize);
    if FIND_COLON {
        while idx < chunks.len() {
            let w = u64::from_le_bytes(chunks[idx]);
            let (x, lt0e) = (w ^ SWAR_COLON, w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI);
            let ch = x.wrapping_sub(SWAR_LO) & !x & SWAR_HI;
            if lt0e != 0 {
                let mut j = ((lt0e | ch).trailing_zeros() >> 3) as usize;
                while j < 8 {
                    let c = chunks[idx][j];
                    _guard!(c != b'\r' && c != b'\n', (idx * 8 + j, col));
                    if col == usize::MAX && c == b':' {
                        col = idx * 8 + j;
                    }
                    j += 1;
                }
                if col != usize::MAX {
                    idx += 1;
                    break;
                }
            } else if ch != 0 {
                col = idx * 8 + (ch.trailing_zeros() >> 3) as usize;
                idx += 1;
                break;
            }
            idx += 1;
        }
    }
    while idx < chunks.len() {
        let w = u64::from_le_bytes(chunks[idx]);
        let lt0e = w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI;
        if lt0e != 0 {
            let mut j = (lt0e.trailing_zeros() >> 3) as usize;
            while j < 8 {
                let c = chunks[idx][j];
                _guard!(c != b'\r' && c != b'\n', (idx * 8 + j, col));
                j += 1;
            }
        }
        idx += 1;
    }
    for (i, &b) in rem.iter().enumerate() {
        _guard!(b != b'\r' && b != b'\n', (chunks.len() * 8 + i, col));
        if FIND_COLON && col == usize::MAX && b == b':' {
            col = chunks.len() * 8 + i;
        }
    }
    (usize::MAX, col)
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_types {
    (@error $(#[$doc:meta])* $ty:ident { $($var:ident => $msg:literal),* $(,)? } $(from $src:ty { $($fv:ident),* $(,)? })?) => {
        $(#[$doc])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $ty { $(#[doc = $msg] $var),* }
        impl core::fmt::Display for $ty { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { $($ty::$var => $msg),* }) } }
        impl core::error::Error for $ty {}
        $(impl From<$src> for $ty { #[inline(always)] fn from(e: $src) -> Self { e.map_exhaustive([$(Self::$fv),*]) } })?
    };
    (@enum $(#[$doc:meta])* $vis:vis enum $name:ident $(<$lt:lifetime>)? { $($(#[$vdoc:meta])* $var:ident $(($($t:ty),*))? $({ $($(#[$fdoc:meta])* $f:ident: $ft:ty),* })?),* $(,)? }) => {
        $(#[$doc])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] $vis enum $name $(<$lt>)? { $($(#[$vdoc])* $var $(($($t),*))? $({ $($(#[$fdoc])* $f: $ft),* })*),* }
    };
    (@struct $(#[$doc:meta])* pub struct $name:ident $(<$lt:lifetime>)? { $($(#[$fdoc:meta])* $f:ident: $ft:ty),* $(,)? }) => {
        $(#[$doc])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name $(<$lt>)? { $($(#[$fdoc])* pub $f: $ft),* }
    };
    (@config $(#[$doc:meta])* $name:ident { $($(#[$fdoc:meta])* $field:ident: $ty:ty = $def:expr => $setter:ident),* $(,)? }) => {
        $(#[$doc])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name { $($(#[$fdoc])* pub $field: $ty),* }
        impl $name {
            /// Creates a new configuration with secure defaults.
            #[inline(always)] pub const fn new() -> Self { Self { $($field: $def),* } }
            $($(#[$fdoc])* #[inline(always)] pub const fn $setter(mut self, $field: $ty) -> Self { self.$field = $field; self })*
        }
        impl Default for $name { #[inline(always)] fn default() -> Self { Self::new() } }
    };
    (@items $($it:item)*) => { $($it)* };
}

_define_types! { @error #[doc = "Errors returned by the syntax-level HTTP body decoders."] BodyError {
    Incomplete => "incomplete HTTP body", MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow",
    MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator", MalformedTrailer => "malformed trailer",
    BodyTooLarge => "body exceeds configured maximum size", MalformedContentLength => "malformed Content-Length header",
    FramingConflict => "conflicting HTTP body framing headers", OverheadTooLarge => "chunked framing overhead exceeds limit",
} }
_define_types! { @enum #[doc = "HTTP request method category relevant to RFC 9112 §6.3 response framing."] pub enum RequestMethod {
    /// Any method other than `HEAD` or `CONNECT`.
    Other,
    /// HTTP `HEAD` request (responses carry no body).
    Head,
    /// HTTP `CONNECT` request (2xx responses carry no body).
    Connect
} }
_define_types! { @enum #[doc = "Framing decided from an already-parsed HTTP head without re-parsing."] pub enum Framing {
    /// Message carries no body.
    NoBody,
    /// Fixed-length body delimited by `Content-Length`.
    ContentLength(u64),
    /// Chunked transfer-coding body.
    Chunked,
    /// Response body terminated by connection EOF.
    CloseDelimited
} }
_define_types! { @config #[doc = "Secure-by-default limits for body decoding."] BodyConfig {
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
    allow_te_list: bool = false => with_allow_te_list
} }
_define_types! { @enum #[doc = "One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes."] #[must_use] pub enum Step<'a> {
    /// Decoded payload slice and total wire bytes consumed.
    Data {
        /// Zero-copy slice of decoded body bytes.
        data: &'a [u8],
        /// Number of input bytes to advance before the next `step()` call.
        consumed: usize
    },
    /// Body finished; carries raw trailer block slice and total wire bytes consumed.
    End {
        /// Raw validated trailer block slice (empty if none).
        trailers: &'a [u8],
        /// Number of input bytes to advance past the body terminator.
        consumed: usize
    },
    /// Need more input bytes; advance caller buffer by `consumed` first.
    Incomplete {
        /// Number of input bytes already consumed before stalling.
        consumed: usize
    }
} }
_define_types! { @enum enum CrlfError { Incomplete, Invalid } }
_define_types! { @struct #[doc(hidden)] #[doc = "Offsets of one parsed trailer line (`after` = next line, `eol` = before terminator, `colon` = relative offset)."] pub struct TrailerStep { after: usize, eol: usize, colon: usize } }
_define_types! { @struct #[doc = "Result of buffered chunked decoding with `consumed` bytes and raw `trailers` slice."] pub struct DecodedChunked<'a> {
    /// Total wire bytes consumed from the input buffer.
    consumed: usize,
    /// Raw validated trailer block slice (empty if none).
    trailers: &'a [u8]
} }
_define_types! { @struct #[doc = "One parsed HTTP trailer header (`name` and OWS-trimmed `value`)."] pub struct Trailer<'a> {
    /// Trailer field name bytes.
    name: &'a [u8],
    /// OWS-trimmed trailer field value bytes.
    value: &'a [u8]
} }
_define_types! { @enum #[doc = "One step from [`InPlaceChunkedDecoder::step`] or `SecureInPlaceChunkedDecoder::step`."] #[must_use] pub enum InPlaceStep {
    /// Need more input bytes; decoded payload is compacted into `&buf[..written]`.
    Incomplete {
        /// Decoded payload bytes compacted at the start of the buffer.
        written: usize,
        /// Input wire bytes consumed from the start of the buffer.
        consumed: usize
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
        trailers_end: usize
    }
} }
_define_types! { @struct #[doc = "Result of one-shot in-place chunked decoding with decoded body, consumed, and trailer offsets."] pub struct InPlaceDecoded {
    /// Number of decoded body bytes compacted at `&buf[..decoded_len]`.
    decoded_len: usize,
    /// Total input wire bytes consumed from the buffer.
    consumed: usize,
    /// Start byte offset of raw trailers in the buffer.
    trailers_start: usize,
    /// End byte offset of raw trailers in the buffer.
    trailers_end: usize
} }
_define_types! { @enum enum ChunkPullState { Size, Data, DataCrlf, Trailers, Done } }
_define_types! { @enum enum TrailerBlockOutcome { Done(usize, usize), Inc(usize, usize) } }
_define_types! { @enum enum TrailerPullResult<'a> { Done(&'a [u8], usize, u64), Inc(usize, usize, usize, u64) } }
_define_types! { @items
    impl BodyError {
        /// Exhaustively maps every `BodyError` variant for cross-crate conversions without wildcard swallowing.
        #[doc(hidden)] #[inline(always)] pub const fn map_exhaustive<T: Copy>(self, m: [T; 10]) -> T {
            match self {
                Self::Incomplete => m[0], Self::MalformedChunkSize => m[1], Self::ChunkSizeOverflow => m[2], Self::MalformedChunkExtension => m[3], Self::MissingChunkTerminator => m[4],
                Self::MalformedTrailer => m[5], Self::BodyTooLarge => m[6], Self::MalformedContentLength => m[7], Self::FramingConflict => m[8], Self::OverheadTooLarge => m[9],
            }
        }
    }
    impl RequestMethod {
        /// Classifies raw HTTP request method bytes (`b"HEAD"`, `b"CONNECT"`, or `Other`).
        #[inline(always)] pub const fn from_bytes(m: &[u8]) -> Self { match m { b"HEAD" => Self::Head, b"CONNECT" => Self::Connect, _ => Self::Other } }
    }
    #[doc(hidden)] #[inline(always)] pub const fn response_has_no_body(code: u16, m: RequestMethod) -> bool { matches!(m, RequestMethod::Head) || (matches!(m, RequestMethod::Connect) && code >= 200 && code < 300) || (code >= 100 && code < 200) || code == 204 || code == 304 }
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
    #[cold] #[inline(never)] fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], CrlfError> { match s.first() { None => Err(CrlfError::Incomplete), Some(&b'\r') => Err(if s.len() < 2 { CrlfError::Incomplete } else { CrlfError::Invalid }), Some(&b'\n') if !st => Ok(&s[1..]), _ => Err(CrlfError::Invalid) } }
    #[inline(always)] fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], CrlfError> { if s.len() >= 2 && s[0] == b'\r' && s[1] == b'\n' { Ok(&s[2..]) } else { consume_crlf_slow(s, st) } }
    #[inline(always)] fn overhead_exceeded(r: u64, d: u64) -> bool { r.saturating_sub(d) >= 102_400 && d < (r >> 2) }
    #[inline(always)] fn trailer_overhead_limit(s: u64, t: u64, base: u64) -> usize { if overhead_exceeded(s, t) { usize::try_from(t.saturating_add(102_400).max(t.saturating_add(1).saturating_mul(4)).saturating_sub(base)).unwrap_or(usize::MAX) } else { usize::MAX } }
    #[doc(hidden)] #[inline(always)] pub fn trim_ows(mut s: &[u8]) -> &[u8] { while let Some(&b' ' | &b'\t') = s.first() { s = &s[1..]; } while let Some(&b' ' | &b'\t') = s.last() { s = &s[..s.len() - 1]; } s }
    #[inline(always)] fn eol_after(b: &[u8], s: &[u8], er: usize, st: bool) -> R<Option<usize>> { match consume_crlf(&s[er..], st) { Ok(r) => Ok(Some(b.len() - r.len())), Err(CrlfError::Incomplete) => Ok(None), Err(CrlfError::Invalid) => Err(BE::MalformedTrailer) } }
    #[doc = "Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`."] #[inline(always)] pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> { let s = buf.get(pos..).ok_or(BE::Incomplete)?; let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?; Ok((sz, pos + s.len() - rest.len())) }
    #[doc = "Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`]."] pub fn framing_from_request<const N: usize>(b: &[u8], r: &RequestN<N>) -> R<Framing> { framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::NoBody, false) }
    #[doc = "Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`] under `cfg`."] pub fn framing_from_request_with_config<const N: usize>(b: &[u8], r: &RequestN<N>, cfg: &BodyConfig) -> R<Framing> { framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::NoBody, cfg.allow_te_list) }
    #[doc = "Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`] and request method."] pub fn framing_from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod) -> R<Framing> { if response_has_no_body(r.code, m) { Ok(Framing::NoBody) } else { framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::CloseDelimited, false) } }
    #[doc = "Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`], request method, and `cfg`."] pub fn framing_from_response_with_config<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, cfg: &BodyConfig) -> R<Framing> { if response_has_no_body(r.code, m) { Ok(Framing::NoBody) } else { framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::CloseDelimited, cfg.allow_te_list) } }
    #[doc = "Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and fallback `default`."] pub fn framing_from_headers(headers: &[SliceHeader<'_>], version: u8, default: Framing) -> R<Framing> { framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, default, false) }
    #[doc = "Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, fallback `default`, and `cfg`."] pub fn framing_from_headers_with_config(headers: &[SliceHeader<'_>], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, default, cfg.allow_te_list) }
    #[doc = "Determines HTTP request body framing from a dynamic header slice (`&[Header]`) and HTTP minor `version`."] pub fn framing_from_request_headers(headers: &[SliceHeader<'_>], version: u8) -> R<Framing> { framing_from_headers(headers, version, Framing::NoBody) }
    #[doc = "Determines HTTP request body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and `cfg`."] pub fn framing_from_request_headers_with_config(headers: &[SliceHeader<'_>], version: u8, cfg: &BodyConfig) -> R<Framing> { framing_from_headers_with_config(headers, version, Framing::NoBody, cfg) }
    #[doc = "Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, and `method`."] pub fn framing_from_response_headers(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod) -> R<Framing> { if response_has_no_body(code, method) { Ok(Framing::NoBody) } else { framing_from_headers(headers, version, Framing::CloseDelimited) } }
    #[doc = "Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, `method`, and `cfg`."] pub fn framing_from_response_headers_with_config(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> { if response_has_no_body(code, method) { Ok(Framing::NoBody) } else { framing_from_headers_with_config(headers, version, Framing::CloseDelimited, cfg) } }
    #[doc = "Determines HTTP body framing from a raw buffer and dynamic `&[span::Header]` slice."] pub fn framing_from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing) -> R<Framing> { framing_from_span_headers_inner(buf, headers, version, default, false) }
    #[doc = "Determines HTTP body framing from a raw buffer, dynamic `&[span::Header]` slice, and `cfg`."] pub fn framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> { framing_from_span_headers_inner(buf, headers, version, default, cfg.allow_te_list) }
    #[inline] fn framing_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, allow_te_list: bool) -> R<Framing> {
        let span = |s: marbhttp_header::span::Span| { let o = s.off as usize; o.checked_add(s.len as usize).and_then(|e| buf.get(o..e)).ok_or(BE::Incomplete) };
        framing_from_pairs(headers.iter().map(|h| Ok((span(h.name)?, span(h.value)?))), version, default, allow_te_list)
    }
}

_define_types! { @items
    #[inline(never)] fn parse_chunk_size_after_hex(s: &[u8], i: usize, sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> { use marbhttp_header::ChunkExtError as CE; let eol = marbhttp_header::validate_chunk_ext(s, i, Some(me)).map_err(|e| match e { CE::Incomplete => BE::Incomplete, CE::MalformedSize => BE::MalformedChunkSize, CE::MalformedExt => BE::MalformedChunkExtension })?; consume_crlf(&s[eol..], st).map(|r| (sz, r)).map_err(|e| if e == CrlfError::Incomplete { BE::Incomplete } else { BE::MalformedChunkSize }) }
    #[cold] #[inline(never)] fn parse_chunk_size_slice_short(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> { let d0 = hex_val(*s.first().ok_or(BE::Incomplete)?); m!(@e d0 != 0xFF, BE::MalformedChunkSize); parse_size_cont(s, 1, d0 as u64, me, st) }
    #[doc(hidden)] #[inline(always)] pub fn trailer_step_parts(b: &[u8], p: usize, st: bool, ml: usize) -> R<Option<TrailerStep>> { let Some(s) = b.get(p..) else { return Ok(None) }; let (er, colon) = scan_eol_and_colon::<true>(&s[..s.len().min(ml.saturating_add(1))]); _guard!(er != usize::MAX, if s.len() > ml { Err(BE::MalformedTrailer) } else { Ok(None) }); let Some(after) = eol_after(b, s, er, st)? else { return Ok(None) }; m!(@e colon != usize::MAX && colon != 0, BE::MalformedTrailer); Ok(Some(TrailerStep { after, eol: p + er, colon })) }
}
#[inline(never)]
fn parse_size_cont(s: &[u8], mut i: usize, mut sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> {
    let lim = s.len().min(17);
    while i < lim {
        let (b, d) = (s[i], hex_val(s[i]));
        if d != 0xFF {
            m!(@e i < 16, BE::ChunkSizeOverflow);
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
#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    _guard!(s.len() >= 5, parse_chunk_size_slice_short(s, me, st));
    let b0 = s[0];
    let d0 = b0.wrapping_sub(b'0');
    let sz0 = if d0 < 10 {
        d0 as u64
    } else {
        let h0 = (b0 | 0x20).wrapping_sub(b'a');
        m!(@e h0 < 6, BE::MalformedChunkSize);
        (h0 + 10) as u64
    };
    macro_rules! h {
        ($i:literal, $p:expr, $c:expr) => {{
            let b = s[$i];
            let d = b.wrapping_sub(b'0');
            if d < 10 {
                ($p << 4) | d as u64
            } else if b == b'\r' && $c && s[$i + 1] == b'\n' {
                return Ok(($p, &s[$i + 2..]));
            } else {
                let h = (b | 0x20).wrapping_sub(b'a');
                if h < 6 {
                    ($p << 4) | (h + 10) as u64
                } else {
                    return parse_chunk_size_after_hex(s, $i, $p, me, st);
                }
            }
        }};
    }
    let v1 = h!(1, sz0, true);
    let v2 = h!(2, v1, true);
    let v3 = h!(3, v2, true);
    parse_size_cont(s, 5, h!(4, v3, s.len() >= 6), me, st)
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_trailer_iter {
    ($(#[$doc:meta])* $name:ident, $cfg:ty, $err:ty, |$raw:ident, $pos:ident, $count:ident, $config:ident| $step:block) => {
        $(#[$doc])* #[derive(Clone, Debug)] pub struct $name<'a> { raw: &'a [u8], pos: usize, count: usize, config: $cfg, done: bool }
        impl<'a> $name<'a> {
            /// Creates a new iterator over raw trailer block `raw` enforcing `config`.
            #[inline(always)] pub const fn new(raw: &'a [u8], config: $cfg) -> Self { Self { raw, pos: 0, count: 0, config, done: false } }
        }
        impl<'a> core::iter::Iterator for $name<'a> {
            type Item = core::result::Result<$crate::Trailer<'a>, $err>;
            #[inline] fn next(&mut self) -> core::option::Option<Self::Item> {
                if self.done || self.pos >= self.raw.len() { self.done = true; return None; }
                let ($raw, $pos, $count, $config) = (self.raw, self.pos, self.count, &self.config);
                match (|| -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step })() {
                    Ok((name, value, np)) => { self.count += 1; self.pos = np; Some(Ok($crate::Trailer { name, value })) }
                    Err(e) => { self.done = true; Some(Err(e)) }
                }
            }
            #[inline] fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
                if self.done { return init; }
                let ($raw, mut $pos, mut $count, $config) = (self.raw, self.pos, self.count, &self.config);
                while $pos < $raw.len() { match (|| -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step })() { Ok((name, value, np)) => { $count += 1; $pos = np; init = f(init, Ok($crate::Trailer { name, value })); } Err(e) => return f(init, Err(e)) } }
                init
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}
_define_trailer_iter! { #[doc = "Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyConfig`] limits and OWS trimming."] TrailerIter, BodyConfig, BodyError, |raw, pos, count, cfg| { let st = trailer_step_parts(raw, pos, cfg.strict_crlf, cfg.max_trailer_line)?.ok_or(BE::MalformedTrailer)?; m!(@e count < cfg.max_trailers, BE::MalformedTrailer); Ok((&raw[pos..pos + st.colon], trim_ows(&raw[pos + st.colon + 1..st.eol]), st.after)) } }

_define_types! { @items
    #[inline(always)] fn scan_trailers<'a, E: From<BE>>(tp: &impl BodyPolicy<E>, buf: &'a [u8], mut p: usize, mut cnt: usize, lim: usize, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<TrailerBlockOutcome, E> {
        let st = tp.limits().2;
        while p < buf.len() {
            if buf[p] == b'\r' || buf[p] == b'\n' { return match consume_crlf(&buf[p..], st) { Ok(r) => Ok(TrailerBlockOutcome::Done(p, buf.len() - r.len())), Err(CrlfError::Incomplete) => Ok(TrailerBlockOutcome::Inc(p, cnt)), Err(CrlfError::Invalid) => Err(E::from(BE::MalformedTrailer)) }; }
            match tp.trailer_line(buf, p, cnt + 1)? {
                Some(ts) if ts.after >= lim => return Err(E::from(BE::OverheadTooLarge)),
                Some(ts) => { on_trl(Trailer { name: &buf[p..p + ts.colon], value: trim_ows(&buf[p + ts.colon + 1..ts.eol]) }); (cnt, p) = (cnt + 1, ts.after); }
                None => break,
            }
        }
        Ok(TrailerBlockOutcome::Inc(p, cnt))
    }
    #[cold] #[inline(never)] fn trailers_pull<'a, E: From<BE>>(tp: &impl BodyPolicy<E>, (cur, cnt, read, tot): (usize, usize, u64, u64), b: &'a [u8], ts: usize) -> Result<TrailerPullResult<'a>, E> {
        let lim = trailer_overhead_limit(read.saturating_add(b.len() as u64), tot, read);
        match scan_trailers(tp, b, ts.saturating_add(cur), cnt, lim, |_| {})? {
            TrailerBlockOutcome::Done(te, c) => { let nr = read.saturating_add(c as u64); m!(@seen nr, tot); Ok(TrailerPullResult::Done(&b[ts..te], c, nr)) }
            TrailerBlockOutcome::Inc(p, c) => { let nr = read.saturating_add(ts as u64); m!(@seen nr.saturating_add((b.len() - ts) as u64), tot); Ok(TrailerPullResult::Inc(p - ts, c, ts, nr)) }
        }
    }
    #[doc(hidden)] pub trait BodyPolicy<E: From<BE>>: Sized {
        fn limits(&self) -> (u64, usize, bool);
        fn trailer_line(&self, b: &[u8], p: usize, nc: usize) -> Result<Option<TrailerStep>, E>;
        #[inline(never)] fn trailers_slice<'a>(&self, b: &'a [u8], p: usize, tot: u64) -> Result<DecodedChunked<'a>, E> { self.trailers_slice_cb(b, p, tot, |_| {}) }
        #[inline(never)] fn trailers_slice_cb<'a>(&self, b: &'a [u8], p: usize, tot: u64, on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, E> {
            let lim = trailer_overhead_limit(b.len() as u64, tot, 0);
            match scan_trailers(self, b, p, 0, lim, on_trl)? {
                TrailerBlockOutcome::Done(_, c) if c >= lim => Err(E::from(BE::OverheadTooLarge)),
                TrailerBlockOutcome::Done(te, consumed) => Ok(DecodedChunked { consumed, trailers: &b[p..te] }),
                TrailerBlockOutcome::Inc(..) => Err(E::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete })),
            }
        }
    }
    impl BodyPolicy<BE> for BodyConfig {
        #[inline(always)] fn limits(&self) -> (u64, usize, bool) { (self.max_body, self.max_extension, self.strict_crlf) }
        #[inline(always)] fn trailer_line(&self, b: &[u8], pos: usize, nc: usize) -> R<Option<TrailerStep>> { m!(@e nc <= self.max_trailers, BE::MalformedTrailer); trailer_step_parts(b, pos, self.strict_crlf, self.max_trailer_line) }
    }
}

#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_driver_parts<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8], (mb, me, st): (u64, usize, bool), mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    let (mut rem, mut rem_max) = (buf, mb);
    loop {
        m!(@ov CHK, (buf.len() - rem.len()) as u64, mb - rem_max);
        let (sz, after) = match parse_chunk_size_slice(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                m!(@ov CHK, buf.len() as u64, mb - rem_max);
                return Err(E::from(BE::Incomplete));
            }
            Err(e) => return Err(E::from(e)),
        };
        m!(@e sz <= rem_max, E::from(BE::BodyTooLarge));
        rem = after;
        if sz == 0 {
            if rem.len() >= 2 && rem[0] == b'\r' && rem[1] == b'\n' {
                let end = buf.len() - rem.len() + 2;
                m!(@ov CHK, end as u64, mb - rem_max);
                return Ok(on_empty(end));
            }
            return on_trl(buf, buf.len() - rem.len(), mb - rem_max);
        }
        rem_max -= sz;
        if sz > rem.len() as u64 {
            m!(@e usize::try_from(sz).is_ok(), E::from(BE::ChunkSizeOverflow));
            m!(@ov CHK, (buf.len() - rem.len()) as u64, mb - rem_max - sz);
            return Err(E::from(BE::Incomplete));
        }
        let (data, after_data) = rem.split_at(sz as usize);
        on_data(data);
        match consume_crlf(after_data, st) {
            Ok(next) => rem = next,
            Err(CrlfError::Incomplete) => {
                m!(@ov CHK, buf.len() as u64, mb - rem_max);
                return Err(E::from(BE::Incomplete));
            }
            Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
        }
    }
}
_define_types! { @items
    #[doc(hidden)] #[inline(never)] pub fn decode_chunked_driver_parts_checked<'a, Out, E: From<BE>>(buf: &'a [u8], lim: (u64, usize, bool), on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>) -> Result<Out, E> { decode_chunked_driver_parts::<true, Out, E>(buf, lim, on_data, on_empty, on_trl) }
    #[doc(hidden)] #[derive(Clone, Debug)] pub struct ChunkedPullCore { state: ChunkPullState, remaining: u64, pub total: u64, pub read: u64, trailer_cursor: usize, trailer_count: usize }
    impl Default for ChunkedPullCore { #[inline(always)] fn default() -> Self { Self::new() } }
}

#[inline(always)]
fn parse_fast_size(s: &[u8]) -> Option<(usize, u64)> {
    if s.len() < 7 {
        return None;
    }
    let (mut sz, mut i) = (0u64, 0usize);
    while i < 5 {
        let b = s[i];
        let d = b.wrapping_sub(b'0');
        if d < 10 {
            sz = (sz << 4) | d as u64;
        } else if b == b'\r' {
            break;
        } else {
            let h = (b | 0x20).wrapping_sub(b'a');
            if h < 6 {
                sz = (sz << 4) | (h + 10) as u64;
            } else {
                return None;
            }
        }
        i += 1;
    }
    if sz == 0 || s[i] != b'\r' || s[i + 1] != b'\n' {
        return None;
    }
    Some((i + 2, sz))
}

impl ChunkedPullCore {
    _define_types! { @items
        #[inline(always)] pub const fn new() -> Self { Self { state: PS::Size, remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0 } }
        #[inline(always)] pub fn reset(&mut self) { *self = Self::new(); }
        #[inline(always)] pub fn is_done(&self) -> bool { self.state == PS::Done }
        #[inline(always)] fn commit_advance(&mut self, adv: usize) -> R<usize> { self.read += adv as u64; m!(@e !overhead_exceeded(self.read, self.total), BE::OverheadTooLarge); Ok(adv) }
        #[inline(always)] fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize { if after.len() >= 2 && after[0] == b'\r' && after[1] == b'\n' { self.state = PS::Size; base + 2 } else { self.state = PS::DataCrlf; base } }
        #[inline(always)] fn crlf_step<'a, E: From<BE>>(&mut self, s: &'a [u8], st: bool) -> Result<Option<&'a [u8]>, E> { match consume_crlf(s, st) { Ok(rest) => { self.state = PS::Size; Ok(Some(rest)) } Err(CrlfError::Incomplete) => { m!(@seen self.read.saturating_add(s.len() as u64), self.total); Ok(None) } Err(CrlfError::Invalid) => Err(E::from(BE::MissingChunkTerminator)) } }
        #[inline(always)] fn apply_trailer<'a>(&mut self, res: TrailerPullResult<'a>) -> Step<'a> { match res { TrailerPullResult::Done(trailers, consumed, nr) => { (self.trailer_cursor, self.trailer_count, self.read, self.state) = (0, 0, nr, PS::Done); Step::End { trailers, consumed } } TrailerPullResult::Inc(cur, cnt, advance, nr) => { (self.trailer_cursor, self.trailer_count, self.read) = (cur, cnt, nr); Step::Incomplete { consumed: advance } } } }
        #[cold] #[inline(never)] pub fn in_place_size_loop_checked<const ONESHOT: bool, E: From<BE>>(&mut self, b: &mut [u8], rw: (usize, usize), tp: &impl BodyPolicy<E>) -> Result<InPlaceStep, E> { self.in_place_size_loop::<true, ONESHOT, E>(b, rw, tp) }
        #[cold] #[inline(never)] fn in_place_enter_cold<E: From<BE>>(&mut self, b: &[u8], tp: &impl BodyPolicy<E>) -> Result<InPlaceStep, E> {
            match self.state {
                PS::Trailers => Ok(match self.apply_trailer(trailers_pull(tp, (self.trailer_cursor, self.trailer_count, self.read, self.total), b, 0)?) {
                    Step::End { trailers, consumed } => m!(@end 0, consumed, 0, trailers.len()),
                    Step::Incomplete { consumed } => m!(@inc 0, consumed),
                    Step::Data { .. } => unreachable!(),
                }),
                PS::Done => Ok(m!(@end 0, 0, 0, 0)),
                _ => unreachable!(),
            }
        }
        #[inline] pub fn in_place_step_with<E: From<BE>>(&mut self, b: &mut [u8], tp: &impl BodyPolicy<E>) -> Result<InPlaceStep, E> {
            let rw = match self.state {
                PS::Size => (0usize, 0usize),
                PS::Data => {
                    if b.is_empty() { return Ok(m!(@inc 0, 0)); }
                    let take = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r));
                    (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                    if self.remaining != 0 {
                        self.commit_advance(take).map_err(E::from)?;
                        return Ok(m!(@inc take, take));
                    }
                    let after = &b[take..];
                    if after.len() >= 2 && after[0] == b'\r' && after[1] == b'\n' {
                        self.state = PS::Size;
                        self.commit_advance(take + 2).map_err(E::from)?;
                        (take + 2, take)
                    } else {
                        match consume_crlf(after, tp.limits().2) {
                            Ok(rest) => {
                                let n = b.len() - take - rest.len();
                                self.state = PS::Size;
                                self.commit_advance(take + n).map_err(E::from)?;
                                (take + n, take)
                            }
                            Err(CrlfError::Incomplete) => {
                                self.state = PS::DataCrlf;
                                self.commit_advance(take).map_err(E::from)?;
                                m!(@seen self.read.saturating_add(after.len() as u64), self.total);
                                return Ok(m!(@inc take, take));
                            }
                            Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
                        }
                    }
                }
                PS::DataCrlf => match self.crlf_step(b, tp.limits().2)? {
                    Some(rest) => {
                        let n = b.len() - rest.len();
                        self.commit_advance(n).map_err(E::from)?;
                        (n, 0)
                    }
                    None => return Ok(m!(@inc 0, 0)),
                },
                PS::Trailers | PS::Done => return self.in_place_enter_cold(b, tp),
            };
            if (self.read - self.total).saturating_add((b.len() - rw.0) as u64) < 102_400 { self.in_place_size_loop::<false, false, E>(b, rw, tp) } else { self.in_place_size_loop_checked::<false, E>(b, rw, tp) }
        }
    }
    #[doc(hidden)]
    #[inline]
    pub fn step_slow_with<'a, E: From<BE>>(&mut self, buf: &'a [u8], tp: &impl BodyPolicy<E>) -> Result<Step<'a>, E> {
        let (mb, me, st) = tp.limits();
        let rem = match self.state {
            PS::Data => {
                if buf.is_empty() {
                    return Ok(Step::Incomplete { consumed: 0 });
                }
                let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                let (data, after) = buf.split_at(take);
                (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                let adv = if self.remaining != 0 { take } else { self.finish_crlf(take, after) };
                return Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(E::from)? });
            }
            PS::Size => buf,
            PS::DataCrlf => match self.crlf_step(buf, st)? {
                Some(rest) => rest,
                None => return Ok(Step::Incomplete { consumed: 0 }),
            },
            PS::Trailers => return Ok(self.apply_trailer(trailers_pull(tp, (self.trailer_cursor, self.trailer_count, self.read, self.total), buf, 0)?)),
            PS::Done => {
                return Ok(Step::End { trailers: &[], consumed: 0 });
            }
        };
        let (sz, after_hdr) = match parse_chunk_size_slice(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                let pos = buf.len() - rem.len();
                self.read += pos as u64;
                m!(@seen self.read.saturating_add(rem.len() as u64), self.total);
                return Ok(Step::Incomplete { consumed: pos });
            }
            Err(e) => return Err(E::from(e)),
        };
        m!(@e sz <= mb - self.total, E::from(BE::BodyTooLarge));
        let hdr = buf.len() - after_hdr.len();
        if sz == 0 {
            (self.trailer_cursor, self.trailer_count) = (0, 0);
            if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                let consumed = self.commit_advance(hdr + 2).map_err(E::from)?;
                self.state = PS::Done;
                return Ok(Step::End { trailers: &[], consumed });
            }
            self.state = PS::Trailers;
            return Ok(self.apply_trailer(trailers_pull(tp, (0, 0, self.read, self.total), buf, hdr)?));
        }
        let (data, adv) = if sz > after_hdr.len() as u64 {
            let av = after_hdr.len();
            if av == 0 {
                (self.remaining, self.state) = (sz, PS::Data);
                return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len()).map_err(E::from)? });
            }
            (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64);
            (after_hdr, buf.len())
        } else {
            let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
            (self.remaining, self.total) = (0, self.total + rsz as u64);
            (data, self.finish_crlf(hdr + rsz, after_data))
        };
        Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(E::from)? })
    }
    /// Fast-path chunk step for streaming pull decoders (`ChunkedDecoder` / `SecureChunkedDecoder`).
    #[doc(hidden)]
    #[inline]
    pub fn step_fast_data<'a>(&mut self, s: &'a [u8], mb: u64) -> Option<(&'a [u8], usize)> {
        if self.read >= 102_400 && self.read - self.total >= 102_391 {
            return None;
        }
        let (hdr, want) = if self.state == PS::Size {
            let (h, sz) = parse_fast_size(s)?;
            if sz > mb - self.total {
                return None;
            }
            (h, sz)
        } else if self.state == PS::Data {
            (0usize, self.remaining)
        } else {
            return None;
        };
        let after = &s[hdr..];
        if after.len() >= 2 && want <= (after.len() - 2) as u64 {
            let rsz = want as usize;
            if u16::from_le_bytes([after[rsz], after[rsz + 1]]) != u16::from_le_bytes(*b"\r\n") {
                return None;
            }
            let adv = hdr + rsz + 2;
            self.remaining = 0;
            self.total += rsz as u64;
            self.read += adv as u64;
            self.state = PS::Size;
            Some((&after[..rsz], adv))
        } else {
            let av = after.len();
            if av == 0 {
                return None;
            }
            let (take, adv, ns) = if want <= av as u64 { (want as usize, hdr + want as usize, PS::DataCrlf) } else { (av, s.len(), PS::Data) };
            self.remaining = want - take as u64;
            self.total += take as u64;
            self.read += adv as u64;
            self.state = ns;
            Some((&after[..take], adv))
        }
    }
    #[inline(always)]
    pub fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, E: From<BE>>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), tp: &impl BodyPolicy<E>) -> Result<InPlaceStep, E> {
        let (mb, me, st) = tp.limits();
        let (len, base, mut read, mut w, mut rem_max) = (buf.len(), if ONESHOT { 0 } else { self.read - sr as u64 }, sr, sw, if ONESHOT { mb } else { mb - self.total });
        macro_rules! set { ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } }; }
        loop {
            let (sz, ds) = match parse_chunk_size_slice(&buf[read..], me, st) {
                Ok((sz, after)) => (sz, len - after.len()),
                Err(e) => {
                    set!(read = base + read as u64, total = mb - rem_max);
                    m!(@e e == BE::Incomplete, E::from(e));
                    m!(@ov CHK, base + len as u64, mb - rem_max);
                    m!(@e !ONESHOT, E::from(BE::Incomplete));
                    return Ok(m!(@inc w, read));
                }
            };
            if sz > rem_max {
                set!(read = base + read as u64, total = mb - rem_max);
                return Err(E::from(BE::BodyTooLarge));
            }
            if sz == 0 {
                let tot = mb - rem_max;
                if ds + 1 < len && buf[ds] == b'\r' && buf[ds + 1] == b'\n' {
                    let end = ds + 2;
                    m!(@ov CHK, base + end as u64, tot);
                    set!(read = base + end as u64, total = tot, state = PS::Done);
                    return Ok(m!(@end w, end, ds, ds));
                }
                if ONESHOT {
                    let d = tp.trailers_slice(buf, ds, tot)?;
                    return Ok(m!(@end w, d.consumed, ds, ds + d.trailers.len()));
                }
                let cur_read = base + read as u64;
                set!(total = tot, state = PS::Trailers);
                let r = trailers_pull(tp, (0, 0, cur_read, tot), &buf[read..], ds - read)?;
                return Ok(match self.apply_trailer(r) {
                    Step::End { trailers, consumed } => m!(@end w, read + consumed, ds, ds + trailers.len()),
                    Step::Incomplete { consumed } => m!(@inc w, read + consumed),
                    Step::Data { .. } => unreachable!(),
                });
            }
            let av = len - ds;
            if sz > av as u64 {
                m!(@e usize::try_from(sz).is_ok(), E::from(BE::ChunkSizeOverflow));
                if ONESHOT {
                    m!(@ov CHK, ds as u64, mb - rem_max);
                    return Err(E::from(BE::Incomplete));
                }
                if av > 0 && ds != w {
                    buf.copy_within(ds..len, w);
                }
                (w, rem_max) = (w + av, rem_max - av as u64);
                set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data);
                m!(@ov CHK, self.read, self.total);
                return Ok(m!(@inc w, len));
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
                        return Err(E::from(BE::OverheadTooLarge));
                    }
                }
                Err(e) => {
                    let tot = mb - rem_max;
                    set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
                    m!(@ov CHK, base + de as u64, tot);
                    m!(@e e == CrlfError::Incomplete, E::from(BE::MissingChunkTerminator));
                    m!(@ov CHK, base + len as u64, tot);
                    m!(@e !ONESHOT, E::from(BE::Incomplete));
                    return Ok(m!(@inc w, de));
                }
            }
        }
    }
}

_define_types! { @items
    #[inline] fn te_list_step(val: &[u8], chunked: &mut bool) -> bool {
        if *chunked || val.is_empty() { return false; }
        for part in val.split(|&b| b == b',') {
            let t = trim_ows(part);
            if *chunked || t.is_empty() || !t.iter().all(|&b| marbhttp_header_secure::TE_TOKEN_CHARS[b as usize]) { return false; }
            if t.eq_ignore_ascii_case(b"chunked") { *chunked = true; }
        }
        true
    }
    #[doc(hidden)] #[inline] pub fn framing_from_header_pairs<'a>(pairs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, v: u8, d: Framing, allow_te_list: bool) -> R<Framing> { framing_from_pairs(pairs.into_iter().map(Ok), v, d, allow_te_list) }
    #[doc(hidden)] #[inline] pub fn framing_from_fallible_pairs<'a, E: From<BE>>(pairs: impl Iterator<Item = Result<(&'a [u8], &'a [u8]), E>>, v: u8, d: Framing, allow_te_list: bool) -> Result<Framing, E> {
        let (mut cl, mut te, mut chunked) = (None, false, false);
        for pair in pairs {
            let (name, val) = pair?;
            if name.len() == 14 && is_content_length_14(name) {
                m!(@e cl.is_none(), E::from(BE::FramingConflict));
                cl = Some(marbhttp_header_secure::parse_content_length(trim_ows(val)).ok_or_else(|| E::from(BE::MalformedContentLength))?);
            } else if name.len() == 17 && is_transfer_encoding_17(name) {
                m!(@e v != 0, E::from(BE::FramingConflict));
                if allow_te_list { m!(@e te_list_step(val, &mut chunked), E::from(BE::FramingConflict)); }
                else { m!(@e !te && marbhttp_header_secure::te_chunked(trim_ows(val), false), E::from(BE::FramingConflict)); chunked = true; }
                te = true;
            }
        }
        match (te, chunked, cl) { (true, true, None) => Ok(Framing::Chunked), (true, ..) => Err(E::from(BE::FramingConflict)), (false, _, c) => Ok(c.map_or(d, Framing::ContentLength)) }
    }
    #[inline] fn framing_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, v: u8, d: Framing, allow_te_list: bool) -> R<Framing> { framing_from_fallible_pairs(pairs, v, d, allow_te_list) }
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_body_api {
    (@disp $buf:expr, $c:expr, $on_data:expr, $on_empty:expr, $on_trl:expr) => {{ let (buf, lim) = ($buf, ($c.max_body, $c.max_extension, $c.strict_crlf)); if buf.len() < 102_400 { $crate::decode_chunked_driver_parts::<false, _, _>(buf, lim, $on_data, $on_empty, $on_trl) } else { $crate::decode_chunked_driver_parts_checked(buf, lim, $on_data, $on_empty, $on_trl) } }};
    (@ch_common $cfg:ty, $err:ty) => {
        /// Creates a new decoder with the given configuration.
        #[inline(always)] pub fn new(config: $cfg) -> Self { Self { config, core: $crate::ChunkedPullCore::new() } }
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
        #[inline(always)] pub const fn config(&self) -> $cfg { self.config }
        /// Verifies that the body has reached a valid end-of-stream state on EOF.
        #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) } }
    };
    ($cfg:ty, $err:ty, $framing:ident; $(#[$d0:meta])* $fn_cl:ident, $(#[$d1:meta])* $fn_with:ident, $(#[$d2:meta])* $fn_trailers:ident, $(#[$d2b:meta])* $fn_trailer_cb:ident, $(#[$d3:meta])* $fn_in_place:ident; $(#[$cdoc:meta])* $chunked:ident, $(#[$idoc:meta])* $inplace:ident; $(#[$cldoc:meta])* $cl:ident, $(#[$clcdoc:meta])* $close:ident; $(#[$udoc:meta])* $uni:ident, $uinner:ident) => {
        $(#[$d0])* #[inline(always)] pub fn $fn_cl<'a>(buf: &'a [u8], cl: u64, c: &$cfg) -> core::result::Result<&'a [u8], $err> { $crate::_guard!(@e cl <= c.max_body, <$err>::BodyTooLarge); buf.get(..usize::try_from(cl).map_err(|_| <$err>::BodyTooLarge)?).ok_or(<$err>::Incomplete) }
        $(#[$d1])* #[inline(always)] pub fn $fn_with<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> core::result::Result<usize, $err> { $crate::_define_body_api!(@disp buf, c, f, |e| e, |b, pos, tot| $crate::BodyPolicy::<$err>::trailers_slice(c, b, pos, tot).map(|d| d.consumed)) }
        $(#[$d2])* #[inline(always)] pub fn $fn_trailers<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> core::result::Result<$crate::DecodedChunked<'a>, $err> { $crate::_define_body_api!(@disp buf, c, f, |e| $crate::DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| $crate::BodyPolicy::<$err>::trailers_slice(c, b, pos, tot)) }
        $(#[$d2b])* #[inline(always)] pub fn $fn_trailer_cb<'a, F: FnMut(&'a [u8]), T: FnMut($crate::Trailer<'a>)>(buf: &'a [u8], c: &$cfg, f: F, mut on_trailer: T) -> core::result::Result<usize, $err> { $crate::_define_body_api!(@disp buf, c, f, |e| e, |b, pos, tot| $crate::BodyPolicy::<$err>::trailers_slice_cb(c, b, pos, tot, &mut on_trailer).map(|d| d.consumed)) }
        $(#[$d3])* #[inline(always)] pub fn $fn_in_place(buf: &mut [u8], c: &$cfg) -> core::result::Result<$crate::InPlaceDecoded, $err> {
            let mut core = $crate::ChunkedPullCore::new();
            let step = if buf.len() < 102_400 { core.in_place_size_loop::<false, true, $err>(buf, (0, 0), c)? } else { core.in_place_size_loop_checked::<true, $err>(buf, (0, 0), c)? };
            match step { $crate::InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok($crate::InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }), $crate::InPlaceStep::Incomplete { .. } => Err(<$err>::Incomplete) }
        }
        $(#[$cdoc])* #[derive(Clone, Debug)] pub struct $chunked { config: $cfg, core: $crate::ChunkedPullCore }
        impl $chunked {
            $crate::_define_body_api!(@ch_common $cfg, $err);
            #[cold] #[inline(never)] fn step_slow<'a>(core: &mut $crate::ChunkedPullCore, c: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { core.step_slow_with(buf, c) }
            #[inline] fn step_core_with<'a>(core: &mut $crate::ChunkedPullCore, c: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> {
                if let Some((data, consumed)) = core.step_fast_data(buf, c.max_body) {
                    return Ok($crate::Step::Data { data, consumed });
                }
                Self::step_slow(core, c, buf)
            }
            /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { Self::step_core_with(&mut self.core, &self.config, buf) }
        }
        $(#[$idoc])* #[derive(Clone, Debug)] pub struct $inplace { config: $cfg, core: $crate::ChunkedPullCore }
        impl $inplace {
            $crate::_define_body_api!(@ch_common $cfg, $err);
            /// Decodes chunked bytes in place, compacting payload into `&buf[..written]`.
            #[inline] pub fn step(&mut self, buf: &mut [u8]) -> core::result::Result<$crate::InPlaceStep, $err> { self.core.in_place_step_with(buf, &self.config) }
        }
        $(#[$cldoc])* #[derive(Clone, Debug)] pub struct $cl { remaining: u64, total: u64 }
        impl $cl {
            /// Creates a new Content-Length decoder for `cl` bytes under `c`.
            #[inline(always)] pub fn new(cl: u64, c: $cfg) -> core::result::Result<Self, $err> { let mut d = Self { remaining: 0, total: 0 }; d.reset(cl, c)?; Ok(d) }
            /// Resets the decoder for a new `cl` byte length under `c`.
            #[inline(always)] pub fn reset(&mut self, cl: u64, c: $cfg) -> core::result::Result<(), $err> { *self = Self { remaining: 0, total: 0 }; if cl > c.max_body { Err(<$err>::BodyTooLarge) } else { self.remaining = cl; Ok(()) } }
            /// Returns remaining unread body bytes.
            #[inline(always)] pub fn remaining(&self) -> u64 { self.remaining }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)] pub fn total_decoded(&self) -> u64 { self.total }
            /// Returns total wire bytes consumed so far.
            #[inline(always)] pub fn wire_read(&self) -> u64 { self.total }
            /// Returns `true` when all expected bytes have been decoded.
            #[inline(always)] pub fn is_done(&self) -> bool { self.remaining == 0 }
            /// Verifies that all expected Content-Length bytes were received before EOF.
            #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) } }
            /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { if self.remaining == 0 { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); } let take = self.remaining.min(buf.len() as u64) as usize; if take == 0 { return Ok($crate::Step::Incomplete { consumed: 0 }); } (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64); Ok($crate::Step::Data { data: &buf[..take], consumed: take }) }
        }
        $(#[$clcdoc])* #[derive(Clone, Debug)] pub struct $close { max_body: u64, total: u64, done: bool }
        impl $close {
            /// Creates a new close-delimited decoder under `c`.
            #[inline(always)] pub const fn new(c: $cfg) -> Self { Self { max_body: c.max_body, total: 0, done: false } }
            /// Resets the decoder to its initial state while preserving `max_body`.
            #[inline(always)] pub fn reset(&mut self) { (self.total, self.done) = (0, false); }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total }
            /// Returns total wire bytes consumed so far.
            #[inline(always)] pub const fn wire_read(&self) -> u64 { self.total }
            /// Returns `true` after [`Self::finish_eof`] has been called.
            #[inline(always)] pub const fn is_done(&self) -> bool { self.done }
            /// Marks the close-delimited body complete on connection EOF.
            #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { self.done = true; Ok(()) }
            /// Advances decoding on `buf`, enforcing `max_body`.
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { if self.done { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); } if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); } let len = buf.len() as u64; if len > self.max_body - self.total { return Err(<$err>::BodyTooLarge); } self.total += len; Ok($crate::Step::Data { data: buf, consumed: buf.len() }) }
        }
        #[derive(Clone, Debug)] enum $uinner { NoBody, ContentLength($cl), Chunked($crate::ChunkedPullCore), CloseDelimited($close) }
        $(#[$udoc])* #[derive(Clone, Debug)] pub struct $uni { config: $cfg, inner: $uinner }
        impl $uni {
            /// Creates a new unified body decoder for `framing` and `config`.
            #[inline(always)] pub fn new(framing: $framing, config: $cfg) -> core::result::Result<Self, $err> { let mut d = Self { config, inner: $uinner::NoBody }; d.reset(framing)?; Ok(d) }
            #[cold] #[inline(never)] fn step_cold<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { match &mut self.inner { $uinner::Chunked(c) => $chunked::step_slow(c, &self.config, buf), $uinner::ContentLength(c) => c.step(buf), $uinner::CloseDelimited(c) => c.step(buf), $uinner::NoBody => Ok($crate::Step::End { trailers: &[], consumed: 0 }) } }
            /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> {
                if !buf.is_empty() {
                    let fast = match &mut self.inner {
                        $uinner::Chunked(c) => c.step_fast_data(buf, self.config.max_body),
                        $uinner::ContentLength(c) if c.remaining != 0 => { let take = c.remaining.min(buf.len() as u64) as usize; (c.remaining, c.total) = (c.remaining - take as u64, c.total + take as u64); Some((&buf[..take], take)) }
                        $uinner::CloseDelimited(c) if !c.done && (buf.len() as u64) <= self.config.max_body - c.total => { c.total += buf.len() as u64; Some((buf, buf.len())) }
                        _ => None,
                    };
                    if let Some((data, consumed)) = fast { return Ok($crate::Step::Data { data, consumed }); }
                }
                self.step_cold(buf)
            }
            /// Verifies end-of-stream state on connection EOF (or completes a close-delimited body).
            #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { match &mut self.inner { $uinner::ContentLength(c) => c.finish_eof(), $uinner::CloseDelimited(c) => c.finish_eof(), $uinner::Chunked(c) if !c.is_done() => Err(<$err>::Incomplete), _ => Ok(()) } }
            /// Returns `true` when the body has completed.
            #[inline(always)] pub fn is_done(&self) -> bool { match &self.inner { $uinner::NoBody => true, $uinner::ContentLength(c) => c.is_done(), $uinner::Chunked(c) => c.is_done(), $uinner::CloseDelimited(c) => c.is_done() } }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)] pub fn total_decoded(&self) -> u64 { match &self.inner { $uinner::NoBody => 0, $uinner::ContentLength(c) => c.total_decoded(), $uinner::CloseDelimited(c) => c.total_decoded(), $uinner::Chunked(c) => c.total } }
            /// Returns remaining body bytes if known (`Some(0)` once finished or for no-body, `None` while chunked or close-delimited is active).
            #[inline(always)] pub fn remaining(&self) -> core::option::Option<u64> { match &self.inner { $uinner::NoBody => core::option::Option::Some(0), $uinner::ContentLength(c) => core::option::Option::Some(c.remaining()), $uinner::Chunked(c) => c.is_done().then_some(0), $uinner::CloseDelimited(c) => c.is_done().then_some(0) } }
            /// Returns total wire bytes consumed so far (including chunked framing overhead).
            #[inline(always)] pub fn wire_read(&self) -> u64 { match &self.inner { $uinner::NoBody => 0, $uinner::ContentLength(c) => c.total_decoded(), $uinner::CloseDelimited(c) => c.total_decoded(), $uinner::Chunked(c) => c.read } }
            /// Returns `true` when the decoder is close-delimited and awaiting connection EOF.
            #[inline(always)] pub fn needs_eof(&self) -> bool { matches!(&self.inner, $uinner::CloseDelimited(c) if !c.is_done()) }
            /// Returns the active [`Framing`] mode of this decoder.
            #[inline(always)] pub fn framing(&self) -> $framing { match &self.inner { $uinner::NoBody => $framing::NoBody, $uinner::ContentLength(c) => $framing::ContentLength(c.total_decoded() + c.remaining()), $uinner::Chunked(_) => $framing::Chunked, $uinner::CloseDelimited(_) => $framing::CloseDelimited } }
            /// Returns a copy of the decoder's configuration.
            #[inline(always)] pub const fn config(&self) -> $cfg { self.config }
            /// Reinitializes the decoder for a new `framing` mode while preserving configuration.
            #[inline(always)] pub fn reset(&mut self, framing: $framing) -> core::result::Result<(), $err> { match framing { $framing::NoBody => { self.inner = $uinner::NoBody; Ok(()) } $framing::ContentLength(r) => match $cl::new(r, self.config) { Ok(c) => { self.inner = $uinner::ContentLength(c); Ok(()) } Err(e) => { self.inner = $uinner::NoBody; Err(e) } }, $framing::Chunked => { if let $uinner::Chunked(core) = &mut self.inner { core.reset(); } else { self.inner = $uinner::Chunked($crate::ChunkedPullCore::new()); } Ok(()) } $framing::CloseDelimited => { self.inner = $uinner::CloseDelimited($close::new(self.config)); Ok(()) } } }
        }
    };
}
_define_body_api! { BodyConfig, BodyError, Framing;
    #[doc = "Buffered Content-Length decode: returns the first `content_length` bytes without copying."] decode_cl,
    #[doc = "Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes."] decode_chunked_with,
    #[doc = "Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice."] decode_chunked_with_trailers,
    #[doc = "Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`]."] decode_chunked_with_trailer_cb,
    #[doc = "One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes."] decode_chunked_in_place;
    #[doc = "Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`."] ChunkedDecoder,
    #[doc = "Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`."] InPlaceChunkedDecoder;
    #[doc = "Zero-copy streaming / pull Content-Length decoder."] ClDecoder,
    #[doc = "Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`])."] CloseDelimitedDecoder;
    #[doc = "Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`]."] BodyDecoder, BodyDecoderInner
}
_define_types! { @items
    impl BodyDecoder {
        #[doc = "Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`RequestN`]."] #[inline] pub fn from_request<const N: usize>(buf: &[u8], req: &RequestN<N>, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_request_with_config(buf, req, &cfg)?, cfg) }
        #[doc = "Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`ResponseN`] and request method."] #[inline] pub fn from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, c: BodyConfig) -> R<Self> { Self::new(framing_from_response_with_config(b, r, m, &c)?, c) }
        #[doc = "Constructs a [`BodyDecoder`] from a dynamic request header slice (`&[Header]`) and HTTP minor `version`."] #[inline] pub fn from_request_headers(headers: &[SliceHeader<'_>], version: u8, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_request_headers_with_config(headers, version, &cfg)?, cfg) }
        #[doc = "Constructs a [`BodyDecoder`] from a dynamic response header slice (`&[Header]`), `version`, status `code`, and `method`."] #[inline] pub fn from_response_headers(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_response_headers_with_config(headers, version, code, method, &cfg)?, cfg) }
        #[doc = "Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[span::Header]` slice."] #[inline] pub fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> { Self::new(framing_from_span_headers_with_config(buf, headers, version, default, &cfg)?, cfg) }
    }
}
/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

#[doc(hidden)]
#[macro_export]
macro_rules! _body_test_harness {
    (@eq $($a:expr => $b:expr);* $(;)?) => { $(assert_eq!($a, $b);)* };
    (@all $f:ident, $e:ty; $($w:literal, $c:expr => $v:ident);* $(;)?) => { $($f($w, $c, <$e>::$v);)* };
    (@disp $e:ty; $($v:ident);*) => { for e in [$(<$e>::$v),*] { let s = format!("{e}"); assert!(!s.is_empty() && s != format!("{e:?}")); } };
    ($cfg:ty, $err:ty, $framing:ident, $cl:ident, $close:ident, $ch:ident, $ip:ident, $uni:ident, $iter:ident, $ecl:ident, $ew:ident, $et:ident, $eip:ident) => {
        type Run = (Vec<u8>, usize, Vec<u8>);
        fn abusive(n: usize, term: bool) -> Vec<u8> { let mut b: Vec<u8> = (0..n).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1024], b"\r\nX\r\n"].concat()).collect(); if term { b.extend_from_slice(b"0\r\n\r\n"); } b }
        fn pad_trl(n: usize) -> Vec<u8> { [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat() }
        fn drive<D>(d: &mut D, w: &[u8], rs: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<$crate::Step<'a>, $err>, mut eof: impl FnMut(&mut D) -> Result<(), $err>) -> Result<Run, $err> {
            let (mut cur, mut avail, mut body) = (0, if rs == 1 { 0 } else { rs.min(w.len()) }, Vec::new());
            loop { match step(d, &w[cur..avail])? { $crate::Step::Data { data, consumed } => { body.extend_from_slice(data); cur += consumed; avail = avail.max(cur); } $crate::Step::End { trailers, consumed } => return Ok((body, cur + consumed, trailers.to_vec())), $crate::Step::Incomplete { consumed } => { cur += consumed; avail = avail.max(cur); if consumed == 0 { if avail >= w.len() { eof(d)?; return Ok((body, cur, Vec::new())); } avail = avail.saturating_add(rs).min(w.len()); } } } }
        }
        fn drive_ch(w: &[u8], c: $cfg, rs: usize) -> Result<Run, $err> { let mut d = $ch::new(c); let r = drive(&mut d, w, rs, $ch::step, |_| Err(<$err>::Incomplete))?; assert!(d.is_done() && d.wire_read() == r.1 as u64 && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(())); Ok(r) }
        fn drive_uni(d: &mut $uni, w: &[u8], rs: usize, eof: bool) -> Result<Run, $err> { let r = drive(d, w, rs, $uni::step, |d| if eof { d.finish_eof() } else { Err(<$err>::Incomplete) })?; assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.wire_read() == r.1 as u64 && d.remaining() == Some(0) && !d.needs_eof() && d.finish_eof() == Ok(())); Ok(r) }
        fn assert_copy<T: Copy>(_: T) {}
        fn test_shared_decoder_accessors(cfg: $cfg) {
            assert_copy(cfg);
            assert!(!cfg.allow_te_list);
            let (ch, ip) = ($ch::new(cfg), $ip::new(cfg));
            assert_eq!((ch.config(), ch.wire_read(), ip.config(), ip.wire_read()), (cfg, 0, cfg, 0));
            let (mut cl, mut cd) = ($cl::new(5, cfg).unwrap(), $close::new(cfg));
            assert_eq!((cl.wire_read(), cd.wire_read()), (0, 0));
            assert_eq!(cl.step(b"ab"), Ok($crate::Step::Data { data: b"ab", consumed: 2 }));
            assert_eq!(cd.step(b"xyz"), Ok($crate::Step::Data { data: b"xyz", consumed: 3 }));
            assert_eq!((cl.wire_read(), cd.wire_read()), (2, 3));
            let mut d = $uni::new($framing::NoBody, cfg).unwrap();
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.config()), (Some(0), 0, false, cfg));
            d.reset($framing::ContentLength(5)).unwrap();
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(5), 0, false));
            assert_eq!(d.step(b"hel"), Ok($crate::Step::Data { data: b"hel", consumed: 3 }));
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(2), 3, false));
            assert_eq!(d.step(b"lo"), Ok($crate::Step::Data { data: b"lo", consumed: 2 }));
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 5, false));
            d.reset($framing::Chunked).unwrap();
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 0, false));
            assert_eq!(d.step(b"5\r\nhel"), Ok($crate::Step::Data { data: b"hel", consumed: 6 }));
            assert_eq!((d.remaining(), d.wire_read(), d.total_decoded(), d.needs_eof()), (None, 6, 3, false));
            assert_eq!(d.step(b"lo\r\n0\r\nX-T: 1\r\n\r\n"), Ok($crate::Step::Data { data: b"lo", consumed: 4 }));
            assert_eq!(d.step(b"0\r\nX-T: 1\r\n\r\n"), Ok($crate::Step::End { trailers: b"X-T: 1\r\n", consumed: 13 }));
            assert_eq!((d.remaining(), d.wire_read(), d.total_decoded(), d.needs_eof()), (Some(0), 23, 5, false));
            d.reset($framing::CloseDelimited).unwrap();
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 0, true));
            assert_eq!(d.step(b"abc"), Ok($crate::Step::Data { data: b"abc", consumed: 3 }));
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 3, true));
            assert_eq!(d.finish_eof(), Ok(()));
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 3, false));
            d.reset($framing::NoBody).unwrap();
            assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 0, false));
        }
        type SharedTeCase<'a> = (&'a [(&'a str, &'a [u8])], u8, Result<$framing, $err>, Result<$framing, $err>);
        fn shared_te_and_ows_cases() -> &'static [SharedTeCase<'static>] {
            &[
                (&[("Transfer-Encoding", b"chunked")], 1, Ok($framing::Chunked), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"chunked ")], 1, Ok($framing::Chunked), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"chunked\t")], 1, Ok($framing::Chunked), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b" \tchunked \t")], 1, Ok($framing::Chunked), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"   ")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"chunked\x0b")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Content-Length", b"5 ")], 1, Ok($framing::ContentLength(5)), Ok($framing::ContentLength(5))),
                (&[("Content-Length", b"5\t ")], 1, Ok($framing::ContentLength(5)), Ok($framing::ContentLength(5))),
                (&[("Content-Length", b" \t42\t ")], 1, Ok($framing::ContentLength(42)), Ok($framing::ContentLength(42))),
                (&[("Content-Length", b"5 0")], 1, Err(<$err>::MalformedContentLength), Err(<$err>::MalformedContentLength)),
                (&[("Content-Length", b"5\x0b")], 1, Err(<$err>::MalformedContentLength), Err(<$err>::MalformedContentLength)),
                (&[("Content-Length", b"   ")], 1, Err(<$err>::MalformedContentLength), Err(<$err>::MalformedContentLength)),
                (&[("Transfer-Encoding", b"gzip, chunked")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"gzip, deflate, CHUNKED")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"x-gzip, compress, chunked")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b" gzip , \t chunked ")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b"chunked")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"gzip, deflate"), ("Transfer-Encoding", b"compress, chunked")], 1, Err(<$err>::FramingConflict), Ok($framing::Chunked)),
                (&[("Transfer-Encoding", b"chunked, gzip")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"gzip")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"chunked, chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, chunked, chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, deflate")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b", chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, , chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, chunked,")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b""), ("Transfer-Encoding", b"chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"bad token, chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip;q=1, chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, chunked")], 0, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Transfer-Encoding", b"gzip, chunked"), ("Content-Length", b"5")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
                (&[("Content-Length", b"5"), ("Transfer-Encoding", b"gzip, chunked")], 1, Err(<$err>::FramingConflict), Err(<$err>::FramingConflict)),
            ]
        }
        fn drive_ip(w: &[u8], c: $cfg, rs: usize) -> Result<Run, $err> {
            let (mut d, mut work, mut body, mut src, mut tot) = ($ip::new(c), Vec::new(), Vec::new(), 0, 0);
            loop {
                if src < w.len() { let n = (src + rs).min(w.len()); work.extend_from_slice(&w[src..n]); src = n; }
                match d.step(&mut work)? { $crate::InPlaceStep::Incomplete { written, consumed } => { assert!(written <= consumed); body.extend_from_slice(&work[..written]); work.drain(..consumed); tot += consumed; if src >= w.len() && consumed == 0 { return Err(<$err>::Incomplete); } } $crate::InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => { assert!(written <= ts && ts <= te && te <= consumed && d.is_done() && d.finish_eof() == Ok(())); body.extend_from_slice(&work[..written]); return Ok((body, tot + consumed, work[ts..te].to_vec())); } }
            }
        }
        fn all_err(w: &[u8], c: $cfg, e: $err) { let mut u = $uni::new($framing::Chunked, c).unwrap(); assert_eq!([$ew(w, &c, |_| {}).unwrap_err(), $et(w, &c, |_| {}).unwrap_err(), drive_ch(w, c, usize::MAX).unwrap_err(), drive_ch(w, c, 1).unwrap_err(), $eip(&mut w.to_vec(), &c).unwrap_err(), drive_ip(w, c, 1).unwrap_err(), drive_uni(&mut u, w, usize::MAX, false).unwrap_err()], [e; 7]); }
        fn check_iter_fold(cases: &[(&[u8], $cfg)]) { for &(raw, conf) in cases { let (mut it, mut f_out) = ($iter::new(raw, conf), Vec::new()); let n_out: Vec<_> = it.by_ref().collect(); $iter::new(raw, conf).for_each(|v| f_out.push(v)); assert_eq!((f_out, it.next()), (n_out, None)); } }
        fn test_shared_streaming_dos_and_resets(c: $cfg, c4m: $cfg, cr: $cfg) {
            for &(w, e) in &[(b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), <$err>::MalformedChunkSize), (b"+5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b" 5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"\t5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"0x5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"\r\n", <$err>::MalformedChunkSize), (b";ext\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"5   \r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"5\nhello\n0\n\n", <$err>::MalformedChunkSize), (b"10000000000000000\r\n", <$err>::ChunkSizeOverflow), (b"00000000000000001\r\n", <$err>::ChunkSizeOverflow), (b"5\r\nhello0\r\n\r\n", <$err>::MissingChunkTerminator), (b"5\r\nhello\n0\r\n\r\n", <$err>::MissingChunkTerminator), (b"5\r\nhello\rX0\r\n\r\n", <$err>::MissingChunkTerminator), (b"1;a\x00b\r\nx\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"1;a\x7fb\r\nx\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;====\"unterm\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;=v\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;a=1 \r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5\r\nhello\r\n0\r\nX-T: v\n\r\n", <$err>::MalformedTrailer), (b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", <$err>::MalformedTrailer), (b"5\r\nhel", <$err>::Incomplete)] { all_err(w, c, e); }
            let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
            let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
            for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
                assert_eq!((drive_ch(ch_w, c, win).unwrap(), drive_ip(ch_w, c, win).unwrap(), drive_uni(&mut $uni::new($framing::Chunked, c).unwrap(), ch_w, win, false).unwrap()), (exp.clone(), exp.clone(), exp.clone()));
                assert_eq!((drive_uni(&mut $uni::new($framing::ContentLength(10), c).unwrap(), b"0123456789TAIL", win, false).unwrap().0, drive_uni(&mut $uni::new($framing::CloseDelimited, c).unwrap(), b"close-stream-payload", win, true).unwrap().0), (b"0123456789".to_vec(), b"close-stream-payload".to_vec()));
            }
            for &(hex, sz, win) in &[(b"10000".as_slice(), 0x10000usize, 4096usize), (b"40000", 0x40000, 16384), (b"00010000", 0x10000, 7919)] {
                let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
                let wire = [hex, b"\r\n", &pay, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
                let (mut eo, mut ip) = (Vec::with_capacity(sz), wire.clone());
                let (dec, ipr) = ($et(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap(), $eip(&mut ip, &c4m).unwrap());
                assert_eq!((dec.consumed, dec.trailers, eo.as_slice(), ipr.body(&ip), drive_ch(&wire, c4m, win).unwrap().0.as_slice()), (wire.len(), b"X-Sz: ok\r\n".as_slice(), pay.as_slice(), pay.as_slice(), pay.as_slice()));
            }
            // >100 KiB multi-chunk stream crossing 102,400B wire threshold under split-buffer reads.
            {
                let (mut big_w, mut big_b) = (Vec::new(), Vec::new());
                for i in 0..160usize {
                    let chunk = vec![(i as u8).wrapping_mul(31); 1024];
                    big_w.extend_from_slice(b"400\r\n");
                    big_w.extend_from_slice(&chunk);
                    big_w.extend_from_slice(b"\r\n");
                    big_b.extend_from_slice(&chunk);
                }
                big_w.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\n");
                let exp_big = (big_b, big_w.len(), b"X-Big: ok\r\n".to_vec());
                for win in [64usize, 1000, 1024, 4096, usize::MAX] {
                    assert_eq!(drive_ch(&big_w, c4m, win).unwrap(), exp_big);
                    assert_eq!(drive_uni(&mut $uni::new($framing::Chunked, c4m).unwrap(), &big_w, win, false).unwrap(), exp_big);
                }
                assert_eq!(drive_ip(&big_w, c4m, 1000).unwrap(), exp_big);
            }
            let p6000 = pad_trl(6000);
            assert!($ew(&abusive(90, true), &c, |_| {}).is_ok());
            for case in [&abusive(150, true), &[abusive(99, false).as_slice(), b"0\r\nX-P: ", &[b'p'; 600]].concat(), &[b"0\r\n".as_slice(), &p6000.repeat(17), b"X-Tail: ", &[b't'; 400]].concat(), &[b"0\r\n".as_slice(), &p6000.repeat(18)].concat()] {
                assert_eq!([$ew(case, &c, |_| {}).unwrap_err(), $et(case, &c, |_| {}).unwrap_err(), $eip(&mut case.clone(), &c).unwrap_err()], [<$err>::OverheadTooLarge; 3]);
                let (mut d, mut cur) = ($ch::new(c), 0);
                let err = loop { match d.step(&case[cur..]) { Ok($crate::Step::Data { consumed, .. } | $crate::Step::Incomplete { consumed }) => cur += consumed, Err(e) => break e, Ok($crate::Step::End { .. }) => panic!() } };
                assert!(err == <$err>::OverheadTooLarge && !d.is_done());
            }
            assert_eq!(($ecl(b"hello!", 5, &cr), $ecl(b"hi", 5, &cr), $ecl(b"a", 33, &cr)), (Ok(b"hello".as_slice()), Err(<$err>::Incomplete), Err(<$err>::BodyTooLarge)));
            let (mut cl, mut cd) = ($cl::new(5, cr).unwrap(), $close::new(cr.with_max_body(5)));
            assert_eq!((cl.finish_eof(), cl.step(b"hel"), cl.reset(33, cr), cl.is_done(), cl.step(b"x"), cd.step(b"12345"), cd.step(b"6"), cd.finish_eof(), cd.step(b"x")), (Err(<$err>::Incomplete), Ok($crate::Step::Data { data: b"hel", consumed: 3 }), Err(<$err>::BodyTooLarge), true, Ok($crate::Step::End { trailers: &[], consumed: 0 }), Ok($crate::Step::Data { data: b"12345", consumed: 5 }), Err(<$err>::BodyTooLarge), Ok(()), Ok($crate::Step::End { trailers: &[], consumed: 0 })));
            cd.reset();
            let modes = [$framing::NoBody, $framing::ContentLength(5), $framing::Chunked, $framing::CloseDelimited];
            let run = |d: &mut $uni, f: $framing| {
                assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, cr, 0));
                match f { $framing::NoBody => assert!(d.is_done() && d.step(b"X") == Ok($crate::Step::End { trailers: &[], consumed: 0 })), $framing::ContentLength(5) => assert_eq!(drive_uni(d, b"helloX", 2, false).unwrap().0, b"hello"), $framing::Chunked => assert_eq!(drive_uni(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", 3, false).unwrap(), (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())), $framing::CloseDelimited => assert_eq!(drive_uni(d, b"close", 2, true).unwrap().0, b"close"), _ => unreachable!() }
            };
            for &from in &modes { for &to in &modes { let mut d = $uni::new(from, cr).unwrap(); run(&mut d, from); d.reset(to).unwrap(); run(&mut d, to); } }
            // Reset safety after mid-stream errors on ChunkedDecoder, InPlaceChunkedDecoder, and unified decoder.
            let (mut ch_d, mut ip_d, mut u_d) = ($ch::new(cr), $ip::new(cr), $uni::new($framing::Chunked, cr).unwrap());
            assert_eq!(ch_d.step(b"5\r\nhel"), Ok($crate::Step::Data { data: b"hel", consumed: 6 }));
            assert_eq!(ch_d.step(b"loXX"), Ok($crate::Step::Data { data: b"lo", consumed: 2 }));
            assert_eq!(ch_d.step(b"XX"), Err(<$err>::MissingChunkTerminator));
            ch_d.reset();
            assert_eq!((ch_d.total_decoded(), ch_d.total_read(), ch_d.is_done()), (0, 0, false));
            assert_eq!(ch_d.step(b"3\r\nabc\r\n0\r\n\r\n"), Ok($crate::Step::Data { data: b"abc", consumed: 8 }));
            let mut bad_ip = b"5\r\nhel".to_vec();
            assert!(matches!(ip_d.step(&mut bad_ip), Ok($crate::InPlaceStep::Incomplete { written: 3, consumed: 6 })));
            assert_eq!(ip_d.step(&mut b"loXX".to_vec()), Err(<$err>::MissingChunkTerminator));
            ip_d.reset();
            let mut ok_ip = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
            assert!(matches!(ip_d.step(&mut ok_ip), Ok($crate::InPlaceStep::End { written: 3, consumed: 13, .. })));
            assert_eq!(&ok_ip[..3], b"abc");
            assert_eq!(u_d.step(b"0\r\nbadtrailer\r\n\r\n"), Err(<$err>::MalformedTrailer));
            u_d.reset($framing::Chunked).unwrap();
            assert_eq!(drive_uni(&mut u_d, b"2\r\nok\r\n0\r\n\r\n", 2, false).unwrap().0, b"ok");
            let mut st = 0x12345678u64;
            let mut next = || { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); st >> 33 };
            for _ in 0..200 {
                let mut full = Vec::new();
                for _ in 0..(next() % 4) { let sz = (next() % 13) as usize; full.extend_from_slice(&[format!("{sz:x}").as_bytes(), [b"".as_slice(), b";ext", b";\x01bad"][(next() % 3) as usize], b"\r\n", &vec![b'a'; sz], [b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(next() % 4) as usize]].concat()); }
                full.extend_from_slice(&[b"0\r\n".as_slice(), [b"".as_slice(), b"X-T: v\r\n", b"bad\r\n"][(next() % 3) as usize], b"\r\n"].concat());
                let (inp, mut b) = (&full[..(next() % (full.len() as u64 + 1)) as usize], Vec::new());
                assert_eq!($ew(inp, &c, |s| b.extend_from_slice(s)).map(|n| (b, n)), drive_ch(inp, c, usize::MAX).map(|(b, n, _)| (b, n)));
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::scan_eol_and_colon;

    #[test]
    fn scan_eol_and_colon_swar() {
        _body_test_harness!(@eq
            scan_eol_and_colon::<true>(b"a\tb:v\r\n") => (5, 3);
            scan_eol_and_colon::<true>(b"a\x00b:v\r\n") => (5, 3);
            scan_eol_and_colon::<true>(b"a:\x80\xff\r\n") => (4, 1);
            scan_eol_and_colon::<true>(b"X-Long-Header: 0123456789abcdef\r\n") => (31, 13);
            scan_eol_and_colon::<true>(b"01234567:89abcdef\r\n") => (17, 8);
            scan_eol_and_colon::<true>(b"0123\t5:7\r\n") => (8, 6);
            scan_eol_and_colon::<true>(b"0123\x00567:abcdef\x80\xff\r\n") => (17, 8);
            scan_eol_and_colon::<false>(b"0123456789abcdef\r\n") => (16, usize::MAX);
            scan_eol_and_colon::<true>(b"0123456789abcdef") => (usize::MAX, usize::MAX)
        );
    }
}
