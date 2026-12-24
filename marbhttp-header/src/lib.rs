#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
//! A tiny, safe, speedy, zero-copy HTTP/1.x parser.
//! Derived from httparse (Copyright (c) 2015-2026 Sean McArthur and httparse contributors), MIT OR Apache-2.0.
//!
//! ```
//! use marbhttp_header::{EMPTY_HEADER, ParserConfig, Request, Status};
//! let (raw, mut headers) = (b"GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n", [EMPTY_HEADER; 16]);
//! let mut req = Request::new(&mut headers);
//! assert_eq!(ParserConfig::default().parse_request(&mut req, raw), Ok(Status::Complete(raw.len())));
//! assert_eq!((req.method, req.path, req.headers[0].name), (Some("GET"), Some("/items"), "Host"));
//! ```
use core::{fmt, mem::MaybeUninit, result, str};
pub mod cond;
pub mod lazy;
mod simd;
pub mod span;
use marbhttp_header_secure::HEX_LUT;
pub(crate) use marbhttp_header_secure::TOKEN_MAP;
use span::diagnostic::{scalar_headers, scalar_req_line, scalar_resp_line, DiagOutcome, HeaderSink};

macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
pub(crate) use def_items;
def_items! {
    macro_rules! ensure { ($c:expr, $e:expr) => { if !($c) { return Err($e); } }; }
    pub(crate) use ensure;
    macro_rules! def_err_enum {
        ($(#[$meta:meta])* $v:vis enum $n:ident { $($k:ident => $m:literal),* $(,)? }) => {
            $(#[$meta])* #[non_exhaustive] #[derive(Copy, Clone, PartialEq, Eq, Debug)] $v enum $n { $(#[doc = $m] $k,)* }
            impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str([$($m,)*][*self as usize]) } }
            impl core::error::Error for $n {}
        };
    }
    pub(crate) use def_err_enum;
    pub(crate) static URI_MAP: [bool; 256] = { let (mut lut, mut i) = ([false; 256], 0usize); while i < 256 { lut[i] = (i >= 0x21 && i != 0x7f) || i >= 0x80; i += 1; } lut };
    def_err_enum!(
        /// Syntax error returned by the compatibility HTTP/1.x parser APIs.
        pub enum Error {
            HeaderName => "invalid header name", HeaderValue => "invalid header value", NewLine => "invalid new line",
            Status => "invalid response status", Token => "invalid token", TooManyHeaders => "too many headers", Version => "invalid HTTP version",
        }
    );
    /// Error returned by [`parse_chunk_size`] when a chunk-size line is malformed.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct InvalidChunkSize;
    impl fmt::Display for InvalidChunkSize { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("invalid chunk size") } }
    impl core::error::Error for InvalidChunkSize {}
    /// Result alias for compatibility HTTP/1.x parsing APIs.
    pub type Result<T> = result::Result<Status<T>, Error>;
    /// Parsing completion status indicating either a complete parse or an incomplete input.
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub enum Status<T> {
        /// Parse succeeded with the final value (typically bytes consumed).
        Complete(T),
        /// Input ended before the HTTP message completed; supply more bytes and retry.
        Partial,
    }
    impl<T> Status<T> {
        /// Returns `true` if the parse completed.
        #[inline] pub fn is_complete(&self) -> bool { matches!(*self, Self::Complete(..)) }
        /// Returns `true` if more bytes are required.
        #[inline] pub fn is_partial(&self) -> bool { matches!(*self, Self::Partial) }
        /// Unwraps `Status::Complete(t)`, panicking on `Status::Partial`.
        #[inline] pub fn unwrap(self) -> T { match self { Self::Complete(t) => t, Self::Partial => panic!("Tried to unwrap Status::Partial") } }
    }
    struct SliceSink<'b>(*mut Header<'b>, usize);
    impl<'b> HeaderSink<'b> for SliceSink<'b> {
        fn cap(&self) -> usize { self.1 }
        fn push(&mut self, buf: &'b [u8], idx: usize, n: span::Span, v: span::Span) {
            // SAFETY: `idx < self.1` and `n` was validated against `TOKEN_MAP` (pure ASCII).
            unsafe { self.0.add(idx).write(Header { name: str::from_utf8_unchecked(n.as_slice(buf)), value: v.as_slice(buf) }) };
        }
        fn fold(&mut self, buf: &'b [u8], idx: usize, mut pos: usize, vend: usize) {
            // SAFETY: `idx < cnt <= self.1` was previously initialized by `push`.
            let prev = unsafe { &mut (*self.0.add(idx)).value };
            if prev.is_empty() { while pos < vend && matches!(buf[pos], b' ' | b'\t') { pos += 1; } *prev = &buf[pos..vend]; }
            else { let off = prev.as_ptr() as usize - buf.as_ptr() as usize; if vend > off { *prev = &buf[off..vend]; } }
        }
    }
    macro_rules! def_parser_config {
        ($($s:ident / $w:ident / $g:ident),* $(,)?) => {
            /// Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs.
            #[derive(Clone, Debug, Default, PartialEq, Eq)] pub struct ParserConfig { $(pub(crate) $s: bool,)* }
            impl ParserConfig {
                /// Creates a strict `ParserConfig` with all leniency options disabled.
                #[inline(always)] pub const fn new() -> Self { Self { $($s: false,)* } }
                $(/// Sets the corresponding parser leniency option in place.
                pub fn $s(&mut self, value: bool) -> &mut Self { self.$s = value; self }
                /// Consuming builder setter for the corresponding parser leniency option.
                #[inline(always)] pub const fn $w(mut self, value: bool) -> Self { self.$s = value; self }
                /// Returns whether the corresponding parser leniency option is enabled.
                #[inline(always)] pub const fn $g(&self) -> bool { self.$s })*
                /// Parses an HTTP/1.x request using this configuration.
                pub fn parse_request<'b>(&self, req: &mut Request<'_, 'b>, buf: &'b [u8]) -> Result<usize> { req.parse_cfg(buf, &span::SpanConfig::from(self)) }
                /// Parses an HTTP/1.x request into uninitialized header storage using this configuration.
                pub fn parse_request_with_uninit_headers<'h, 'b>(&self, req: &mut Request<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { req.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
                /// Parses an HTTP/1.x response using this configuration.
                pub fn parse_response<'b>(&self, resp: &mut Response<'_, 'b>, buf: &'b [u8]) -> Result<usize> { resp.parse_cfg(buf, &span::SpanConfig::from(self)) }
                /// Parses an HTTP/1.x response into uninitialized header storage using this configuration.
                pub fn parse_response_with_uninit_headers<'h, 'b>(&self, resp: &mut Response<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { resp.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
            }
        };
    }
    def_parser_config!(
        allow_spaces_after_header_name_in_responses / with_allow_spaces_after_header_name_in_responses / spaces_after_header_name_in_responses_are_allowed,
        allow_obsolete_multiline_headers_in_responses / with_allow_obsolete_multiline_headers_in_responses / obsolete_multiline_headers_in_responses_are_allowed,
        allow_multiple_spaces_in_request_line_delimiters / with_allow_multiple_spaces_in_request_line_delimiters / multiple_spaces_in_request_line_delimiters_are_allowed,
        allow_multiple_spaces_in_response_status_delimiters / with_allow_multiple_spaces_in_response_status_delimiters / multiple_spaces_in_response_status_delimiters_are_allowed,
        allow_space_before_first_header_name / with_allow_space_before_first_header_name / space_before_first_header_name_is_allowed,
        ignore_invalid_headers_in_responses / with_ignore_invalid_headers_in_responses / invalid_headers_in_responses_are_ignored,
        ignore_invalid_headers_in_requests / with_ignore_invalid_headers_in_requests / invalid_headers_in_requests_are_ignored,
    );
    macro_rules! def_strict_msg {
        ($doc:literal, $ty:ident, $Head:ty, $disp:expr, ($($fdoc:literal, $f:ident : $ft:ty),*), $is_resp:expr, |$fs:ident, $fb:ident, $fc:ident, $fh:ident| $fast:expr, |$s:ident, $b:ident, $c:ident| $line:expr) => {
            #[doc = $doc] #[derive(Debug, Eq, PartialEq)] pub struct $ty<'headers, 'buf> {
                $(#[doc = $fdoc] pub $f: Option<$ft>,)*
                /// Slice of parsed headers referencing `buf`.
                pub headers: &'headers mut [Header<'buf>],
            }
            impl<'h, 'b> $ty<'h, 'b> {
                /// Creates a new message backed by `headers`.
                #[inline] pub fn new(headers: &'h mut [Header<'b>]) -> Self { Self { $($f: None,)* headers } }
                #[cold] #[inline(never)] fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                    $(self.$f = None;)* let ($s, mut sink) = (self, SliceSink(dst.0, dst.1));
                    DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None)))
                }
                #[inline(always)] fn parse_core(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                    if $fb.len() <= simd::MAX_TOTAL {
                        let mut $fh = <$Head>::default();
                        // SAFETY: `dst` points to `dst.1` writable `Header<'b>` slots (valid as `MaybeUninit<Header<'b>>`).
                        let out = unsafe { core::slice::from_raw_parts_mut(dst.0.cast::<MaybeUninit<Header<'b>>>(), dst.1) };
                        // SAFETY: `$disp` validates ASCII syntax and initializes `$fh.count <= dst.1` headers directly into `out`.
                        match unsafe { ($disp)($fb, &mut $fh, out) } {
                            Ok(pos) => { let $fs = self; $fast; return Ok(Status::Complete((pos, $fh.count))); }
                            Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); }
                            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
                        }
                    }
                    self.parse_core_slow($fb, $fc, dst)
                }
                #[inline] fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> {
                    let (p, l) = (self.headers.as_mut_ptr(), self.headers.len());
                    match self.parse_core(buf, cfg, (p, l))? {
                        // SAFETY: `c <= l == o.len()`.
                        Status::Complete((pos, c)) => { let o = core::mem::take(&mut self.headers); self.headers = unsafe { o.get_unchecked_mut(..c) }; Ok(Status::Complete(pos)) }
                        Status::Partial => Ok(Status::Partial),
                    }
                }
                #[inline] fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
                    let (p, l) = (h.as_mut_ptr() as *mut Header<'b>, h.len());
                    match self.parse_core(buf, cfg, (p, l))? {
                        // SAFETY: `c <= l` elements starting at `p` were initialized by `parse_core`.
                        Status::Complete((pos, c)) => { self.headers = unsafe { &mut *core::ptr::slice_from_raw_parts_mut(p, c) }; Ok(Status::Complete(pos)) }
                        Status::Partial => Ok(Status::Partial),
                    }
                }
                /// Parses an HTTP/1.x message from `buf` using default strict rules.
                #[inline] pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> { self.parse_cfg(buf, &span::SpanConfig::new()) }
                /// Parses an HTTP/1.x message into uninitialized header storage using default strict rules.
                #[inline] pub fn parse_with_uninit_headers(&mut self, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { self.parse_uninit_cfg(buf, &span::SpanConfig::new(), h) }
            }
        };
    }
    def_strict_msg!(
        "Parsed HTTP/1.x request referencing slices of the input buffer.", Request, span::RequestHead, simd::dispatch_parse_out::<simd::CompatOut>,
        ("Parsed HTTP request method (e.g. `\"GET\"`).", method: &'buf str, "Parsed HTTP request target/path.", path: &'buf str, "HTTP/1.x minor version (`0` or `1`).", version: u8), false,
        // SAFETY: `h.method` and `h.path` passed ASCII token/printable validation in `$disp`.
        |r, b, _c, h| { (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(h.method.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(h.path.as_slice(b)) }), Some(h.version)); },
        // SAFETY: `ms` passed ASCII `TOKEN_MAP` validation and `ps` passed `str::from_utf8` validation in `scalar_req_line`.
        |r, b, c| scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| { (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(ms.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(ps.as_slice(b)) }), Some(v)); p })
    );
    def_strict_msg!(
        "Parsed HTTP/1.x response referencing slices of the input buffer.", Response, span::ResponseHead, simd::dispatch_parse_response_out::<simd::CompatOut>,
        ("HTTP/1.x minor version (`0` or `1`).", version: u8, "Three-digit HTTP status code (e.g. `200`).", code: u16, "ASCII reason phrase (empty if non-ASCII).", reason: &'buf str), true,
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        |r, b, c, h| { let mut sl = h.reason.as_slice(b); if c.allow_multiple_spaces_in_response_status_delimiters { while let Some(rest) = sl.strip_prefix(b" ") { sl = rest; } } (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" })); },
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        |r, b, c| scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| { let sl = rs.as_slice(b); (r.version, r.code, r.reason) = (Some(v), Some(co), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" })); p })
    );
    /// A single parsed HTTP header name and raw value slice.
    #[derive(Copy, Clone, Eq, PartialEq)]
    pub struct Header<'a> {
        /// Validated ASCII header field name.
        pub name: &'a str,
        /// Trimmed raw header field value bytes.
        pub value: &'a [u8],
    }
    impl fmt::Debug for Header<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut ds = f.debug_struct("Header"); ds.field("name", &self.name);
            match str::from_utf8(self.value) { Ok(v) => ds.field("value", &v), Err(_) => ds.field("value", &self.value) }; ds.finish()
        }
    }
    /// Empty sentinel header for initializing fixed-size header arrays.
    pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
    #[cold] #[inline(never)] fn parse_headers_slow<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        let mut sink = SliceSink(dst.as_mut_ptr(), dst.len());
        match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? { Status::Complete((pos, count)) => Ok(Status::Complete((pos, &dst[..count]))), Status::Partial => Ok(Status::Partial) }
    }
    /// Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration.
    #[inline] pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        if src.len() <= simd::MAX_TOTAL {
            // SAFETY: `dst` is uniquely borrowed and `Header<'b>` is `Copy`, so viewing as `MaybeUninit<Header<'b>>` for overwrites is sound.
            let out = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<MaybeUninit<Header<'b>>>(), dst.len()) };
            // SAFETY: `dispatch_parse_headers_out` validates ASCII header names and writes `count <= dst.len()` headers directly into `out`.
            match unsafe { simd::dispatch_parse_headers_out::<simd::CompatOut>(src, out) } {
                Ok((pos, count)) => return Ok(Status::Complete((pos, &dst[..count]))),
                Err(span::Error::Incomplete) => return Ok(Status::Partial),
                Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
            }
        }
        parse_headers_slow(src, dst)
    }
    #[doc(hidden)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum ChunkExtError { Incomplete, MalformedSize, MalformedExt }
    #[doc(hidden)] #[inline(never)] pub fn validate_chunk_ext(s: &[u8], mut i: usize, max_ext: Option<usize>) -> result::Result<usize, ChunkExtError> {
        use ChunkExtError as E;
        let total = s.len(); ensure!(i < total, E::Incomplete);
        if matches!(s[i], b'\r' | b'\n') { return Ok(i); }
        if matches!(s[i], b' ' | b'\t') { let end = max_ext.map_or(total, |m| total.min(i.saturating_add(m))); while i < end && matches!(s[i], b' ' | b'\t') { i += 1; } ensure!(i < total, E::Incomplete); }
        ensure!(s[i] == b';', E::MalformedSize);
        let lim = max_ext.map_or(total, |m| total.min((i + 1).saturating_add(m)));
        let nb = |p| if p < lim { Ok(s[p]) } else if p >= total { Err(E::Incomplete) } else { Err(E::MalformedExt) };
        let scan = |p: &mut usize, pred: fn(u8) -> bool| -> result::Result<bool, E> { let st = *p; while *p < lim && pred(s[*p]) { *p += 1; } ensure!(!(*p >= lim && *p < total && pred(s[*p])), E::MalformedExt); Ok(*p > st) };
        let (bws, tok) = (|p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t')), |p: &mut usize| { if scan(p, |c| TOKEN_MAP[c as usize])? { return Ok(()); } nb(*p)?; Err(E::MalformedExt) });
        let mut pos = i;
        loop {
            pos += 1; bws(&mut pos)?; tok(&mut pos)?;
            let mut had = bws(&mut pos)?;
            let b = if pos < total && matches!(s[pos], b'\r' | b'\n') { s[pos] } else { nb(pos)? };
            if b == b'=' {
                pos += 1; bws(&mut pos)?;
                if nb(pos)? == b'"' {
                    pos += 1;
                    loop {
                        let q = nb(pos)?; pos += 1; if q == b'"' { break; }
                        let c = if q == b'\\' { let e = nb(pos)?; pos += 1; e } else { q };
                        ensure!(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80, E::MalformedExt);
                    }
                } else { tok(&mut pos)?; }
                had = bws(&mut pos)?;
            }
            match *s.get(pos).ok_or(E::Incomplete)? { b';' if pos < lim => continue, b'\r' | b'\n' if !had => return Ok(pos), _ => return Err(E::MalformedExt) }
        }
    }
    /// Parses a chunked transfer-coding size line (`hex[;ext]\r\n`), returning `(consumed, size)`.
    pub fn parse_chunk_size(buf: &[u8]) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
        let (len, mut pos, mut size) = (buf.len(), 0usize, 0u64);
        let lim = len.min(16);
        while pos < lim {
            let d = HEX_LUT[buf[pos] as usize];
            if d == 0xFF { break; }
            size = (size << 4) | (d as u64);
            pos += 1;
        }
        if pos >= len { return Ok(Status::Partial); }
        ensure!(pos != 0 && !(pos == 16 && HEX_LUT[buf[pos] as usize] != 0xFF), InvalidChunkSize);
        if pos + 1 < len && buf[pos] == b'\r' && buf[pos + 1] == b'\n' { return Ok(Status::Complete((pos + 2, size))); }
        if buf[pos] != b'\r' { pos = match validate_chunk_ext(buf, pos, None) { Ok(p) if buf[p] == b'\r' => p, Err(ChunkExtError::Incomplete) => return Ok(Status::Partial), _ => return Err(InvalidChunkSize) }; }
        match buf.get(pos + 1) { None => Ok(Status::Partial), Some(b'\n') => Ok(Status::Complete((pos + 2, size))), Some(_) => Err(InvalidChunkSize) }
    }
}

/// Zero-allocation `no_std` RFC 9110 §14 HTTP `Range`, `Content-Range`, and `If-Range` parsers and formatters.
///
/// ```
/// use marbhttp_header::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};
/// let (mut specs, mut out) = ([ByteRangeSpec::From(0); 4], [ResolvedByteRange { start: 0, end: 0 }; 4]);
/// let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs).unwrap();
/// assert_eq!((resolve_byte_ranges(&specs[..n], 100, &mut out).unwrap(), out[0], out[1]), (2, ResolvedByteRange { start: 0, end: 9 }, ResolvedByteRange { start: 95, end: 99 }));
/// ```
pub mod range {
    use core::fmt;
    use marbhttp_header_secure::trim_ows;

    def_items! {
        /// Parsed RFC 9110 byte-range-spec (`start-end`, `start-`, or `-suffix`).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum ByteRangeSpec {
            /// Closed inclusive range `start-end`.
            FromTo(u64, u64),
            /// Open-ended range `start-`.
            From(u64),
            /// Suffix-length range `-suffix`.
            Suffix(u64),
        }
        /// Inclusive `[start, end]` byte range resolved against an entity length.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct ResolvedByteRange {
            /// Inclusive start byte offset.
            pub start: u64,
            /// Inclusive end byte offset.
            pub end: u64,
        }
        impl ResolvedByteRange {
            /// Number of bytes covered by this inclusive range (saturating at `u64::MAX`, `0` if `end < start`).
            #[inline] pub const fn len(self) -> u64 { if self.end < self.start { 0 } else { (self.end - self.start).saturating_add(1) } }
            /// Returns `true` only if `end < start` (always `false` for valid resolved ranges).
            #[inline] pub const fn is_empty(self) -> bool { self.end < self.start }
            /// Builds a `206 Partial Content` [`ContentRange`] header value for this resolved byte range.
            #[inline] pub const fn content_range(self, complete_len: Option<u64>) -> ContentRange { ContentRange::bytes(self, complete_len) }
        }
        /// RFC 9110 §14.4 `Content-Range` header value for `206 Partial Content` or `416 Range Not Satisfiable`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum ContentRange {
            /// Satisfied byte range: `bytes <start>-<end>/<complete_len|*>` (`206 Partial Content`).
            Bytes {
                /// Inclusive start byte offset.
                start: u64,
                /// Inclusive end byte offset.
                end: u64,
                /// Complete representation length, or `None` for `*`.
                complete_len: Option<u64>,
            },
            /// Unsatisfied range: `bytes */<complete_len>` (`416 Range Not Satisfiable`).
            Unsatisfied {
                /// Complete representation length.
                complete_len: u64,
            },
        }
        /// Parsed RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum IfRange<'a> {
            /// Strong entity-tag (`"..."`).
            EntityTag(&'a [u8]),
            /// Raw HTTP-date value (e.g. `Wed, 21 Oct 2015 07:28:00 GMT`).
            HttpDate(&'a [u8]),
        }
        const DEC_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
        #[inline(always)] fn write_u64_dec(mut v: u64, dst: &mut [u8]) -> Option<usize> {
            let (mut tmp, mut k) = (core::mem::MaybeUninit::<[u8; 20]>::uninit(), 20usize);
            let tp = tmp.as_mut_ptr().cast::<u8>();
            while v >= 100 {
                let r = ((v % 100) as usize) * 2;
                v /= 100;
                k -= 2;
                // SAFETY: `k` starts at 20 and decrements by 2 at most 9 times (`k >= 2`), so `k..k + 2` is in bounds of `tmp`.
                unsafe { tp.add(k).write(DEC_PAIRS[r]); tp.add(k + 1).write(DEC_PAIRS[r + 1]); }
            }
            if v >= 10 {
                let r = (v as usize) * 2;
                k -= 2;
                // SAFETY: `k >= 0` and `k + 1 < 20`.
                unsafe { tp.add(k).write(DEC_PAIRS[r]); tp.add(k + 1).write(DEC_PAIRS[r + 1]); }
            } else {
                k -= 1;
                // SAFETY: `k < 20`.
                unsafe { tp.add(k).write(b'0' + v as u8); }
            }
            let n = 20 - k;
            if dst.len() < n { return None; }
            // SAFETY: `tmp[k..20]` was fully initialized above and `dst.len() >= n`.
            unsafe { core::ptr::copy_nonoverlapping(tp.add(k), dst.as_mut_ptr(), n); }
            Some(n)
        }
        #[inline(always)] fn write_bytes(src: &[u8], dst: &mut [u8]) -> Option<usize> {
            if dst.len() < src.len() { return None; }
            dst[..src.len()].copy_from_slice(src);
            Some(src.len())
        }
        impl ContentRange {
            /// Creates a `206 Partial Content` `Content-Range` from `range` and optional `complete_len`.
            #[inline] pub const fn bytes(range: ResolvedByteRange, complete_len: Option<u64>) -> Self { Self::Bytes { start: range.start, end: range.end, complete_len } }
            /// Creates a `416 Range Not Satisfiable` `Content-Range` (`bytes */<complete_len>`).
            #[inline] pub const fn unsatisfied(complete_len: u64) -> Self { Self::Unsatisfied { complete_len } }
            /// Parses an RFC 9110 §14.4 `Content-Range` header value.
            #[inline] pub fn parse(input: &[u8]) -> Result<Self, RangeError> { parse_content_range(input) }
            /// Formats this `Content-Range` value into `buf` without allocation, returning `None` if `buf` is too small.
            #[inline] pub fn format_into<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
                let mut n = write_bytes(b"bytes ", buf)?;
                match *self {
                    Self::Bytes { start, end, complete_len } => {
                        n += write_u64_dec(start, &mut buf[n..])?;
                        n += write_bytes(b"-", &mut buf[n..])?;
                        n += write_u64_dec(end, &mut buf[n..])?;
                        n += write_bytes(b"/", &mut buf[n..])?;
                        if let Some(len) = complete_len { n += write_u64_dec(len, &mut buf[n..])?; } else { n += write_bytes(b"*", &mut buf[n..])?; }
                    }
                    Self::Unsatisfied { complete_len } => {
                        n += write_bytes(b"*/", &mut buf[n..])?;
                        n += write_u64_dec(complete_len, &mut buf[n..])?;
                    }
                }
                // SAFETY: only ASCII bytes (`"bytes "`, digits, `-`, `/`, `*`) were written to `buf[..n]`.
                Some(unsafe { core::str::from_utf8_unchecked(&buf[..n]) })
            }
        }
        impl fmt::Display for ContentRange {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self {
                    Self::Bytes { start, end, complete_len: Some(len) } => write!(f, "bytes {start}-{end}/{len}"),
                    Self::Bytes { start, end, complete_len: None } => write!(f, "bytes {start}-{end}/*"),
                    Self::Unsatisfied { complete_len } => write!(f, "bytes */{complete_len}"),
                }
            }
        }
        /// Formats a `206 Partial Content` `Content-Range` header value into `buf` without allocation.
        #[inline] pub fn format_content_range(range: ResolvedByteRange, complete_len: Option<u64>, buf: &mut [u8]) -> Option<&str> {
            ContentRange::bytes(range, complete_len).format_into(buf)
        }
        /// Formats a `416 Range Not Satisfiable` `Content-Range` header value (`bytes */<complete_len>`) into `buf`.
        #[inline] pub fn format_unsatisfied_content_range(complete_len: u64, buf: &mut [u8]) -> Option<&str> {
            ContentRange::unsatisfied(complete_len).format_into(buf)
        }
        impl ByteRangeSpec {
            /// Resolves this range spec against `entity_len`, returning `None` if unsatisfiable or inverted.
            #[inline] pub const fn resolve(self, entity_len: u64) -> Option<ResolvedByteRange> {
                if entity_len == 0 { return None; }
                let last = entity_len - 1;
                let (start, end) = match self {
                    Self::FromTo(s, e) if s <= e && s < entity_len => (s, if e < last { e } else { last }),
                    Self::From(s) if s < entity_len => (s, last),
                    Self::Suffix(n) if n > 0 => (entity_len.saturating_sub(n), last),
                    _ => return None,
                };
                Some(ResolvedByteRange { start, end })
            }
        }
        #[inline(always)] fn skip_ows(b: &[u8], mut i: usize) -> usize { while i < b.len() && matches!(b[i], b' ' | b'\t') { i += 1; } i }
        #[cold] #[inline(never)] fn parse_digits_overflow(b: &[u8], mut i: usize, mut val: u64) -> Result<(u64, usize), RangeError> {
            let len = b.len();
            while i < len {
                let d = b[i].wrapping_sub(b'0');
                if d > 9 { break; }
                val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
                i += 1;
            }
            Ok((val, i))
        }
        #[inline(always)] fn swar_digits_8(w: u64) -> Option<u64> {
            let d = w.wrapping_sub(0x3030_3030_3030_3030);
            if ((d | d.wrapping_add(0x0606_0606_0606_0606)) & 0xf0f0_f0f0_f0f0_f0f0) != 0 { return None; }
            let v = ((d & 0x0f00_0f00_0f00_0f00) >> 8) + ((d & 0x000f_000f_000f_000f) * 10);
            let v = ((v & 0x00ff_0000_00ff_0000) >> 16) + ((v & 0x0000_00ff_0000_00ff) * 100);
            Some(((v & 0x0000_ffff_0000_0000) >> 32) + ((v & 0x0000_0000_ffff_ffff) * 10_000))
        }
        #[inline(always)] fn parse_digits(b: &[u8], mut i: usize) -> Result<(u64, usize), RangeError> {
            let (len, ptr) = (b.len(), b.as_ptr());
            if i >= len { return Err(RangeError::InvalidSyntax); }
            // SAFETY: `i < len`.
            let d0 = unsafe { *ptr.add(i) }.wrapping_sub(b'0');
            if d0 > 9 { return Err(RangeError::InvalidSyntax); }
            let mut val = d0 as u64;
            i += 1;
            if i + 3 <= len {
                // SAFETY: `i + 3 <= len`, so `i..i + 3` are in bounds.
                let (d1, d2, d3) = unsafe { ((*ptr.add(i)).wrapping_sub(b'0'), (*ptr.add(i + 1)).wrapping_sub(b'0'), (*ptr.add(i + 2)).wrapping_sub(b'0')) };
                if d1 > 9 { return Ok((val, i)); }
                val = val * 10 + d1 as u64;
                if d2 > 9 { return Ok((val, i + 1)); }
                val = val * 10 + d2 as u64;
                if d3 > 9 { return Ok((val, i + 2)); }
                val = val * 10 + d3 as u64;
                i += 3;
            } else {
                while i < len {
                    // SAFETY: `i < len`.
                    let d = unsafe { *ptr.add(i) }.wrapping_sub(b'0');
                    if d > 9 { return Ok((val, i)); }
                    val = val * 10 + d as u64;
                    i += 1;
                }
                return Ok((val, i));
            }
            let fast_end = len.min(i + 15);
            if i + 8 <= fast_end {
                // SAFETY: `i + 8 <= fast_end <= len`.
                let w0 = unsafe { core::ptr::read_unaligned(ptr.add(i) as *const u64) }.to_le();
                if let Some(c0) = swar_digits_8(w0) {
                    val = val * 100_000_000 + c0;
                    i += 8;
                }
            }
            while i < fast_end {
                // SAFETY: `i < fast_end <= len`.
                let d = unsafe { *ptr.add(i) }.wrapping_sub(b'0');
                if d > 9 { break; }
                val = val * 10 + d as u64;
                i += 1;
            }
            // SAFETY: `i < len` is checked before dereferencing `ptr.add(i)`.
            if i == fast_end && i < len && unsafe { *ptr.add(i) }.is_ascii_digit() { return parse_digits_overflow(b, i, val); }
            Ok((val, i))
        }
        #[inline(always)] fn is_bytes_unit(p: &[u8]) -> bool {
            (u32::from_le_bytes(p[..4].try_into().unwrap()) | 0x2020_2020) == u32::from_le_bytes(*b"byte") && (p[4] | 0x20) == b's'
        }
        #[inline(always)] fn parse_prefix(input: &[u8]) -> Result<usize, RangeError> {
            let i = skip_ows(input, 0);
            let Some(p) = input.get(i..i + 6) else { return Err(RangeError::InvalidUnit); };
            ensure!(is_bytes_unit(p) && p[5] == b'=', RangeError::InvalidUnit);
            let i = skip_ows(input, i + 6);
            ensure!(i < input.len(), RangeError::Empty);
            Ok(i)
        }
        #[inline(always)] fn parse_one_at(b: &[u8], mut i: usize) -> Result<(ByteRangeSpec, Option<usize>), RangeError> {
            let len = b.len();
            ensure!(i < len, RangeError::InvalidSyntax);
            let spec = if b[i] == b'-' {
                let (suf, ni) = parse_digits(b, i + 1)?;
                i = ni;
                ByteRangeSpec::Suffix(suf)
            } else {
                let (start, ni) = parse_digits(b, i)?;
                i = ni;
                ensure!(i < len && b[i] == b'-', RangeError::InvalidSyntax);
                i += 1;
                if i < len && b[i].is_ascii_digit() {
                    let (end, ni) = parse_digits(b, i)?;
                    i = ni;
                    ensure!(start <= end, RangeError::InvalidBounds);
                    ByteRangeSpec::FromTo(start, end)
                } else { ByteRangeSpec::From(start) }
            };
            i = skip_ows(b, i);
            if i == len { Ok((spec, None)) } else { ensure!(b[i] == b',', RangeError::InvalidSyntax); Ok((spec, Some(skip_ows(b, i + 1)))) }
        }
        /// Streaming iterator over byte range specs in a `Range` header value.
        #[derive(Clone, Debug)] pub struct ByteRangeIter<'a> { rest: &'a [u8], done: bool }
        impl ByteRangeIter<'_> {
            #[inline(always)] fn parse_one(&mut self) -> Result<ByteRangeSpec, RangeError> {
                let (spec, next) = parse_one_at(self.rest, 0)?;
                match next { None => { self.done = true; self.rest = b""; } Some(ni) => { self.rest = &self.rest[ni..]; } }
                Ok(spec)
            }
        }
        impl Iterator for ByteRangeIter<'_> {
            type Item = Result<ByteRangeSpec, RangeError>;
            #[inline(always)] fn next(&mut self) -> Option<Self::Item> { (!self.done).then(|| self.parse_one().inspect_err(|_| self.done = true)) }
        }
        impl core::iter::FusedIterator for ByteRangeIter<'_> {}
        /// Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs.
        #[inline(always)] pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
            let i = parse_prefix(input)?;
            Ok(ByteRangeIter { rest: &input[i..], done: false })
        }
        /// Parses a `Range` header value into `out`, returning the number of specs written.
        #[inline] pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
            let (mut i, mut count) = (parse_prefix(input)?, 0usize);
            loop {
                let (spec, next) = parse_one_at(input, i)?;
                ensure!(count < out.len(), RangeError::TooManyRanges);
                out[count] = spec;
                count += 1;
                match next { Some(ni) => i = ni, None => return Ok(count) }
            }
        }
        /// Parses an RFC 9110 §14.4 `Content-Range` header value (`bytes start-end/len|*` or `bytes */len`).
        #[inline] pub fn parse_content_range(input: &[u8]) -> Result<ContentRange, RangeError> {
            let b = trim_ows(input);
            let Some(p) = b.get(..6) else { return Err(RangeError::InvalidUnit); };
            ensure!(is_bytes_unit(p) && p[5] == b' ', RangeError::InvalidUnit);
            let r = &b[6..];
            ensure!(!r.is_empty(), RangeError::InvalidSyntax);
            if r.starts_with(b"*/") {
                let (complete_len, ni) = parse_digits(r, 2)?;
                ensure!(ni == r.len(), RangeError::InvalidSyntax);
                return Ok(ContentRange::Unsatisfied { complete_len });
            }
            let (start, i) = parse_digits(r, 0)?;
            ensure!(r.get(i) == Some(&b'-'), RangeError::InvalidSyntax);
            let (end, i) = parse_digits(r, i + 1)?;
            ensure!(start <= end, RangeError::InvalidBounds);
            ensure!(r.get(i) == Some(&b'/'), RangeError::InvalidSyntax);
            let tail = &r[i + 1..];
            if tail == b"*" {
                return Ok(ContentRange::Bytes { start, end, complete_len: None });
            }
            let (len, ni) = parse_digits(tail, 0)?;
            ensure!(ni == tail.len(), RangeError::InvalidSyntax);
            ensure!(end < len, RangeError::InvalidBounds);
            Ok(ContentRange::Bytes { start, end, complete_len: Some(len) })
        }
        /// Parses an RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date).
        #[inline] pub fn parse_if_range(input: &[u8]) -> Result<IfRange<'_>, RangeError> {
            let b = trim_ows(input);
            ensure!(!b.is_empty(), RangeError::Empty);
            if b[0] == b'"' {
                let et = crate::cond::parse_etag(b).map_err(|_| RangeError::InvalidSyntax)?;
                ensure!(!et.weak, RangeError::InvalidSyntax);
                return Ok(IfRange::EntityTag(b));
            }
            crate::cond::parse_http_date(b).map_err(|_| RangeError::InvalidSyntax)?;
            Ok(IfRange::HttpDate(b))
        }
        /// Resolves parsed `specs` against `entity_len` into `out`, returning the satisfiable count.
        #[inline] pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
            let mut n = 0;
            for &spec in specs { if let Some(r) = spec.resolve(entity_len) { ensure!(n < out.len(), RangeError::TooManyRanges); out[n] = r; n += 1; } }
            Ok(n)
        }
        #[inline(always)] fn sort_ranges(s: &mut [ResolvedByteRange]) {
            if s.windows(2).all(|w| (w[0].start, w[0].end) <= (w[1].start, w[1].end)) { return; }
            if s.len() <= 16 {
                for i in 1..s.len() {
                    let key = s[i];
                    let mut j = i;
                    while j > 0 && (s[j - 1].start, s[j - 1].end) > (key.start, key.end) { s[j] = s[j - 1]; j -= 1; }
                    s[j] = key;
                }
            } else {
                s.sort_unstable_by_key(|r| (r.start, r.end));
            }
        }
        /// Sorts and coalesces overlapping or adjacent resolved byte ranges in place (dropping empty/inverted ranges).
        pub fn coalesce_byte_ranges(ranges: &mut [ResolvedByteRange]) -> usize {
            let mut valid = 0usize;
            for i in 0..ranges.len() { if !ranges[i].is_empty() { ranges[valid] = ranges[i]; valid += 1; } }
            if valid <= 1 { return valid; }
            sort_ranges(&mut ranges[..valid]);
            let mut w = 0usize;
            for i in 1..valid {
                let r = ranges[i];
                if r.start <= ranges[w].end.saturating_add(1) { ranges[w].end = ranges[w].end.max(r.end); } else { w += 1; ranges[w] = r; }
            }
            w + 1
        }
        /// Resolves and coalesces `specs` against `entity_len` into `out`, rejecting when overlapping ranges exceed `max_overlaps`.
        pub fn resolve_byte_ranges_coalesced(specs: &[ByteRangeSpec], entity_len: u64, max_overlaps: usize, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
            let n = resolve_byte_ranges(specs, entity_len, out)?;
            if n <= 1 { return Ok(n); }
            sort_ranges(&mut out[..n]);
            let (mut w, mut overlaps) = (0usize, 0usize);
            for i in 1..n {
                let r = out[i];
                if r.start <= out[w].end {
                    overlaps += 1;
                    ensure!(overlaps <= max_overlaps, RangeError::TooManyOverlaps);
                    out[w].end = out[w].end.max(r.end);
                } else if r.start == out[w].end.saturating_add(1) {
                    out[w].end = r.end;
                } else {
                    w += 1;
                    out[w] = r;
                }
            }
            Ok(w + 1)
        }
    }
    def_err_enum!(
        /// Errors returned when parsing or resolving an HTTP `Range`, `Content-Range`, or `If-Range` header.
        pub enum RangeError {
            InvalidUnit => "invalid range unit", InvalidSyntax => "invalid byte range syntax", Overflow => "byte range integer overflow",
            InvalidBounds => "byte range start exceeds end", Empty => "empty range set", TooManyRanges => "too many byte ranges",
            TooManyOverlaps => "too many overlapping byte ranges",
        }
    );
}
