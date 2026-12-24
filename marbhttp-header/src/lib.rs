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
pub mod lazy;
pub mod media;
mod simd;
pub mod span;
use marbhttp_header_secure::HEX_LUT;
pub(crate) use marbhttp_header_secure::TOKEN_MAP;
pub use marbhttp_header_secure::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};
use span::diagnostic::{scalar_headers, scalar_req_line, scalar_resp_line, DiagOutcome, HeaderSink};
pub use span::{is_connection_option, is_hop_by_hop_header};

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
    macro_rules! impl_req_target_methods {
        () => {
            /// Returns the typed HTTP [`Method`](crate::Method) if `self.method` is a standard HTTP method.
            #[inline] pub fn method_enum(&self, buf: &[u8]) -> Option<crate::Method> { self.method.get(buf).and_then(crate::Method::from_bytes) }
            /// Parses `self.path` into a zero-copy [`crate::uri::ParsedTarget`] using strict RFC 3986 rules.
            #[inline] pub fn parse_target(&self, buf: &[u8]) -> core::result::Result<crate::uri::ParsedTarget, marbhttp_header_secure::SecureError> { crate::uri::parse_target(buf, self.path) }
            /// Parses `self.path` into a zero-copy [`crate::uri::ParsedTarget`] with configurable browser-target leniency.
            #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> core::result::Result<crate::uri::ParsedTarget, marbhttp_header_secure::SecureError> { crate::uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
        };
    }
    pub(crate) use impl_req_target_methods;
    def_err_enum!(
        /// Syntax error returned by the compatibility HTTP/1.x parser APIs.
        pub enum Error {
            HeaderName => "invalid header name", HeaderValue => "invalid header value", NewLine => "invalid new line",
            Status => "invalid response status", Token => "invalid token", TooManyHeaders => "too many headers", Version => "invalid HTTP version",
        }
    );
    /// Standard RFC 9110 / RFC 5789 HTTP request method.
    #[non_exhaustive] #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub enum Method {
        /// `GET`
        Get,
        /// `HEAD`
        Head,
        /// `POST`
        Post,
        /// `PUT`
        Put,
        /// `DELETE`
        Delete,
        /// `CONNECT`
        Connect,
        /// `OPTIONS`
        Options,
        /// `TRACE`
        Trace,
        /// `PATCH`
        Patch,
    }
    impl Method {
        /// Parses a standard HTTP method token (case-sensitive per RFC 9110 §9.1).
        #[inline] pub const fn from_bytes(b: &[u8]) -> Option<Self> {
            match b {
                b"GET" => Some(Self::Get), b"HEAD" => Some(Self::Head), b"POST" => Some(Self::Post),
                b"PUT" => Some(Self::Put), b"DELETE" => Some(Self::Delete), b"CONNECT" => Some(Self::Connect),
                b"OPTIONS" => Some(Self::Options), b"TRACE" => Some(Self::Trace), b"PATCH" => Some(Self::Patch),
                _ => None,
            }
        }
        /// Returns the canonical uppercase method name as `&'static str`.
        #[inline] pub const fn as_str(self) -> &'static str {
            match self {
                Self::Get => "GET", Self::Head => "HEAD", Self::Post => "POST", Self::Put => "PUT",
                Self::Delete => "DELETE", Self::Connect => "CONNECT", Self::Options => "OPTIONS", Self::Trace => "TRACE", Self::Patch => "PATCH",
            }
        }
        /// Returns the canonical uppercase method name as `&'static [u8]`.
        #[inline] pub const fn as_bytes(self) -> &'static [u8] { self.as_str().as_bytes() }
        /// Returns `true` if the method is safe per RFC 9110 §9.2.1 (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
        #[inline] pub const fn is_safe(self) -> bool { matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace) }
        /// Returns `true` if the method is idempotent per RFC 9110 §9.2.2 (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`).
        #[inline] pub const fn is_idempotent(self) -> bool { matches!(self, Self::Get | Self::Head | Self::Put | Self::Delete | Self::Options | Self::Trace) }
    }
    impl fmt::Display for Method { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    /// Validated RFC 9110 HTTP status code (`100..=599`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct StatusCode(u16);
    impl StatusCode {
        /// `200 OK`
        pub const OK: Self = Self(200);
        /// `201 Created`
        pub const CREATED: Self = Self(201);
        /// `204 No Content`
        pub const NO_CONTENT: Self = Self(204);
        /// `206 Partial Content`
        pub const PARTIAL_CONTENT: Self = Self(206);
        /// `304 Not Modified`
        pub const NOT_MODIFIED: Self = Self(304);
        /// `400 Bad Request`
        pub const BAD_REQUEST: Self = Self(400);
        /// `401 Unauthorized`
        pub const UNAUTHORIZED: Self = Self(401);
        /// `403 Forbidden`
        pub const FORBIDDEN: Self = Self(403);
        /// `404 Not Found`
        pub const NOT_FOUND: Self = Self(404);
        /// `500 Internal Server Error`
        pub const INTERNAL_SERVER_ERROR: Self = Self(500);
        /// `502 Bad Gateway`
        pub const BAD_GATEWAY: Self = Self(502);
        /// `503 Service Unavailable`
        pub const SERVICE_UNAVAILABLE: Self = Self(503);
        /// Validates and constructs a [`StatusCode`] if `code` is in `100..=599`.
        #[inline] pub const fn from_u16(code: u16) -> Option<Self> { if code >= 100 && code <= 599 { Some(Self(code)) } else { None } }
        /// Returns the numeric status code (`100..=599`).
        #[inline] pub const fn as_u16(self) -> u16 { self.0 }
        /// Returns `true` for `1xx` informational status codes.
        #[inline] pub const fn is_informational(self) -> bool { self.0 < 200 }
        /// Returns `true` for `2xx` success status codes.
        #[inline] pub const fn is_success(self) -> bool { self.0 >= 200 && self.0 < 300 }
        /// Returns `true` for `3xx` redirection status codes.
        #[inline] pub const fn is_redirection(self) -> bool { self.0 >= 300 && self.0 < 400 }
        /// Returns `true` for `4xx` client error status codes.
        #[inline] pub const fn is_client_error(self) -> bool { self.0 >= 400 && self.0 < 500 }
        /// Returns `true` for `5xx` server error status codes.
        #[inline] pub const fn is_server_error(self) -> bool { self.0 >= 500 }
        /// Returns the canonical IANA/RFC 9110 reason phrase for common status codes.
        #[inline] pub const fn canonical_reason(self) -> Option<&'static str> {
            let r = marbhttp_header_secure::canonical_reason(self.0);
            if r.is_empty() { None } else { Some(r) }
        }
    }
    impl fmt::Display for StatusCode { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) } }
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
    struct SliceSink<'a, 'b>(&'a mut [MaybeUninit<Header<'b>>]);
    impl<'b> HeaderSink<'b> for SliceSink<'_, 'b> {
        fn cap(&self) -> usize { self.0.len() }
        fn push(&mut self, buf: &'b [u8], idx: usize, n: span::Span, v: span::Span) {
            self.0[idx].write(Header { name: simd::ascii_or_empty(n.as_slice(buf)), value: v.as_slice(buf) });
        }
        fn fold(&mut self, buf: &'b [u8], idx: usize, mut pos: usize, vend: usize) {
            // SAFETY: `idx < cnt <= self.0.len()` was previously initialized by `push`.
            let prev = &mut unsafe { self.0[idx].assume_init_mut() }.value;
            if prev.is_empty() { while pos < vend && matches!(buf[pos], b' ' | b'\t') { pos += 1; } *prev = &buf[pos..vend]; }
            else { let off = prev.as_ptr() as usize - buf.as_ptr() as usize; if vend > off { *prev = &buf[off..vend]; } }
        }
    }
    macro_rules! def_parser_config {
        ($($s:ident / $w:ident / $g:ident),* $(,)?) => {
            /// Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs.
            #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ParserConfig { $(pub(crate) $s: bool,)* }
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
                #[cold] #[inline(never)] fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: &mut [MaybeUninit<Header<'b>>]) -> Result<(usize, usize)> {
                    $(self.$f = None;)* let ($s, mut sink) = (self, SliceSink(dst));
                    DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None)))
                }
                #[inline(always)] fn parse_core(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, out: &mut [MaybeUninit<Header<'b>>]) -> Result<(usize, usize)> {
                    if $fb.len() <= simd::MAX_TOTAL {
                        let mut $fh = <$Head>::default();
                        match ($disp)($fb, &mut $fh, out) {
                            Ok(pos) => { let $fs = self; $fast; return Ok(Status::Complete((pos, $fh.count))); }
                            Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); }
                            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
                        }
                    }
                    self.parse_core_slow($fb, $fc, out)
                }
                #[inline(always)] fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> {
                    if buf.len() <= simd::MAX_TOTAL {
                        let mut $fh = <$Head>::default();
                        match ($disp)(buf, &mut $fh, simd::slice_as_uninit_mut(self.headers)) {
                            Ok(pos) => {
                                let ($fs, $fb, $fc) = (self, buf, cfg);
                                $fast;
                                let c = $fh.count;
                                let o = core::mem::take(&mut $fs.headers);
                                $fs.headers = &mut o[..c];
                                return Ok(Status::Complete(pos));
                            }
                            Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); }
                            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
                        }
                    }
                    let o = core::mem::take(&mut self.headers);
                    let res = self.parse_core_slow(buf, cfg, simd::slice_as_uninit_mut(o));
                    match res {
                        Ok(Status::Complete((pos, c))) => { self.headers = &mut o[..c]; Ok(Status::Complete(pos)) }
                        Ok(Status::Partial) => { self.headers = o; Ok(Status::Partial) }
                        Err(e) => { self.headers = o; Err(e) }
                    }
                }
                #[inline] fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
                    match self.parse_core(buf, cfg, h)? {
                        // SAFETY: `c <= h.len()` elements were initialized by `parse_core`.
                        Status::Complete((pos, c)) => { self.headers = unsafe { simd::assume_init_slice_mut(h, c) }; Ok(Status::Complete(pos)) }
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
        |r, b, _c, h| {
            // SAFETY: `$disp` validated `h.method` and `h.path` as in-bounds ASCII spans within `b`.
            (r.method, r.path, r.version) = (
                Some(unsafe { simd::ascii_str_unchecked(h.method.as_slice(b)) }),
                Some(unsafe { simd::ascii_str_unchecked(h.path.as_slice(b)) }),
                Some(h.version),
            );
        },
        |r, b, c| scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| { (r.method, r.path, r.version) = (Some(simd::ascii_or_empty(ms.as_slice(b))), Some(str::from_utf8(ps.as_slice(b)).unwrap_or("")), Some(v)); p })
    );
    def_strict_msg!(
        "Parsed HTTP/1.x response referencing slices of the input buffer.", Response, span::ResponseHead, simd::dispatch_parse_response_out::<simd::CompatOut>,
        ("HTTP/1.x minor version (`0` or `1`).", version: u8, "Three-digit HTTP status code (e.g. `200`).", code: u16, "ASCII reason phrase (empty if non-ASCII).", reason: &'buf str), true,
        |r, b, c, h| { let mut sl = h.reason.as_slice(b); if c.allow_multiple_spaces_in_response_status_delimiters { while let Some(rest) = sl.strip_prefix(b" ") { sl = rest; } } (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(simd::ascii_or_empty(sl))); },
        |r, b, c| scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| { (r.version, r.code, r.reason) = (Some(v), Some(co), Some(simd::ascii_or_empty(rs.as_slice(b)))); p })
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
        let mut sink = SliceSink(simd::slice_as_uninit_mut(dst));
        match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? { Status::Complete((pos, count)) => Ok(Status::Complete((pos, &dst[..count]))), Status::Partial => Ok(Status::Partial) }
    }
    /// Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration.
    #[inline] pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        if src.len() <= simd::MAX_TOTAL {
            match simd::dispatch_parse_headers_out::<simd::CompatOut>(src, simd::slice_as_uninit_mut(dst)) {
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
    #[inline(always)] fn parse_chunk_size_inner(buf: &[u8], max_ext: Option<usize>) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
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
        if buf[pos] != b'\r' { pos = match validate_chunk_ext(buf, pos, max_ext) { Ok(p) if buf[p] == b'\r' => p, Err(ChunkExtError::Incomplete) => return Ok(Status::Partial), _ => return Err(InvalidChunkSize) }; }
        match buf.get(pos + 1) { None => Ok(Status::Partial), Some(b'\n') => Ok(Status::Complete((pos + 2, size))), Some(_) => Err(InvalidChunkSize) }
    }
    /// Parses a chunked transfer-coding size line (`hex[;ext]\r\n`), returning `(consumed, size)`.
    ///
    /// Chunk extension length is unbounded (limited only by `buf.len()`) for `httparse` / RFC 9112
    /// compatibility. For untrusted input, prefer [`parse_chunk_size_with_max_ext`] to bound
    /// extension scanning and prevent unbounded line buffering.
    pub fn parse_chunk_size(buf: &[u8]) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> { parse_chunk_size_inner(buf, None) }
    /// Parses a chunked transfer-coding size line (`hex[;ext]\r\n`), capping chunk extensions to `max_ext` bytes.
    ///
    /// Returns `Err(InvalidChunkSize)` as soon as leading BWS before `;` or the chunk-extension
    /// payload after `;` exceeds `max_ext` bytes (even if the line is not yet terminated by `\r\n`).
    pub fn parse_chunk_size_with_max_ext(buf: &[u8], max_ext: usize) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> { parse_chunk_size_inner(buf, Some(max_ext)) }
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
        pub(crate) const DEC_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
        #[inline(always)] fn write_u64_dec(mut v: u64, dst: &mut [u8]) -> Option<usize> {
            let (mut tmp, mut k) = ([0u8; 20], 20usize);
            while v >= 100 {
                let r = ((v % 100) as usize) * 2;
                v /= 100;
                k -= 2;
                tmp[k] = DEC_PAIRS[r];
                tmp[k + 1] = DEC_PAIRS[r + 1];
            }
            if v >= 10 {
                let r = (v as usize) * 2;
                k -= 2;
                tmp[k] = DEC_PAIRS[r];
                tmp[k + 1] = DEC_PAIRS[r + 1];
            } else {
                k -= 1;
                tmp[k] = b'0' + v as u8;
            }
            let n = 20 - k;
            if dst.len() < n { return None; }
            dst[..n].copy_from_slice(&tmp[k..]);
            Some(n)
        }
        #[inline(always)] fn write_bytes(src: &[u8], dst: &mut [u8]) -> Option<usize> {
            (dst.len() >= src.len()).then(|| { dst[..src.len()].copy_from_slice(src); src.len() })
        }
        impl ContentRange {
            /// Creates a `206 Partial Content` `Content-Range` from `range` and optional `complete_len`.
            #[inline] pub const fn bytes(range: ResolvedByteRange, complete_len: Option<u64>) -> Self { Self::Bytes { start: range.start, end: range.end, complete_len } }
            /// Creates a `416 Range Not Satisfiable` `Content-Range` (`bytes */<complete_len>`).
            #[inline] pub const fn unsatisfied(complete_len: u64) -> Self { Self::Unsatisfied { complete_len } }
            /// Parses an RFC 9110 §14.4 `Content-Range` header value.
            #[inline] pub fn parse(input: &[u8]) -> Result<Self, RangeError> { parse_content_range(input) }
            #[inline(always)] const fn is_valid(self) -> bool {
                match self {
                    Self::Bytes { start, end, complete_len: Some(len) } => start <= end && end < len,
                    Self::Bytes { start, end, complete_len: None } => start <= end,
                    Self::Unsatisfied { .. } => true,
                }
            }
            /// Formats this `Content-Range` value into `buf` without allocation, returning `None` if `self` has invalid bounds or `buf` is too small.
            #[inline] pub fn format_into<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
                if !self.is_valid() { return None; }
                let mut n = write_bytes(b"bytes ", buf)?;
                match *self {
                    Self::Bytes { start, end, complete_len } => {
                        n += write_u64_dec(start, &mut buf[n..])?; n += write_bytes(b"-", &mut buf[n..])?;
                        n += write_u64_dec(end, &mut buf[n..])?; n += write_bytes(b"/", &mut buf[n..])?;
                        n += if let Some(len) = complete_len { write_u64_dec(len, &mut buf[n..])? } else { write_bytes(b"*", &mut buf[n..])? };
                    }
                    Self::Unsatisfied { complete_len } => { n += write_bytes(b"*/", &mut buf[n..])?; n += write_u64_dec(complete_len, &mut buf[n..])?; }
                }
                core::str::from_utf8(&buf[..n]).ok()
            }
        }
        impl fmt::Display for ContentRange {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                if !self.is_valid() { return Err(fmt::Error); }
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
        #[cold] #[inline(never)] fn skip_ows_slow(b: &[u8], mut i: usize) -> usize { while i < b.len() && matches!(b[i], b' ' | b'\t') { i += 1; } i }
        #[inline(always)] fn skip_ows(b: &[u8], i: usize) -> usize { if i < b.len() && matches!(b[i], b' ' | b'\t') { skip_ows_slow(b, i + 1) } else { i } }
        #[cold] #[inline(never)] fn parse_digits_slow(b: &[u8], mut i: usize, mut val: u64, need_one: bool) -> Result<(u64, usize), RangeError> {
            let start = i;
            while i < b.len() {
                let d = b[i].wrapping_sub(b'0');
                if d > 9 { break; }
                val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
                i += 1;
            }
            ensure!(!need_one || i > start, RangeError::InvalidSyntax);
            Ok((val, i))
        }
        #[inline(always)] pub(crate) fn swar_dec4_le(d: u32) -> u64 {
            let t = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff;
            (t.wrapping_mul(0x0064_0001) >> 16) as u64
        }
        #[inline(always)] fn swar_dec8_le(d: u64) -> u64 {
            let t1 = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff_00ff_00ff;
            let t2 = (t1.wrapping_mul(0x0064_0001) >> 16) & 0x0000_ffff_0000_ffff;
            t2.wrapping_mul(0x0000_2710_0000_0001) >> 32
        }
        #[inline(always)] fn parse_u8_leaf(b: &[u8], i: &mut usize) -> Option<u64> {
            let (p, len) = (*i, b.len());
            if p + 8 <= len {
                let d = crate::simd::read_le_u64(b, p).wrapping_sub(0x3030_3030_3030_3030);
                let n = (((d | d.wrapping_add(0x0606_0606_0606_0606)) & 0xf0f0_f0f0_f0f0_f0f0).trailing_zeros() >> 3) as usize;
                if n == 0 { return None; }
                *i = p + n;
                return Some(swar_dec8_le(d << ((8 - n) << 3)));
            }
            if p + 4 <= len {
                let d = crate::simd::read_le_u32(b, p).wrapping_sub(0x3030_3030);
                let n = (((d | d.wrapping_add(0x0606_0606)) & 0xf0f0_f0f0).trailing_zeros() >> 3) as usize;
                if n == 0 { return None; }
                *i = p + n;
                return Some(swar_dec4_le(d << ((4 - n) << 3)));
            }
            if p < len {
                let d0 = b[p].wrapping_sub(b'0');
                if d0 > 9 { return None; }
                let (mut v, mut q) = (d0 as u64, p + 1);
                if q < len {
                    let d1 = b[q].wrapping_sub(b'0');
                    if d1 <= 9 {
                        v = v * 10 + d1 as u64;
                        q += 1;
                        if q < len {
                            let d2 = b[q].wrapping_sub(b'0');
                            if d2 <= 9 { v = v * 10 + d2 as u64; q += 1; }
                        }
                    }
                }
                *i = q;
                return Some(v);
            }
            None
        }
        #[inline(always)] fn parse_digits_fast(b: &[u8], i: &mut usize) -> Result<u64, RangeError> {
            let p = *i;
            if let Some(val) = parse_u8_leaf(b, i) {
                let np = *i;
                if (np - p == 8 || np - p == 4) && np < b.len() && b[np].is_ascii_digit() {
                    let (v, ep) = parse_digits_slow(b, np, val, false)?;
                    *i = ep;
                    return Ok(v);
                }
                return Ok(val);
            }
            let (v, ep) = parse_digits_slow(b, p, 0, true)?;
            *i = ep;
            Ok(v)
        }
        #[inline(always)] fn parse_digits(b: &[u8], mut i: usize) -> Result<(u64, usize), RangeError> { let v = parse_digits_fast(b, &mut i)?; Ok((v, i)) }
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
        #[inline] fn parse_one_at(b: &[u8], mut i: usize) -> Result<(ByteRangeSpec, Option<usize>), RangeError> {
            let len = b.len();
            ensure!(i < len, RangeError::InvalidSyntax);
            let spec = if b[i] == b'-' {
                i += 1;
                ByteRangeSpec::Suffix(parse_digits_fast(b, &mut i)?)
            } else {
                let start = parse_digits_fast(b, &mut i)?;
                ensure!(i < len && b[i] == b'-', RangeError::InvalidSyntax);
                i += 1;
                if i < len && b[i].is_ascii_digit() {
                    let end = parse_digits_fast(b, &mut i)?;
                    ensure!(start <= end, RangeError::InvalidBounds);
                    ByteRangeSpec::FromTo(start, end)
                } else { ByteRangeSpec::From(start) }
            };
            i = skip_ows(b, i);
            if i == len { Ok((spec, None)) } else {
                ensure!(b[i] == b',', RangeError::InvalidSyntax);
                let mut ni = i + 1;
                if ni < len && b[ni] == b' ' { ni += 1; }
                Ok((spec, Some(skip_ows(b, ni))))
            }
        }
        /// Streaming iterator over byte range specs in a `Range` header value.
        #[derive(Clone, Debug)] pub struct ByteRangeIter<'a> { rest: &'a [u8], done: bool }
        impl Iterator for ByteRangeIter<'_> {
            type Item = Result<ByteRangeSpec, RangeError>;
            #[inline(always)] fn next(&mut self) -> Option<Self::Item> {
                (!self.done).then(|| parse_one_at(self.rest, 0).map(|(spec, next)| {
                    match next { None => { self.done = true; self.rest = b""; } Some(ni) => { self.rest = &self.rest[ni..]; } }
                    spec
                }).inspect_err(|_| self.done = true))
            }
        }
        impl core::iter::FusedIterator for ByteRangeIter<'_> {}
        /// Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs.
        #[inline(always)] pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
            Ok(ByteRangeIter { rest: &input[parse_prefix(input)?..], done: false })
        }
        #[cold] #[inline(never)] fn parse_byte_ranges_slow(input: &[u8], mut i: usize, mut count: usize, out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
            i = if count == 0 { parse_prefix(input)? } else { skip_ows(input, i) };
            loop {
                let (spec, next) = parse_one_at(input, i)?;
                ensure!(count < out.len(), RangeError::TooManyRanges);
                out[count] = spec; count += 1;
                match next { Some(ni) => i = ni, None => return Ok(count) }
            }
        }
        #[cfg(target_arch = "x86_64")] #[inline(always)]
        fn parse_u8_exact(b: &[u8], at: usize, n: usize) -> u64 {
            let end = at + n;
            if n <= 4 {
                let raw = u32::from_le_bytes(b[end - 4..end].try_into().unwrap());
                return swar_dec4_le(raw & (0x0f0f_0f0fu32 << ((4 - n) << 3)));
            }
            let raw = u64::from_le_bytes(b[end - 8..end].try_into().unwrap());
            swar_dec8_le(raw & (0x0f0f_0f0f_0f0f_0f0fu64 << ((8 - n) << 3)))
        }
        /// Parses a `Range` header value into `out`, returning the number of specs written.
        #[inline(always)] pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
            let len = input.len();
            if len < 8 || ((crate::simd::read_le_u64(input, 0) & 0x0000_FFFF_FFFF_FFFF) | 0x0000_0020_2020_2020) != u64::from_le_bytes(*b"bytes=\0\0") {
                return parse_byte_ranges_slow(input, 0, 0, out);
            }
            #[cfg(target_arch = "x86_64")]
            if (22..=38).contains(&len) {
                let (rem, cap, mut count, mut pos) = (len - 6, out.len(), 0usize, 0usize);
                let nd = crate::simd::range_nondigit_mask_sse2(input);
                loop {
                    let n1 = (nd >> pos).trailing_zeros() as usize;
                    let d1 = pos + n1;
                    if n1.wrapping_sub(1) >= 8 || d1 >= rem || input[6 + d1] != b'-' { return parse_byte_ranges_slow(input, 6 + pos, count, out); }
                    let p2 = d1 + 1;
                    let n2 = (nd >> p2).trailing_zeros() as usize;
                    if n2.wrapping_sub(1) >= 8 { return parse_byte_ranges_slow(input, 6 + pos, count, out); }
                    let (start, end) = (parse_u8_exact(input, 6 + pos, n1), parse_u8_exact(input, 6 + p2, n2));
                    if start > end || count >= cap { return parse_byte_ranges_slow(input, 6 + pos, count, out); }
                    out[count] = ByteRangeSpec::FromTo(start, end);
                    count += 1;
                    let after = p2 + n2;
                    if after == rem { return Ok(count); }
                    if input[6 + after] != b',' { return parse_byte_ranges_slow(input, 6 + pos, count - 1, out); }
                    let nxt = after + 1;
                    pos = nxt + usize::from(nxt < rem && input[6 + nxt] == b' ');
                }
            }
            let (mut i, mut count, cap) = (6usize, 0usize, out.len());
            loop {
                let save_i = i;
                let Some(start) = parse_u8_leaf(input, &mut i) else { return parse_byte_ranges_slow(input, save_i, count, out); };
                if i >= len || input[i] != b'-' { return parse_byte_ranges_slow(input, save_i, count, out); }
                i += 1;
                let Some(end) = parse_u8_leaf(input, &mut i) else { return parse_byte_ranges_slow(input, save_i, count, out); };
                if start > end || count >= cap { return parse_byte_ranges_slow(input, save_i, count, out); }
                out[count] = ByteRangeSpec::FromTo(start, end);
                count += 1;
                if i == len { return Ok(count); }
                if input[i] != b',' { return parse_byte_ranges_slow(input, save_i, count - 1, out); }
                i += 1;
                if i < len && input[i] == b' ' { i += 1; }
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
                    let (key, mut j) = (s[i], i);
                    while j > 0 && (s[j - 1].start, s[j - 1].end) > (key.start, key.end) { s[j] = s[j - 1]; j -= 1; }
                    s[j] = key;
                }
            } else { s.sort_unstable_by_key(|r| (r.start, r.end)); }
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
                    overlaps += 1; ensure!(overlaps <= max_overlaps, RangeError::TooManyOverlaps);
                    out[w].end = out[w].end.max(r.end);
                } else if r.start == out[w].end.saturating_add(1) { out[w].end = r.end; } else { w += 1; out[w] = r; }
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

/// Zero-allocation `no_std` RFC 9110 / RFC 9111 conditional and caching header parsers and evaluators:
/// **HTTP-date** (`IMF-fixdate` / `obs-date`), **ETag** (`EntityTag`, `If-Match`, `If-None-Match`),
/// and **Cache-Control** directives.
///
/// ```
/// use marbhttp_header::cond::{if_none_match, parse_cache_control, parse_etag, parse_http_date};
/// let dt = parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
/// assert_eq!((dt.year, dt.month, dt.day, dt.to_unix_secs()), (2015, 10, 21, 1445412480));
/// let etag = parse_etag(b"W/\"v1\"").unwrap();
/// assert_eq!(if_none_match(b"\"v1\", \"v2\"", Some(&etag)), Ok(false));
/// let cc = parse_cache_control(b"public, max-age=3600, stale-while-revalidate=60").unwrap();
/// assert_eq!((cc.public(), cc.max_age, cc.stale_while_revalidate), (true, Some(3600), Some(60)));
/// ```
pub mod cond {
    use core::fmt;
    use marbhttp_header_secure::trim_ows;

    def_items! {
        def_err_enum!(
            /// Errors returned when parsing HTTP-date, ETag, or Cache-Control header values.
            pub enum CondError { InvalidDate => "invalid HTTP-date", InvalidETag => "invalid entity-tag", InvalidCacheControl => "invalid Cache-Control directive" }
        );
        /// Parsed RFC 9110 §5.6.7 HTTP-date in GMT/UTC.
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct HttpDate {
            /// Four-digit Gregorian year (`0000`..=`9999`).
            pub year: u16,
            /// Month of year (`1`..=`12`).
            pub month: u8,
            /// Day of month (`1`..=`31`).
            pub day: u8,
            /// Hour of day (`0`..=`23`).
            pub hour: u8,
            /// Minute of hour (`0`..=`59`).
            pub minute: u8,
            /// Second of minute (`0`..=`60`, allowing leap second `60` per RFC 9110).
            pub second: u8,
        }
        const DAYS_4: &[u8; 28] = b"Sun,Mon,Tue,Wed,Thu,Fri,Sat,";
        const MONTHS_4: &[u8; 48] = b"Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec ";
        const DAYS_LONG: [&[u8]; 7] = [b"Sunday", b"Monday", b"Tuesday", b"Wednesday", b"Thursday", b"Friday", b"Saturday"];
        #[inline(always)] const fn day_hash(b0: u8, b1: u8) -> usize { ((b0 as usize) ^ ((b1 as usize) << 1)) & 15 }
        #[inline(always)] const fn month_hash(b1: u8, b2: u8) -> usize { ((b1 as usize).wrapping_mul(17).wrapping_add(b2 as usize)) & 31 }
        const DAY_LUT: [u32; 16] = {
            let (mut lut, mut i) = ([0u32; 16], 0usize);
            while i < 7 { let (b0, b1, b2) = (DAYS_4[i * 4], DAYS_4[i * 4 + 1], DAYS_4[i * 4 + 2]); let h = day_hash(b0, b1); assert!(lut[h] == 0); lut[h] = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | 0x0100_0000; i += 1; }
            lut
        };
        const MONTH_LUT: [u32; 32] = {
            let (mut lut, mut i) = ([0u32; 32], 0usize);
            while i < 12 { let (b0, b1, b2) = (MONTHS_4[i * 4], MONTHS_4[i * 4 + 1], MONTHS_4[i * 4 + 2]); let h = month_hash(b1, b2); assert!(lut[h] == 0); lut[h] = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | (((i as u32) + 1) << 24); i += 1; }
            lut
        };
        #[inline(always)] fn is_day3(b: &[u8]) -> bool {
            let key = (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | 0x0100_0000;
            DAY_LUT[day_hash(b[0], b[1])] == key
        }
        #[inline(always)] fn dec2(b: &[u8]) -> Option<u8> { let (d0, d1) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0')); (d0 <= 9 && d1 <= 9).then(|| d0 * 10 + d1) }
        #[inline(always)] fn dec4(b: &[u8]) -> Option<u16> {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_sub(0x3030_3030);
            (((w | w.wrapping_add(0x0606_0606)) & 0xf0f0_f0f0) == 0).then(|| crate::range::swar_dec4_le(w) as u16)
        }
        #[inline(always)] fn parse_month(b: &[u8]) -> Option<u8> { let e = MONTH_LUT[month_hash(b[1], b[2])]; ((e & 0x00ff_ffff) == ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16))).then_some((e >> 24) as u8) }
        #[inline(always)] fn days_in_month(y: u16, m: u8) -> u8 { match m { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => 28 + u8::from((y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)), _ => 0 } }
        #[inline(always)] fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
            let w = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if (w & 0x0000_ff00_00ff_0000) != 0x0000_3a00_003a_0000 { return None; }
            let d = ((w & !0x0000_ff00_00ff_0000) | 0x0000_3000_0030_0000).wrapping_sub(0x3030_3030_3030_3030);
            if ((d | d.wrapping_add(0x0606_0606_0606_0606)) & 0xf0f0_f0f0_f0f0_f0f0) != 0 { return None; }
            let (h, m, s) = (((d & 0xf) * 10 + ((d >> 8) & 0xf)) as u8, (((d >> 24) & 0xf) * 10 + ((d >> 32) & 0xf)) as u8, (((d >> 48) & 0xf) * 10 + ((d >> 56) & 0xf)) as u8);
            (h <= 23 && m <= 59 && s <= 60).then_some((h, m, s))
        }
        #[inline(always)] fn build_date(year: u16, month: u8, day: u8, (hour, minute, second): (u8, u8, u8)) -> Result<HttpDate, CondError> { ensure!(day >= 1 && (day <= 28 || day <= days_in_month(year, month)), CondError::InvalidDate); Ok(HttpDate { year, month, day, hour, minute, second }) }
        #[inline(always)] fn civil_era_doe(year: u16, m: u8, d: u8) -> (u32, u32) {
            let y = (year as u32) + 400 - u32::from(m <= 2); let era = y / 400; let yoe = y - era * 400;
            (era, yoe * 365 + yoe / 4 - yoe / 100 + (153 * (if m > 2 { m - 3 } else { m + 9 }) as u32 + 2) / 5 + d as u32 - 1)
        }
        #[inline(always)] fn days_from_civil(year: u16, m: u8, d: u8) -> i64 { let (era, doe) = civil_era_doe(year, m, d); (era as i64) * 146_097 + (doe as i64) - 865_565 }
        impl HttpDate {
            /// Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`).
            #[inline] pub fn parse(input: &[u8]) -> Result<Self, CondError> { parse_http_date(input) }
            /// Converts this UTC date/time to signed Unix timestamp seconds since `1970-01-01T00:00:00Z` in O(1).
            #[inline] pub fn to_unix_secs(self) -> i64 { days_from_civil(self.year, self.month, self.day) * 86_400 + self.hour as i64 * 3_600 + self.minute as i64 * 60 + self.second as i64 }
            #[inline(always)] fn is_valid(self) -> bool {
                self.year <= 9999 && (1..=12).contains(&self.month) && self.day >= 1 && (self.day <= 28 || self.day <= days_in_month(self.year, self.month)) && self.hour <= 23 && self.minute <= 59 && self.second <= 60
            }
            /// Formats this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `buf`, returning `None` if `buf.len() < 29` or any field is invalid.
            #[inline] pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
                if buf.len() < 29 || !self.is_valid() { return None; }
                let (di, mi, pairs) = ((((civil_era_doe(self.year, self.month, self.day).1 + 3) % 7) as usize) * 4, (self.month - 1) as usize * 4, crate::range::DEC_PAIRS);
                let pair = |v: u8| { let i = (v as usize) * 2; (pairs[i], pairs[i + 1]) };
                let ((d0, d1), (y0, y1), (y2, y3), (h0, h1), (m0, m1), (s0, s1)) = (pair(self.day), pair((self.year / 100) as u8), pair((self.year % 100) as u8), pair(self.hour), pair(self.minute), pair(self.second));
                let out = &mut buf[..29];
                out[0..4].copy_from_slice(&DAYS_4[di..di + 4]);
                (out[4], out[5], out[6], out[7]) = (b' ', d0, d1, b' ');
                out[8..12].copy_from_slice(&MONTHS_4[mi..mi + 4]);
                (out[12], out[13], out[14], out[15], out[16]) = (y0, y1, y2, y3, b' ');
                (out[17], out[18], out[19], out[20], out[21], out[22], out[23], out[24]) = (h0, h1, b':', m0, m1, b':', s0, s1);
                out[25..29].copy_from_slice(b" GMT");
                core::str::from_utf8(out).ok()
            }
        }
        impl fmt::Display for HttpDate { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { let mut buf = [0u8; 29]; f.write_str(self.format_into(&mut buf).ok_or(fmt::Error)?) } }
        /// Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`).
        #[inline] pub fn parse_http_date(input: &[u8]) -> Result<HttpDate, CondError> {
            let b = trim_ows(input);
            if b.len() == 29 && ((u16::from_le_bytes([b[3], b[4]]) ^ u16::from_le_bytes(*b", ")) as u32 | ((b[7] ^ b' ') | (b[11] ^ b' ') | (b[16] ^ b' ')) as u32 | (u32::from_le_bytes([b[25], b[26], b[27], b[28]]) ^ u32::from_le_bytes(*b" GMT"))) == 0 {
                ensure!(is_day3(b), CondError::InvalidDate);
                return build_date(dec4(&b[12..16]).ok_or(CondError::InvalidDate)?, parse_month(&b[8..11]).ok_or(CondError::InvalidDate)?, dec2(&b[5..7]).ok_or(CondError::InvalidDate)?, parse_hms(&b[17..25]).ok_or(CondError::InvalidDate)?);
            }
            parse_http_date_obs(b)
        }
        #[cold] #[inline(never)] fn parse_http_date_obs(b: &[u8]) -> Result<HttpDate, CondError> {
            if b.len() == 24 && b[3] == b' ' && b[7] == b' ' && b[10] == b' ' && b[19] == b' ' {
                ensure!(is_day3(b), CondError::InvalidDate);
                let day = if b[8] == b' ' { let d1 = b[9].wrapping_sub(b'0'); ensure!(d1 <= 9, CondError::InvalidDate); d1 } else { dec2(&b[8..10]).ok_or(CondError::InvalidDate)? };
                return build_date(dec4(&b[20..24]).ok_or(CondError::InvalidDate)?, parse_month(&b[4..7]).ok_or(CondError::InvalidDate)?, day, parse_hms(&b[11..19]).ok_or(CondError::InvalidDate)?);
            }
            let comma = b.iter().position(|&c| c == b',').ok_or(CondError::InvalidDate)?;
            ensure!(DAYS_LONG.contains(&&b[..comma]), CondError::InvalidDate);
            let r = b.get(comma + 1..).ok_or(CondError::InvalidDate)?;
            ensure!(r.len() == 23 && r[0] == b' ' && r[3] == b'-' && r[7] == b'-' && r[10] == b' ' && &r[19..23] == b" GMT", CondError::InvalidDate);
            let y2 = dec2(&r[8..10]).ok_or(CondError::InvalidDate)? as u16;
            build_date(if y2 >= 70 { 1900 + y2 } else { 2000 + y2 }, parse_month(&r[4..7]).ok_or(CondError::InvalidDate)?, dec2(&r[1..3]).ok_or(CondError::InvalidDate)?, parse_hms(&r[11..19]).ok_or(CondError::InvalidDate)?)
        }
        /// Parsed RFC 9110 §8.8.3 HTTP `ETag` (`"opaque-tag"` or `W/"opaque-tag"`).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct EntityTag<'a> {
            /// `true` if prefixed with `W/` (weak validator).
            pub weak: bool,
            /// Unquoted opaque-tag bytes (guaranteed valid `etagc` bytes).
            pub tag: &'a [u8],
        }
        impl<'a> EntityTag<'a> {
            /// Parses a single `ETag` value (trimmed of OWS).
            #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, CondError> { parse_etag(input) }
            /// RFC 9110 §8.8.3.2 strong comparison: both tags must be strong and byte-equal.
            #[inline(always)] pub fn strong_eq(&self, other: &Self) -> bool { !self.weak && !other.weak && self.tag == other.tag }
            /// RFC 9110 §8.8.3.2 weak comparison: opaque-tags are byte-equal regardless of weakness.
            #[inline(always)] pub fn weak_eq(&self, other: &Self) -> bool { self.tag == other.tag }
        }
        #[inline(always)] fn etag_bytes_eq(a: &[u8], b: &[u8]) -> bool {
            let len = a.len();
            if len != b.len() { return false; }
            if len <= 32 {
                if len >= 16 {
                    return crate::simd::read_le_u64(a, 0) == crate::simd::read_le_u64(b, 0)
                        && crate::simd::read_le_u64(a, 8) == crate::simd::read_le_u64(b, 8)
                        && crate::simd::read_le_u64(a, len - 16) == crate::simd::read_le_u64(b, len - 16)
                        && crate::simd::read_le_u64(a, len - 8) == crate::simd::read_le_u64(b, len - 8);
                }
                if len >= 8 {
                    return crate::simd::read_le_u64(a, 0) == crate::simd::read_le_u64(b, 0)
                        && crate::simd::read_le_u64(a, len - 8) == crate::simd::read_le_u64(b, len - 8);
                }
                if len >= 4 {
                    return crate::simd::read_le_u32(a, 0) == crate::simd::read_le_u32(b, 0)
                        && crate::simd::read_le_u32(a, len - 4) == crate::simd::read_le_u32(b, len - 4);
                }
                return match len { 0 => true, 1 => a[0] == b[0], 2 => a[0] == b[0] && a[1] == b[1], _ => a[0] == b[0] && a[1] == b[1] && a[2] == b[2] };
            }
            a == b
        }
        #[inline(always)] fn parse_etag_from(b: &[u8], i: usize) -> Result<(EntityTag<'_>, usize), CondError> {
            let (weak, start) = if i + 3 <= b.len() && b[i] == b'W' && b[i + 1] == b'/' { (true, i + 2) } else { (false, i) };
            ensure!(b.get(start) == Some(&b'"'), CondError::InvalidETag);
            let tag_start = start + 1;
            let pos = crate::simd::find_etag_stop(b, tag_start).ok_or(CondError::InvalidETag)?;
            ensure!(b[pos] == b'"', CondError::InvalidETag);
            Ok((EntityTag { weak, tag: &b[tag_start..pos] }, pos + 1))
        }
        #[inline(always)] fn parse_etag_at(b: &[u8]) -> Result<(EntityTag<'_>, usize), CondError> { parse_etag_from(b, 0) }
        /// Parses a single RFC 9110 §8.8.3 `ETag` header value.
        #[inline] pub fn parse_etag(input: &[u8]) -> Result<EntityTag<'_>, CondError> { let b = trim_ows(input); let (et, end) = parse_etag_at(b)?; ensure!(end == b.len(), CondError::InvalidETag); Ok(et) }
        /// Zero-allocation iterator over entity-tags in a comma-separated `If-Match` / `If-None-Match` header value.
        #[derive(Clone, Debug)] pub struct EntityTagListIter<'a> { rest: &'a [u8], done: bool }
        impl<'a> Iterator for EntityTagListIter<'a> {
            type Item = Result<EntityTag<'a>, CondError>;
            #[inline] fn next(&mut self) -> Option<Self::Item> {
                if self.done { return None; }
                let (b, len, mut i) = (self.rest, self.rest.len(), 0usize);
                while i < len && matches!(b[i], b' ' | b'\t' | b',') { i += 1; }
                if i == len { self.done = true; return None; }
                match parse_etag_from(b, i) {
                    Ok((et, next_i)) => {
                        i = next_i; while i < len && matches!(b[i], b' ' | b'\t') { i += 1; }
                        if i == len { (self.done, self.rest) = (true, b""); } else if b[i] == b',' { self.rest = &b[i + 1..]; } else { self.done = true; return Some(Err(CondError::InvalidETag)); }
                        Some(Ok(et))
                    }
                    Err(e) => { self.done = true; Some(Err(e)) }
                }
            }
        }
        impl core::iter::FusedIterator for EntityTagListIter<'_> {}
        /// Parses a comma-separated list of entity-tags (excluding `*`) into a zero-allocation iterator.
        #[inline] pub fn parse_etag_list(input: &[u8]) -> EntityTagListIter<'_> { EntityTagListIter { rest: input, done: false } }
        #[inline(always)] fn eval_etag_precond(header: &[u8], current: Option<&EntityTag<'_>>, strong: bool) -> Result<bool, CondError> {
            let b = trim_ows(header);
            let len = b.len();
            ensure!(len != 0, CondError::InvalidETag);
            if len == 1 && b[0] == b'*' { return Ok(if strong { current.is_some() } else { current.is_none() }); }
            let (mut i, mut saw_any, mut matched) = (0usize, false, false);
            loop {
                while i < len && matches!(b[i], b' ' | b'\t' | b',') { i += 1; }
                if i == len { break; }
                let (et, next_i) = parse_etag_from(b, i)?;
                saw_any = true;
                if !matched {
                    if let Some(cur) = current {
                        if (!strong || (!cur.weak && !et.weak)) && etag_bytes_eq(cur.tag, et.tag) { matched = true; }
                    }
                }
                i = next_i;
                while i < len && matches!(b[i], b' ' | b'\t') { i += 1; }
                if i == len { break; }
                ensure!(b[i] == b',', CondError::InvalidETag);
                i += 1;
            }
            ensure!(saw_any, CondError::InvalidETag);
            Ok(if strong { matched } else { !matched })
        }
        /// Evaluates RFC 9110 §13.1.1 `If-Match` precondition against `current`.
        /// Returns `Ok(true)` if the precondition passes (proceed), `Ok(false)` if it fails (respond `412`).
        #[inline] pub fn if_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> { eval_etag_precond(header, current, true) }
        /// Evaluates RFC 9110 §13.1.2 `If-None-Match` precondition against `current`.
        /// Returns `Ok(true)` if the precondition passes (no match, proceed), `Ok(false)` if matched (respond `304`/`412`).
        #[inline] pub fn if_none_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> { eval_etag_precond(header, current, false) }
        /// Compact, zero-allocation parsed RFC 9111 §5.2 `Cache-Control` directives.
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
        pub struct CacheControl {
            flags: u16,
            /// `max-age=<delta-seconds>` directive.
            pub max_age: Option<u32>,
            /// `s-maxage=<delta-seconds>` directive.
            pub s_maxage: Option<u32>,
            /// Optional `<delta-seconds>` argument to `max-stale` (use [`Self::has_max_stale`] to detect bare `max-stale`).
            pub max_stale: Option<u32>,
            /// `min-fresh=<delta-seconds>` directive.
            pub min_fresh: Option<u32>,
            /// `stale-while-revalidate=<delta-seconds>` directive (RFC 5861).
            pub stale_while_revalidate: Option<u32>,
            /// `stale-if-error=<delta-seconds>` directive (RFC 5861).
            pub stale_if_error: Option<u32>,
        }
        macro_rules! cc_flag_fns {
            ($($doc:literal, $fn:ident => $bit:ident = $val:expr),* $(,)?) => {
                $(const $bit: u16 = $val;)*
                impl CacheControl {
                    /// Parses an RFC 9111 §5.2 `Cache-Control` header value.
                    #[inline] pub fn parse(input: &[u8]) -> Result<Self, CondError> { parse_cache_control(input) }
                    $(#[doc = $doc] #[inline(always)] pub const fn $fn(self) -> bool { (self.flags & $bit) != 0 })*
                    /// Merges directives from another `Cache-Control` header (flags OR'd, later delta-seconds override if present).
                    #[inline] pub fn merge(&mut self, other: Self) {
                        self.flags |= other.flags;
                        (self.max_age, self.s_maxage, self.min_fresh) = (other.max_age.or(self.max_age), other.s_maxage.or(self.s_maxage), other.min_fresh.or(self.min_fresh));
                        self.max_stale = if other.has_max_stale() { other.max_stale } else { other.max_stale.or(self.max_stale) };
                        (self.stale_while_revalidate, self.stale_if_error) = (other.stale_while_revalidate.or(self.stale_while_revalidate), other.stale_if_error.or(self.stale_if_error));
                    }
                }
            };
        }
        cc_flag_fns!(
            "Returns `true` if `no-cache` was present.", no_cache => CC_NO_CACHE = 1 << 0,
            "Returns `true` if `no-store` was present.", no_store => CC_NO_STORE = 1 << 1,
            "Returns `true` if `no-transform` was present.", no_transform => CC_NO_TRANSFORM = 1 << 2,
            "Returns `true` if `only-if-cached` was present.", only_if_cached => CC_ONLY_IF_CACHED = 1 << 3,
            "Returns `true` if `public` was present.", public => CC_PUBLIC = 1 << 4,
            "Returns `true` if `private` was present.", private => CC_PRIVATE = 1 << 5,
            "Returns `true` if `must-revalidate` was present.", must_revalidate => CC_MUST_REVALIDATE = 1 << 6,
            "Returns `true` if `proxy-revalidate` was present.", proxy_revalidate => CC_PROXY_REVALIDATE = 1 << 7,
            "Returns `true` if `immutable` was present.", immutable => CC_IMMUTABLE = 1 << 8,
            "Returns `true` if `must-understand` was present.", must_understand => CC_MUST_UNDERSTAND = 1 << 9,
            "Returns `true` if `max-stale` (with or without a delta-seconds value) was present.", has_max_stale => CC_MAX_STALE = 1 << 10,
        );
        #[cold] #[inline(never)] fn parse_delta_seconds_long(b: &[u8]) -> Option<u32> {
            b.iter().try_fold(0u32, |v, &c| { let d = c.wrapping_sub(b'0'); (d <= 9).then_some(v.saturating_mul(10).saturating_add(d as u32)) })
        }
        #[inline(always)] fn parse_delta_seconds(b: &[u8]) -> Option<u32> {
            if b.is_empty() { return None; }
            if b.len() <= 9 {
                let mut v = 0u32;
                for &c in b { let d = c.wrapping_sub(b'0'); if d > 9 { return None; } v = v * 10 + d as u32; }
                return Some(v);
            }
            parse_delta_seconds_long(b)
        }
        #[cold] #[inline(never)] fn parse_cc_quoted(input: &[u8], mut i: usize) -> Result<(&[u8], usize), CondError> {
            let (len, vs) = (input.len(), i);
            while i < len {
                let c = input[i];
                if c == b'"' { return Ok((&input[vs..i], i + 1)); }
                let chk = if c == b'\\' { i += 1; ensure!(i < len, CondError::InvalidCacheControl); input[i] } else { c };
                ensure!(chk == b'\t' || (0x20..0x7f).contains(&chk) || chk >= 0x80, CondError::InvalidCacheControl);
                i += 1;
            }
            Err(CondError::InvalidCacheControl)
        }
        #[inline(always)] fn lo_u64(b: &[u8], off: usize) -> u64 { crate::simd::read_le_u64(b, off) | 0x2020_2020_2020_2020 }
        #[inline(always)] fn lo_u32(b: &[u8], off: usize) -> u32 { crate::simd::read_le_u32(b, off) | 0x2020_2020 }
        #[inline(always)] fn scan_cc_val(input: &[u8], mut i: usize) -> Result<(Option<u32>, bool, usize), CondError> {
            let len = input.len();
            ensure!(i < len, CondError::InvalidCacheControl);
            if input[i] == b'"' {
                let (q, ni) = parse_cc_quoted(input, i + 1)?;
                return Ok((parse_delta_seconds(q), true, ni));
            }
            let vs = i;
            let mut v = 0u32;
            let lim = len.min(vs + 9);
            while i < lim {
                let d = input[i].wrapping_sub(b'0');
                if d > 9 { break; }
                v = v * 10 + d as u32;
                i += 1;
            }
            if i == len || matches!(input[i], b',' | b' ' | b'\t') {
                ensure!(i > vs, CondError::InvalidCacheControl);
                return Ok((Some(v), true, i));
            }
            let end = crate::simd::scan_token_end(input, i);
            ensure!(end > vs, CondError::InvalidCacheControl);
            let num = if i == lim && i > vs { parse_delta_seconds_long(&input[vs..end]) } else { None };
            Ok((num, true, end))
        }
        /// Parses an RFC 9111 §5.2 `Cache-Control` header value in O(N) time and O(1) stack space.
        pub fn parse_cache_control(input: &[u8]) -> Result<CacheControl, CondError> {
            const fn w8(s: &[u8; 8]) -> u64 { u64::from_le_bytes(*s) }
            const fn w4(s: &[u8; 4]) -> u32 { u32::from_le_bytes(*s) }
            let (mut flags, mut i, len) = (0u16, 0usize, input.len());
            let (mut max_age, mut s_maxage, mut max_stale, mut min_fresh, mut swr, mut sie) = (None, None, None, None, None, None);
            while i < len {
                while i < len && matches!(input[i], b' ' | b'\t' | b',') { i += 1; }
                if i >= len { break; }
                let ns = i;
                i = crate::simd::scan_token_end(input, i);
                ensure!(i > ns, CondError::InvalidCacheControl);
                let name = &input[ns..i];
                let (num_val, has_val) = if i < len && input[i] == b'=' {
                    let (nv, hv, ni) = scan_cc_val(input, i + 1)?;
                    i = ni;
                    (nv, hv)
                } else {
                    (None, false)
                };
                while i < len && matches!(input[i], b' ' | b'\t') { i += 1; }
                if i < len { ensure!(input[i] == b',', CondError::InvalidCacheControl); i += 1; }
                match name.len() {
                    6 if lo_u32(name, 0) == w4(b"publ") && (lo_u32(name, 2) >> 16) == u16::from_le_bytes(*b"ic") as u32 => flags |= CC_PUBLIC,
                    7 => match (lo_u32(name, 0), lo_u32(name, 3)) {
                        (a, b) if a == w4(b"priv") && b == w4(b"vate") => flags |= CC_PRIVATE,
                        (a, b) if a == w4(b"max-") && b == w4(b"-age") => { if let Some(d) = num_val { max_age = Some(d); } }
                        _ => {}
                    },
                    8 => match lo_u64(name, 0) {
                        x if x == w8(b"no-cache") => flags |= CC_NO_CACHE,
                        x if x == w8(b"no-store") => flags |= CC_NO_STORE,
                        x if x == w8(b"s-maxage") => { if let Some(d) = num_val { s_maxage = Some(d); } }
                        _ => {}
                    },
                    9 => match (lo_u64(name, 0), name[8] | 0x20) {
                        (w0, b'e') if w0 == w8(b"immutabl") => flags |= CC_IMMUTABLE,
                        (w0, b'h') if w0 == w8(b"min-fres") => { if let Some(d) = num_val { min_fresh = Some(d); } }
                        (w0, b'e') if w0 == w8(b"max-stal") => {
                            flags |= CC_MAX_STALE;
                            if has_val { if let Some(d) = num_val { max_stale = Some(d); } } else { max_stale = None; }
                        }
                        _ => {}
                    },
                    12 if lo_u64(name, 0) == w8(b"no-trans") && lo_u32(name, 8) == w4(b"form") => flags |= CC_NO_TRANSFORM,
                    14 => match (lo_u64(name, 0), lo_u64(name, 6)) {
                        (w0, w1) if w0 == w8(b"only-if-") && w1 == w8(b"f-cached") => flags |= CC_ONLY_IF_CACHED,
                        (w0, w1) if w0 == w8(b"stale-if") && w1 == w8(b"if-error") => { if let Some(d) = num_val { sie = Some(d); } }
                        _ => {}
                    },
                    15 => match (lo_u64(name, 0), lo_u64(name, 7)) {
                        (w0, w1) if w0 == w8(b"must-rev") && w1 == w8(b"validate") => flags |= CC_MUST_REVALIDATE,
                        (w0, w1) if w0 == w8(b"must-und") && w1 == w8(b"derstand") => flags |= CC_MUST_UNDERSTAND,
                        _ => {}
                    },
                    16 if lo_u64(name, 0) == w8(b"proxy-re") && lo_u64(name, 8) == w8(b"validate") => flags |= CC_PROXY_REVALIDATE,
                    22 if lo_u64(name, 0) == w8(b"stale-wh") && lo_u64(name, 8) == w8(b"ile-reva") && lo_u64(name, 14) == w8(b"validate") => {
                        if let Some(d) = num_val { swr = Some(d); }
                    }
                    _ => {}
                }
            }
            Ok(CacheControl { flags, max_age, s_maxage, max_stale, min_fresh, stale_while_revalidate: swr, stale_if_error: sie })
        }
    }
}

/// SIMD/SWAR-accelerated zero-copy RFC 9112 §3.2 request-target and RFC 3986 authority parser.
///
/// Matches `marbhttp_header_secure::uri` identically, including RFC 3986 §3.2.3 (`port = *DIGIT`)
/// empty ports in authorities and absolute-form URIs (e.g. `example.com:`, `[::1]:`,
/// `http://example.com:/x`, which yield `port() == None`), while authority-form request-targets
/// (e.g. `CONNECT example.com:`) still require an explicit numeric port per RFC 9112 §3.2.3.
pub mod uri {
    use core::fmt;
    pub use marbhttp_header_secure::uri::{Authority, HostKind, ParsedTarget, PathAndQuery, QueryIter, TargetForm};
    use marbhttp_header_secure::{ParseError, SecureError, Span};
    crate::def_items! {
        #[cold] #[inline(never)] fn parse_authority_slow(buf: &[u8], span: Span) -> Result<Authority, SecureError> { marbhttp_header_secure::uri::parse_authority(buf, span) }
        #[cold] #[inline(never)] fn parse_target_slow(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> { marbhttp_header_secure::uri::parse_target_with_browser(buf, span, allow_browser_target) }
        #[cold] #[inline(never)] fn parse_pq_slow(buf: &[u8], span: Span) -> Result<PathAndQuery, SecureError> { marbhttp_header_secure::uri::parse_path_and_query(buf, span) }
        /// Parses and validates an RFC 3986 authority (`Host` header or URI authority) at `span` in `buf`.
        ///
        /// Per RFC 3986 §3.2.3 (`port = *DIGIT`), a trailing empty port (e.g. `example.com:` or `[::1]:`)
        /// is accepted and returns `port() == None`, matching `marbhttp_header_secure::uri::parse_authority`.
        #[inline] pub fn parse_authority(buf: &[u8], span: Span) -> Result<Authority, SecureError> {
            let s = span.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
            crate::simd::parse_authority_fast(s, span.off).map_or_else(|| parse_authority_slow(buf, span), Ok)
        }
        /// Convenience wrapper around [`parse_authority`] for a standalone byte slice (`off = 0`).
        #[inline] pub fn parse_authority_bytes(bytes: &[u8]) -> Result<Authority, SecureError> {
            let len = u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedHost)?;
            crate::simd::parse_authority_fast(bytes, 0).map_or_else(|| parse_authority_slow(bytes, Span { off: 0, len }), Ok)
        }
        /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
            let ps = span.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
            crate::simd::parse_target_fast(ps, span.off).map_or_else(|| parse_target_slow(buf, span, allow_browser_target), Ok)
        }
        /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules.
        #[inline] pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> { parse_target_with_browser(buf, span, false) }
        /// Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`).
        #[inline] pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> {
            let len = u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedRequestTarget)?;
            crate::simd::parse_target_fast(bytes, 0).map_or_else(|| parse_target_slow(bytes, Span { off: 0, len }, false), Ok)
        }
        /// Validates and splits a path-and-query span in `buf` into [`PathAndQuery`].
        #[inline] pub fn parse_path_and_query(buf: &[u8], span: Span) -> Result<PathAndQuery, SecureError> {
            let ps = span.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
            if !ps.is_empty() { if let Some(pq) = crate::simd::scan_pq_fast(ps, span.off) { return Ok(pq); } }
            parse_pq_slow(buf, span)
        }
        crate::def_err_enum!(
            /// Errors returned by [`percent_decode`] and [`normalize_path`].
            pub enum PathNormError {
                Empty => "empty URI path",
                InvalidPath => "invalid URI path",
                InvalidPercentEncoding => "invalid percent-encoding",
                EmbeddedNul => "embedded NUL byte in URI path",
                BufferTooSmall => "output buffer too small for normalized path",
            }
        );
        /// Result of zero-copy URI path normalization or percent-decoding.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum NormalizedPath<'a> {
            /// Input was already clean/normalized and is borrowed zero-copy.
            Borrowed(&'a [u8]),
            /// Input was decoded and/or normalized into the caller-supplied output buffer.
            Normalized(&'a [u8]),
        }
        impl<'a> NormalizedPath<'a> {
            /// Returns the resulting path byte slice.
            #[inline(always)] pub const fn as_bytes(&self) -> &'a [u8] { match *self { Self::Borrowed(b) | Self::Normalized(b) => b } }
            /// Returns `true` if the fast path returned a zero-copy borrow of the original input.
            #[inline(always)] pub const fn is_borrowed(&self) -> bool { matches!(*self, Self::Borrowed(_)) }
        }
        /// Fast SWAR/SSE2 check returning `true` iff `path` starts with `'/'` and contains no NUL, `%`, `//`, or `.`/`..` dot-segments.
        #[inline] pub fn is_clean_path(path: &[u8]) -> bool {
            !path.is_empty() && path[0] == b'/' && crate::simd::scan_path_fast(path) == crate::simd::PathScanResult::Clean
        }
        #[inline(always)] fn decode_next_byte(input: &[u8], i: &mut usize) -> Result<Option<u8>, PathNormError> {
            let len = input.len();
            if *i >= len { return Ok(None); }
            let b = input[*i];
            if b == 0 { return Err(PathNormError::EmbeddedNul); }
            if b == b'%' {
                if *i + 2 >= len { return Err(PathNormError::InvalidPercentEncoding); }
                let (hi, lo) = (crate::HEX_LUT[input[*i + 1] as usize], crate::HEX_LUT[input[*i + 2] as usize]);
                if (hi | lo) == 0xFF { return Err(PathNormError::InvalidPercentEncoding); }
                let decoded = (hi << 4) | lo;
                if decoded == 0 { return Err(PathNormError::EmbeddedNul); }
                *i += 3;
                return Ok(Some(decoded));
            }
            *i += 1;
            Ok(Some(b))
        }
        #[cold] #[inline(never)] fn percent_decode_slow<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
            let (mut i, mut w) = (0usize, 0usize);
            while let Some(b) = decode_next_byte(input, &mut i)? {
                crate::ensure!(w < out.len(), PathNormError::BufferTooSmall);
                out[w] = b;
                w += 1;
            }
            Ok(NormalizedPath::Normalized(&out[..w]))
        }
        /// Percent-decodes `input` with a zero-copy SWAR/SSE2 fast path when no `%` is present.
        ///
        /// Fails closed on raw NUL (`\0`), encoded NUL (`%00`), and malformed percent-encodings.
        #[inline] pub fn percent_decode<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
            match crate::simd::scan_percent_or_nul(input) {
                crate::simd::PathScanResult::Clean => Ok(NormalizedPath::Borrowed(input)),
                crate::simd::PathScanResult::HasNul => Err(PathNormError::EmbeddedNul),
                crate::simd::PathScanResult::NeedsNorm => percent_decode_slow(input, out),
            }
        }
        #[inline(always)] fn push_byte(out: &mut [u8], w: &mut usize, b: u8) -> Result<(), PathNormError> {
            crate::ensure!(*w < out.len(), PathNormError::BufferTooSmall);
            out[*w] = b;
            *w += 1;
            Ok(())
        }
        #[cold] #[inline(never)] fn normalize_path_slow<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
            let mut w = 0usize;
            push_byte(out, &mut w, b'/')?;
            let mut i = 1usize;
            let mut trailing_slash = false;
            loop {
                let mut b0 = loop {
                    match decode_next_byte(input, &mut i)? {
                        Some(b'/') => trailing_slash = true,
                        Some(b) => break b,
                        None => {
                            if trailing_slash && w > 1 && out[w - 1] != b'/' { push_byte(out, &mut w, b'/')?; }
                            return Ok(NormalizedPath::Normalized(&out[..w]));
                        }
                    }
                };
                if b0 == b'.' {
                    match decode_next_byte(input, &mut i)? {
                        None => {
                            if w > 1 && out[w - 1] != b'/' { push_byte(out, &mut w, b'/')?; }
                            return Ok(NormalizedPath::Normalized(&out[..w]));
                        }
                        Some(b'/') => { trailing_slash = true; continue; }
                        Some(b'.') => match decode_next_byte(input, &mut i)? {
                            None => {
                                while w > 1 && out[w - 1] == b'/' { w -= 1; }
                                while w > 1 && out[w - 1] != b'/' { w -= 1; }
                                if w > 1 && out[w - 1] != b'/' { push_byte(out, &mut w, b'/')?; }
                                return Ok(NormalizedPath::Normalized(&out[..w]));
                            }
                            Some(b'/') => {
                                while w > 1 && out[w - 1] == b'/' { w -= 1; }
                                while w > 1 && out[w - 1] != b'/' { w -= 1; }
                                trailing_slash = true;
                                continue;
                            }
                            Some(b2) => {
                                if w > 1 && out[w - 1] != b'/' { push_byte(out, &mut w, b'/')?; }
                                push_byte(out, &mut w, b'.')?;
                                push_byte(out, &mut w, b'.')?;
                                b0 = b2;
                            }
                        },
                        Some(b1) => {
                            if w > 1 && out[w - 1] != b'/' { push_byte(out, &mut w, b'/')?; }
                            push_byte(out, &mut w, b'.')?;
                            b0 = b1;
                        }
                    }
                } else if w > 1 && out[w - 1] != b'/' {
                    push_byte(out, &mut w, b'/')?;
                }
                push_byte(out, &mut w, b0)?;
                loop {
                    match decode_next_byte(input, &mut i)? {
                        None => return Ok(NormalizedPath::Normalized(&out[..w])),
                        Some(b'/') => { trailing_slash = true; break; }
                        Some(b) => push_byte(out, &mut w, b)?,
                    }
                }
            }
        }
        /// Percent-decodes and normalizes an origin-form URI path (`/`-prefixed) with a zero-copy SWAR/SSE2 fast path.
        ///
        /// Clean paths without `%`, `//`, or `.`/`..` dot-segments return [`NormalizedPath::Borrowed`] immediately.
        /// Fails closed on raw NUL (`\0`), encoded NUL (`%00`), invalid hex, empty input, or non-`/` paths.
        #[inline] pub fn normalize_path<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
            crate::ensure!(!input.is_empty(), PathNormError::Empty);
            crate::ensure!(input[0] == b'/', PathNormError::InvalidPath);
            match crate::simd::scan_path_fast(input) {
                crate::simd::PathScanResult::Clean => Ok(NormalizedPath::Borrowed(input)),
                crate::simd::PathScanResult::HasNul => Err(PathNormError::EmbeddedNul),
                crate::simd::PathScanResult::NeedsNorm => normalize_path_slow(input, out),
            }
        }
    }
}
