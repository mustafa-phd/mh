//! marbhttp-header span API: strict-level syntax validation,
//! offset headers, on every path (AVX512 tight and scalar
//! fallback give the same accept/reject verdicts):
//!
//! - method: any token (1+ tchar bytes ended by one space).
//!   The known-method whitelist lives in secure mode only.
//! - path: bytes 33..=126, space is delimiter (ASCII-only, RFC 9112 §3.2 forms over RFC 3986 pchar); CR/LF/control/high bytes in the path are rejected.
//! - header name: tchar only; a line with no colon, a space
//!   before the colon, or a line starting with SP/HT (obs-fold)
//!   is rejected.
//! - header value: bytes >31 or TAB, and !=127, with leading OWS skipped and trailing OWS trimmed.
//! - version: HTTP/1.0 / HTTP/1.1 as u64.
//!
//! Framing checks (duplicate Content-Length / Transfer-Encoding /
//! Host, Content-Length + Transfer-Encoding together, malformed
//! Content-Length, `_`-obscured security names, Transfer-Encoding
//! not ending in chunked) are NOT done by `parse_request` itself:
//! they need a scan over all headers, which is `parse_request_secure`.
//! For untrusted input, `parse_request_secure` is the primary span
//! API: it calls `parse_request` and then validates security headers
//! for the caller, so the programmer never manually validates each
//! value. `parse_request` alone is syntax-validated, but it is NOT
//! a framing decision.
//! Headers are returned as offsets (u32 off/len, 8 bytes per span, 16 per header),
//! not as 32-byte &str/&[u8] pairs, so the store per header is halved.
//! The AVX512 path processes 64 bytes per block with direct mask compares
//! (AVX512BW _mm512_cmp_epu8_mask), no movemask, no shuffle, no table.
//!
//! # Normal span request & response parsing
//! ```
//! use marbhttp_header::span::{parse_request, parse_response, Request, Response};
//!
//! let req_raw = b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n";
//! let mut req = Request::default();
//! assert_eq!(parse_request(req_raw, &mut req), Ok(req_raw.len()));
//! assert_eq!((req.method_slice(req_raw), req.path_slice(req_raw)), (b"GET".as_slice(), b"/health".as_slice()));
//!
//! let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
//! let mut resp = Response::default();
//! assert_eq!(parse_response(resp_raw, &mut resp), Ok(resp_raw.len() - 2));
//! assert_eq!((resp.code, resp.reason_slice(resp_raw)), (200, b"OK".as_slice()));
//! ```
//!
//! # Opt-in leniency with `SpanConfig`
//! ```
//! use marbhttp_header::span::{parse_response_with_config, Response, SpanConfig};
//!
//! let raw = b"HTTP/1.1 200 OK\r\nServer : upstream\r\n\r\n";
//! let cfg = SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true);
//! let mut resp = Response::default();
//! assert_eq!(parse_response_with_config(raw, &mut resp, &cfg), Ok(raw.len()));
//! assert_eq!(resp.get_header(raw, b"Server"), Some(b"upstream".as_slice()));
//! ```
//!
//! # Secure request & response parsing (untrusted input)
//! ```
//! use marbhttp_header::span::{
//!     parse_request_secure_default, parse_response_secure_default,
//!     Request, Response, SecureResponseStatus, SecureStatus,
//! };
//!
//! let req_raw = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello";
//! let mut req = Request::default();
//! let SecureStatus::Complete(ro) = parse_request_secure_default(req_raw, &mut req).unwrap() else { unreachable!() };
//! assert_eq!((ro.content_length, ro.should_keep_alive()), (Some(5), true));
//!
//! let resp_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
//! let mut resp = Response::default();
//! let SecureResponseStatus::Complete(so) = parse_response_secure_default(resp_raw, &mut resp).unwrap() else { unreachable!() };
//! assert_eq!((so.code, so.is_chunked), (200, true));
//! ```
//!
//! # Resumable parsing across fragmented reads
//! ```
//! use marbhttp_header::span::{
//!     parse_request_resume, parse_request_secure_default_resume,
//!     Error, ParseCursor, Request, SecureStatus,
//! };
//!
//! let raw = b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n";
//! let (mut req, mut cur) = (Request::default(), ParseCursor::default());
//! assert_eq!(parse_request_resume(&raw[..14], &mut req, &mut cur), Err(Error::Incomplete));
//! assert_eq!(parse_request_resume(raw, &mut req, &mut cur), Ok(raw.len()));
//!
//! let (mut sreq, mut scur) = (Request::default(), ParseCursor::default());
//! assert_eq!(parse_request_secure_default_resume(&raw[..14], &mut sreq, &mut scur), Ok(SecureStatus::Partial));
//! assert!(matches!(parse_request_secure_default_resume(raw, &mut sreq, &mut scur), Ok(SecureStatus::Complete(_))));
//! ```

/// An offset and length into the buffer passed to the parser.
/// Slices are obtained with the `*_slice` methods on `RequestN`.
/// The span types are marbhttp-header-secure's, shared by both
/// crates: parser output feeds the secure validator with no
/// conversion or copy, and the two crates cannot drift apart
/// on the span shape.
pub use marbhttp_header_secure::{Header, Span};
// The default header cap (48). Request is the 48-header
// form; RequestN<N> carries its own cap N, and every tier
// check follows N. A caller config can lower the cap per call
// but never raise it past the array.
pub(crate) const MAX_HEADERS: usize = 48;
/// Header-free request metadata produced by slice and uninitialized-header
/// span entry points (`parse_request_with_headers`, `parse_request_with_uninit_headers`,
/// and their resumable/secure counterparts).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestHead {
    /// Number of parsed headers written into the caller-provided header buffer.
    pub count: usize,
    /// Method span (any token; the known-method whitelist lives in Secure only).
    pub method: Span,
    /// Request-target span.
    pub path: Span,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub version: u8,
}

impl RequestHead {
    /// The method bytes in `buf`, the buffer that was parsed.
    #[inline]
    pub fn method_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.method.as_slice(buf)
    }

    /// The request-target bytes in `buf`, the buffer that was parsed.
    #[inline]
    pub fn path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.path.as_slice(buf)
    }
}

/// Header-free response metadata produced by slice and uninitialized-header
/// span entry points (`parse_response_with_headers`, `parse_response_with_uninit_headers`,
/// and their resumable/secure counterparts).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseHead {
    /// Number of parsed headers written into the caller-provided header buffer.
    pub count: usize,
    /// Reason-phrase span (may be empty).
    pub reason: Span,
    /// 3-digit HTTP status code (e.g. 200, 404).
    pub code: u16,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub version: u8,
}

impl ResponseHead {
    /// The reason-phrase bytes in `buf`, the buffer that was parsed.
    #[inline]
    pub fn reason_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.reason.as_slice(buf)
    }
}

/// The output of `parse_request`: spans into the original buffer,
/// never owned copies. `N` is the header capacity; `Request`
/// is `RequestN<48>`.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestN<const N: usize> {
    /// Number of parsed headers.
    pub count: usize,
    /// Method span (any token; the known-method whitelist lives in Secure only).
    pub method: Span,
    /// Request-target span.
    pub path: Span,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub version: u8,
    /// Parsed headers; only the first `count` entries are valid.
    pub headers: [Header; N],
}
/// The default request: capacity 48 headers. Larger
/// capacities use `RequestN<N>`.
pub type Request = RequestN<MAX_HEADERS>;
/// Zero-copy `no_std` iterator over `(name, value)` byte-slice pairs
/// yielded from a parsed `RequestN` or `ResponseN`.
#[derive(Clone, Debug)]
pub struct HeadersIter<'a> {
    headers: core::slice::Iter<'a, Header>,
    buf: &'a [u8],
}

impl<'a> Iterator for HeadersIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.headers.next().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.headers.size_hint()
    }
}

impl DoubleEndedIterator for HeadersIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.headers.next_back().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf)))
    }
}

impl ExactSizeIterator for HeadersIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.headers.len()
    }
}

impl core::iter::FusedIterator for HeadersIter<'_> {}

#[inline]
fn header_slice_at<'a>(headers: &[Header], buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) {
    let h = headers[i];
    (h.name.as_slice(buf), h.value.as_slice(buf))
}
#[inline]
fn header_slice_checked_at<'a>(
    headers: &[Header],
    count: usize,
    buf: &'a [u8],
    i: usize,
) -> Option<(&'a [u8], &'a [u8])> {
    let h = headers.get(..count)?.get(i)?;
    Some((h.name.get(buf)?, h.value.get(buf)?))
}
#[inline]
fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let nlen = name.len();
    for h in headers {
        if h.name.len as usize == nlen
            && crate::lazy::name_eq_ci_unchecked(h.name.as_slice(buf), name)
        {
            return Some(h.value.as_slice(buf));
        }
    }
    None
}
impl<const N: usize> Default for RequestN<N> {
    fn default() -> Self {
        RequestN {
            method: Span::default(),
            path: Span::default(),
            version: 0,
            headers: [Header::default(); N],
            count: 0,
        }
    }
}
impl<const N: usize> RequestN<N> {
    /// The parsed headers as a slice.
    pub fn headers_slice(&self) -> &[Header] {
        &self.headers[..self.count]
    }
    /// Iterator over `(name, value)` byte-slice pairs in `buf`.
    #[inline]
    pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> {
        HeadersIter { headers: self.headers[..self.count].iter(), buf }
    }
    /// Returns the value bytes of the first header matching `name` ASCII
    /// case-insensitively, or `None` if no header matches.
    #[inline]
    pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        get_header_in(&self.headers[..self.count], buf, name)
    }
    /// The method bytes in `buf`, the buffer that was parsed.
    pub fn method_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.method.as_slice(buf)
    }
    /// The request-target bytes in `buf`, the buffer that was parsed.
    pub fn path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.path.as_slice(buf)
    }
    /// The name and value bytes of header `i` in `buf`, the buffer
    /// that was parsed. Panics on a wrong buffer or an out-of-range
    /// index; use `header_slice_checked` for untrusted spans.
    pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) {
        header_slice_at(&self.headers, buf, i)
    }
    // Checked accessor: spans carry no lifetime, so the unchecked
    // form panics on a wrong buffer; this returns None for
    // i >= count, a span past buf.len(), or an off+len overflow.
    pub fn header_slice_checked<'a>(
        &self,
        buf: &'a [u8],
        i: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        header_slice_checked_at(&self.headers, self.count, buf, i)
    }

    #[inline(always)]
    pub(crate) fn head(&self) -> RequestHead {
        RequestHead {
            count: self.count,
            method: self.method,
            path: self.path,
            version: self.version,
        }
    }

    #[inline(always)]
    pub(crate) fn apply_head(&mut self, head: RequestHead) {
        self.count = head.count;
        self.method = head.method;
        self.path = head.path;
        self.version = head.version;
    }
}
/// The output of `parse_response`: spans into the original buffer,
/// never owned copies. `N` is the header capacity; `Response`
/// is `ResponseN<48>`.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseN<const N: usize> {
    /// Number of parsed headers.
    pub count: usize,
    /// Reason-phrase span (may be empty).
    pub reason: Span,
    /// 3-digit HTTP status code (e.g. 200, 404).
    pub code: u16,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub version: u8,
    /// Parsed headers; only the first `count` entries are valid.
    pub headers: [Header; N],
}
/// The default response: capacity 48 headers. Larger
/// capacities use `ResponseN<N>`.
pub type Response = ResponseN<MAX_HEADERS>;
impl<const N: usize> Default for ResponseN<N> {
    fn default() -> Self {
        ResponseN {
            version: 0,
            code: 0,
            reason: Span::default(),
            headers: [Header::default(); N],
            count: 0,
        }
    }
}
impl<const N: usize> ResponseN<N> {
    /// The parsed headers as a slice.
    pub fn headers_slice(&self) -> &[Header] {
        &self.headers[..self.count]
    }
    /// Iterator over `(name, value)` byte-slice pairs in `buf`.
    #[inline]
    pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> {
        HeadersIter { headers: self.headers[..self.count].iter(), buf }
    }
    /// Returns the value bytes of the first header matching `name` ASCII
    /// case-insensitively, or `None` if no header matches.
    #[inline]
    pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        get_header_in(&self.headers[..self.count], buf, name)
    }
    /// The reason-phrase bytes in `buf`, the buffer that was parsed.
    pub fn reason_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        self.reason.as_slice(buf)
    }
    /// The name and value bytes of header `i` in `buf`, the buffer
    /// that was parsed. Panics on a wrong buffer or an out-of-range
    /// index; use `header_slice_checked` for untrusted spans.
    pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) {
        header_slice_at(&self.headers, buf, i)
    }
    /// Checked accessor returning `None` for `i >= count`, a span
    /// past `buf.len()`, or an `off + len` overflow.
    pub fn header_slice_checked<'a>(
        &self,
        buf: &'a [u8],
        i: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        header_slice_checked_at(&self.headers, self.count, buf, i)
    }

    #[inline(always)]
    pub(crate) fn head(&self) -> ResponseHead {
        ResponseHead {
            count: self.count,
            reason: self.reason,
            code: self.code,
            version: self.version,
        }
    }

    #[inline(always)]
    pub(crate) fn apply_head(&mut self, head: ResponseHead) {
        self.count = head.count;
        self.reason = head.reason;
        self.code = head.code;
        self.version = head.version;
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Parse errors. `TooManyHeaders` is parser-internal, not a
/// fourth public verdict: `parse_request` / `parse_response` map it
/// to `Invalid`, and `parse_request_secure` maps it to `TooLarge`
/// only when the parser itself reaches a 49th header line.
pub enum Error {
    Incomplete,
    Invalid,
    TooManyHeaders,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Error::Incomplete => "incomplete HTTP message",
            Error::Invalid => "invalid HTTP syntax",
            Error::TooManyHeaders => "too many HTTP headers",
        })
    }
}
impl core::error::Error for Error {}
/// Resume position for `parse_request_resume`, `parse_response_resume`,
/// and `parse_headers_resume`: where the next call continues. `offset` is
/// the start of the in-progress line (or, in start-line phases, the path
/// or reason-phrase start) and `count` the headers already stored in out.
/// `scan` is the proven frontier inside the in-progress line: bytes before
/// it are already validated and are never rescanned, so a line trickled in
/// byte by byte costs one pass over the line, not one pass per byte.
/// `phase` says what `scan` and `aux` mean: 0 = line start (nothing proven),
/// 1 = inside a header name (`scan` is tchar-proven), 2 = inside a header
/// value (`aux` is the colon position, `scan` is the value frontier),
/// 3 = inside the request line's path (`aux` is the method offset),
/// 4 = inside the response line's reason phrase (`aux` packs version and
/// status code), 5 = inside leading empty lines (`scan > 0` is past the last
/// consumed newline), 6 = inside the request line's method token (`offset` is
/// method start, `scan > offset` is tchar-proven). Fresh is the default value.
/// The caller keeps the same out across calls and only extends the buffer; on
/// Ok or any Err the cursor resets to default.
/// Parser-produced cursors only: a forged cursor is memory-safe (all reads
/// are bounds-checked, count and phase invariants are validated) and
/// mismatched cursor states return `Error::Invalid`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParseCursor {
    pub offset: u32,
    pub count: u32,
    pub scan: u32,
    pub aux: u32,
    pub phase: u8,
}

impl ParseCursor {
    #[inline(always)]
    pub(crate) fn is_fresh(self) -> bool {
        self.offset == 0 && self.phase == 0 && self.count == 0 && self.scan == 0 && self.aux == 0
    }
}

#[inline(always)]
pub(crate) fn headers_as_uninit_mut(
    headers: &mut [Header],
) -> &mut [core::mem::MaybeUninit<Header>] {
    // SAFETY: `MaybeUninit<Header>` has the same layout as `Header`, and
    // internal parsers only ever write initialized `Header` values into it.
    unsafe { core::slice::from_raw_parts_mut(headers.as_mut_ptr().cast(), headers.len()) }
}

pub(crate) use crate::simd::{dispatch_parse, dispatch_parse_headers, dispatch_parse_response};
#[cfg(test)]
pub(crate) use crate::simd::{has_avx2, has_avx512, has_sse42};
pub(crate) use marbhttp_header_secure::FramingState;
pub use marbhttp_header_secure::{
    ConnectionSignals, ParseError, SecureConfig, SecureError, SecureMetadata, SecureOutcome,
    SecureResponseOutcome, SecureResponseStatus, SecureStatus,
};

#[inline(always)]
pub(crate) fn reset_request_head(out: &mut RequestHead) {
    *out = RequestHead::default();
}
#[inline(always)]
pub(crate) fn reset_response_head(out: &mut ResponseHead) {
    *out = ResponseHead::default();
}
pub(crate) fn reset_request<const N: usize>(out: &mut RequestN<N>) {
    out.method = Span::default();
    out.path = Span::default();
    out.version = 0;
    out.count = 0;
}
pub(crate) fn reset_response<const N: usize>(out: &mut ResponseN<N>) {
    out.version = 0;
    out.code = 0;
    out.reason = Span::default();
    out.count = 0;
}

#[inline(always)]
fn parse_capped<T>(
    buf: &[u8],
    out: &mut T,
    parse: impl FnOnce(&[u8], &mut T) -> Result<usize, Error>,
    reset: fn(&mut T),
) -> Result<usize, Error> {
    // The cap bounds the HEAD, not the buffer: dispatch
    // targets see at most the cap prefix, so a big buffer
    // with a small head parses (spans index the head only),
    // while a head that does not complete within the cap is
    // Invalid, never Incomplete.
    let head =
        if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match parse(head, out) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
            reset(out);
            Err(Error::Invalid)
        }
        Err(e) => {
            reset(out);
            Err(e)
        }
        Ok(n) => Ok(n),
    }
}

#[inline(always)]
fn map_syntax_err<T>(res: Result<T, Error>) -> Result<T, Error> {
    match res {
        Err(Error::TooManyHeaders) => Err(Error::Invalid),
        r => r,
    }
}

#[inline(always)]
fn parse_uninit_headers<T>(
    headers: &mut [core::mem::MaybeUninit<Header>],
    parse: impl FnOnce(&mut [core::mem::MaybeUninit<Header>]) -> Result<(T, usize), Error>,
) -> Result<(T, &[Header]), Error> {
    let hcap = headers.len();
    match parse(headers) {
        Ok((val, count)) => {
            assert!(count <= hcap);
            // SAFETY: the parser initialized `0..count` slots in `headers`.
            let init =
                unsafe { core::slice::from_raw_parts(headers.as_ptr().cast::<Header>(), count) };
            Ok((val, init))
        }
        Err(Error::TooManyHeaders) => Err(Error::Invalid),
        Err(e) => Err(e),
    }
}

macro_rules! define_syntax_pipeline {
    (
        head: $Head:ty,
        container: $Container:ident,
        reset_head: $reset_head:ident,
        reset_container: $reset_container:ident,
        dispatch: $dispatch:path,
        dispatch_fused: $dispatch_fused:path,
        scalar_resume: $scalar_resume:ident,
        raw: $raw:ident,
        fused_raw: $fused_raw:ident,
        parse: $parse:ident,
        internal: $internal:ident,
        with_headers: $with_headers:ident,
        with_uninit: $with_uninit:ident,
        internal_fused: $internal_fused:ident,
        resume: $resume:ident,
        resume_slice_scalar: $resume_slice_scalar:ident,
        resume_slice: $resume_slice:ident,
        internal_resume: $internal_resume:ident,
        resume_with_headers: $resume_with_headers:ident,
        parse_doc: $parse_doc:expr,
        with_headers_doc: $with_headers_doc:expr,
        with_uninit_doc: $with_uninit_doc:expr,
        resume_doc: $resume_doc:expr,
        resume_with_headers_doc: $resume_with_headers_doc:expr $(,)?
    ) => {
        #[inline(always)]
        pub(crate) unsafe fn $raw(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [core::mem::MaybeUninit<Header>],
        ) -> Result<usize, Error> {
            parse_capped(buf, head, |h, o| unsafe { $dispatch(h, o, headers) }, $reset_head)
        }

        #[inline(always)]
        pub(crate) unsafe fn $fused_raw(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [core::mem::MaybeUninit<Header>],
            accum: &mut FramingState,
        ) -> Result<usize, Error> {
            parse_capped(
                buf,
                head,
                |h, o| unsafe { $dispatch_fused(h, o, headers, accum) },
                $reset_head,
            )
        }

        #[doc = $parse_doc]
        #[inline]
        pub fn $parse<const N: usize>(buf: &[u8], out: &mut $Container<N>) -> Result<usize, Error> {
            map_syntax_err($internal(buf, out))
        }

        #[inline(always)]
        pub(crate) fn $internal<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
        ) -> Result<usize, Error> {
            let mut head = <$Head>::default();
            let res = unsafe { $raw(buf, &mut head, headers_as_uninit_mut(&mut out.headers)) };
            out.apply_head(head);
            res
        }

        #[doc = $with_headers_doc]
        #[inline]
        pub fn $with_headers(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [Header],
        ) -> Result<usize, Error> {
            map_syntax_err(unsafe { $raw(buf, head, headers_as_uninit_mut(headers)) })
        }

        #[doc = $with_uninit_doc]
        #[inline]
        pub fn $with_uninit<'h>(
            buf: &[u8],
            head: &mut $Head,
            headers: &'h mut [core::mem::MaybeUninit<Header>],
        ) -> Result<(usize, &'h [Header]), Error> {
            parse_uninit_headers(headers, |h| {
                unsafe { $raw(buf, head, h) }.map(|n| (n, head.count))
            })
        }

        #[cfg(test)]
        #[inline]
        pub(crate) fn $internal_fused<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            accum: &mut FramingState,
        ) -> Result<usize, Error> {
            let mut head = <$Head>::default();
            let res = unsafe {
                $fused_raw(buf, &mut head, headers_as_uninit_mut(&mut out.headers), accum)
            };
            out.apply_head(head);
            res
        }

        #[doc = $resume_doc]
        pub fn $resume<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            cursor: &mut ParseCursor,
        ) -> Result<usize, Error> {
            map_syntax_err($internal_resume(buf, out, cursor))
        }

        pub(crate) fn $resume_slice_scalar<H: crate::simd::HeaderSlot>(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [H],
            cursor: &mut ParseCursor,
        ) -> Result<usize, Error> {
            let capped = if buf.len() > crate::simd::MAX_TOTAL {
                &buf[..crate::simd::MAX_TOTAL]
            } else {
                buf
            };
            match $scalar_resume(capped, head, headers, cursor) {
                Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
                    $reset_head(head);
                    *cursor = ParseCursor::default();
                    Err(Error::Invalid)
                }
                Err(Error::Incomplete) => Err(Error::Incomplete),
                Err(e) => {
                    $reset_head(head);
                    *cursor = ParseCursor::default();
                    Err(e)
                }
                Ok(n) => {
                    *cursor = ParseCursor::default();
                    Ok(n)
                }
            }
        }

        pub(crate) fn $resume_slice<H: crate::simd::HeaderSlot>(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [H],
            cursor: &mut ParseCursor,
        ) -> Result<usize, Error> {
            let capped = if buf.len() > crate::simd::MAX_TOTAL {
                &buf[..crate::simd::MAX_TOTAL]
            } else {
                buf
            };
            if cursor.is_fresh() && capped.len() >= 16 {
                match unsafe { $dispatch(capped, head, H::slice_as_uninit_mut(headers)) } {
                    Ok(n) => {
                        *cursor = ParseCursor::default();
                        return Ok(n);
                    }
                    Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
                        $reset_head(head);
                        *cursor = ParseCursor::default();
                        return Err(Error::Invalid);
                    }
                    Err(Error::Incomplete) => {
                        $reset_head(head);
                    }
                    Err(e) => {
                        $reset_head(head);
                        *cursor = ParseCursor::default();
                        return Err(e);
                    }
                }
            }
            $resume_slice_scalar(buf, head, headers, cursor)
        }

        pub(crate) fn $internal_resume<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            cursor: &mut ParseCursor,
        ) -> Result<usize, Error> {
            let mut head = out.head();
            let res = $resume_slice(buf, &mut head, &mut out.headers, cursor);
            match res {
                Ok(n) => {
                    out.apply_head(head);
                    Ok(n)
                }
                Err(Error::Incomplete) => {
                    out.apply_head(head);
                    Err(Error::Incomplete)
                }
                Err(e) => {
                    $reset_container(out);
                    Err(e)
                }
            }
        }

        #[doc = $resume_with_headers_doc]
        pub fn $resume_with_headers(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [Header],
            cursor: &mut ParseCursor,
        ) -> Result<usize, Error> {
            map_syntax_err($resume_slice(buf, head, headers, cursor))
        }
    };
}

define_syntax_pipeline! {
    head: RequestHead,
    container: RequestN,
    reset_head: reset_request_head,
    reset_container: reset_request,
    dispatch: dispatch_parse,
    dispatch_fused: crate::simd::dispatch_parse_fused,
    scalar_resume: scalar_parse_request_resume,
    raw: parse_request_internal_raw,
    fused_raw: parse_request_internal_fused_raw,
    parse: parse_request,
    internal: parse_request_internal,
    with_headers: parse_request_with_headers,
    with_uninit: parse_request_with_uninit_headers,
    internal_fused: parse_request_internal_fused,
    resume: parse_request_resume,
    resume_slice_scalar: parse_request_internal_resume_slice_scalar,
    resume_slice: parse_request_internal_resume_slice,
    internal_resume: parse_request_internal_resume,
    resume_with_headers: parse_request_resume_with_headers,
    parse_doc: "Parses a complete request head into `out`, returning the consumed head length. Syntax only: any token method, ASCII-only path, tchar names, no framing checks (see `parse_request_secure`). On any error `out` is reset (`count == 0`). `Incomplete` when the buffer ends mid-head; `Invalid` on malformed input or on a head that does not complete within 1 MiB (a larger buffer with a small head still parses).",
    with_headers_doc: "Parses a complete request head into `head` and runtime-sized `headers` slice, returning the consumed head length. Syntax only (no framing checks). On any error `head` is reset to default (`count == 0`).",
    with_uninit_doc: "Parses a complete request head into `head` and an uninitialized `headers` slice, returning `(consumed_bytes, initialized_headers)` without pre-zeroing `headers`. On any error `head` is reset to default and no uninitialized slots are exposed.",
    resume_doc: "Resumable form of `parse_request` for a growing buffer: the caller keeps the same `out` across calls and only extends the buffer. Fresh-cursor complete heads use the active SIMD tier; `Incomplete` checkpoints the validated prefix in `out` and `cursor` so continuation calls never rescan completed lines. On any non-`Incomplete` `Err`, `out` and `cursor` reset; on `Ok`, `cursor` resets to default.",
    resume_with_headers_doc: "Resumable form of `parse_request_with_headers` for a growing buffer.",
}

define_syntax_pipeline! {
    head: ResponseHead,
    container: ResponseN,
    reset_head: reset_response_head,
    reset_container: reset_response,
    dispatch: dispatch_parse_response,
    dispatch_fused: crate::simd::dispatch_parse_response_fused,
    scalar_resume: scalar_parse_response_resume,
    raw: parse_response_internal_raw,
    fused_raw: parse_response_internal_fused_raw,
    parse: parse_response,
    internal: parse_response_internal,
    with_headers: parse_response_with_headers,
    with_uninit: parse_response_with_uninit_headers,
    internal_fused: parse_response_internal_fused,
    resume: parse_response_resume,
    resume_slice_scalar: parse_response_internal_resume_slice_scalar,
    resume_slice: parse_response_internal_resume_slice,
    internal_resume: parse_response_internal_resume,
    resume_with_headers: parse_response_resume_with_headers,
    parse_doc: "Parses a complete HTTP/1.x response head into `out`, returning the consumed head length. Reuses the SIMD/SWAR header scanner for full performance on HTTP responses. On any error `out` is reset (`count == 0`). `Incomplete` when the buffer ends mid-head; `Invalid` on malformed input or on a head that does not complete within 1 MiB (a larger buffer with a small head still parses).",
    with_headers_doc: "Parses a complete HTTP/1.x response head into `head` and runtime-sized `headers` slice, returning the consumed head length. On any error `head` is reset to default (`count == 0`).",
    with_uninit_doc: "Parses a complete HTTP/1.x response head into `head` and an uninitialized `headers` slice, returning `(consumed_bytes, initialized_headers)` without pre-zeroing `headers`. On any error `head` is reset to default and no uninitialized slots are exposed.",
    resume_doc: "Resumable form of `parse_response` for a growing buffer: the caller keeps the same `out` across calls and only extends the buffer. Fresh-cursor complete heads use the active SIMD tier; `Incomplete` checkpoints the validated prefix in `out` and `cursor` so continuation calls never rescan completed lines. On any non-`Incomplete` `Err`, `out` and `cursor` reset; on `Ok`, `cursor` resets to default.",
    resume_with_headers_doc: "Resumable form of `parse_response_with_headers` for a growing buffer.",
}

#[inline(always)]
fn parse_headers_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    let head =
        if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match unsafe { dispatch_parse_headers(head, headers) } {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => Err(Error::Invalid),
        r => map_syntax_err(r),
    }
}

/// Parses a standalone HTTP/1.x header block (such as chunked trailers or
/// multipart headers) terminated by CRLF or LF into `out`, returning
/// `(consumed_bytes, header_count)`.
///
/// Enforces the 1 MiB `MAX_TOTAL` cap (an unterminated block larger than
/// 1 MiB returns `Err(Error::Invalid)`) and maps header-cap overflow to
/// `Err(Error::Invalid)` to match `parse_request` and `parse_response`.
#[inline]
pub fn parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    parse_headers_raw(buf, headers_as_uninit_mut(out))
}

/// Parses a standalone HTTP/1.x header block into an uninitialized `out` slice,
/// returning `(consumed_bytes, initialized_headers)` without pre-zeroing `out`.
///
/// Enforces the 1 MiB `MAX_TOTAL` cap and maps header-cap overflow to
/// `Err(Error::Invalid)`. On any error no uninitialized slots are exposed.
#[inline]
pub fn parse_headers_uninit<'h>(
    buf: &[u8],
    out: &'h mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, &'h [Header]), Error> {
    parse_uninit_headers(out, |h| parse_headers_raw(buf, h))
}

/// Opt-in syntax leniency configuration for `span` parsers (all flags default to `false`).
/// Default configuration routes directly to the strict SIMD/SWAR fast paths with zero overhead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpanConfig {
    pub allow_spaces_after_header_name_in_responses: bool,
    pub allow_obsolete_multiline_headers_in_responses: bool,
    pub allow_multiple_spaces_in_request_line_delimiters: bool,
    pub allow_multiple_spaces_in_response_status_delimiters: bool,
    pub allow_space_before_first_header_name: bool,
    pub ignore_invalid_headers_in_responses: bool,
    pub ignore_invalid_headers_in_requests: bool,
    pub allow_relaxed_header_values: bool,
}
macro_rules! span_config_setters { ($($fn_name:ident($field:ident)),* $(,)?) => { $(#[inline(always)] pub const fn $fn_name(mut self, v: bool) -> Self { self.$field = v; self })* }; }
impl SpanConfig {
    /// Creates a new strict-by-default `SpanConfig` (identical to `Default::default()`).
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            allow_spaces_after_header_name_in_responses: false,
            allow_obsolete_multiline_headers_in_responses: false,
            allow_multiple_spaces_in_request_line_delimiters: false,
            allow_multiple_spaces_in_response_status_delimiters: false,
            allow_space_before_first_header_name: false,
            ignore_invalid_headers_in_responses: false,
            ignore_invalid_headers_in_requests: false,
            allow_relaxed_header_values: false,
        }
    }
    span_config_setters!(
        with_allow_spaces_after_header_name_in_responses(
            allow_spaces_after_header_name_in_responses
        ),
        with_allow_obsolete_multiline_headers_in_responses(
            allow_obsolete_multiline_headers_in_responses
        ),
        with_allow_multiple_spaces_in_request_line_delimiters(
            allow_multiple_spaces_in_request_line_delimiters
        ),
        with_allow_multiple_spaces_in_response_status_delimiters(
            allow_multiple_spaces_in_response_status_delimiters
        ),
        with_allow_space_before_first_header_name(allow_space_before_first_header_name),
        with_ignore_invalid_headers_in_responses(ignore_invalid_headers_in_responses),
        with_ignore_invalid_headers_in_requests(ignore_invalid_headers_in_requests),
        with_allow_relaxed_header_values(allow_relaxed_header_values)
    );
    #[inline(always)]
    const fn is_default(&self) -> bool {
        !(self.allow_spaces_after_header_name_in_responses
            || self.allow_obsolete_multiline_headers_in_responses
            || self.allow_multiple_spaces_in_request_line_delimiters
            || self.allow_multiple_spaces_in_response_status_delimiters
            || self.allow_space_before_first_header_name
            || self.ignore_invalid_headers_in_responses
            || self.ignore_invalid_headers_in_requests
            || self.allow_relaxed_header_values)
    }
    #[inline(always)]
    const fn has_header_body_leniency(&self, is_response: bool) -> bool {
        self.allow_relaxed_header_values
            || if is_response {
                self.allow_spaces_after_header_name_in_responses
                    || self.allow_obsolete_multiline_headers_in_responses
                    || self.ignore_invalid_headers_in_responses
            } else {
                self.ignore_invalid_headers_in_requests
            }
    }
    #[inline(always)]
    const fn from_secure_response(cfg: &SecureConfig) -> Self {
        Self::new()
            .with_allow_spaces_after_header_name_in_responses(
                cfg.allow_spaces_after_response_header_name,
            )
            .with_allow_multiple_spaces_in_response_status_delimiters(
                cfg.allow_multiple_spaces_in_response_status,
            )
            .with_allow_relaxed_header_values(cfg.allow_relaxed_response_header_values)
    }
}
impl From<&crate::ParserConfig> for SpanConfig {
    #[inline]
    fn from(c: &crate::ParserConfig) -> Self {
        Self {
            allow_spaces_after_header_name_in_responses: c
                .allow_spaces_after_header_name_in_responses,
            allow_obsolete_multiline_headers_in_responses: c
                .allow_obsolete_multiline_headers_in_responses,
            allow_multiple_spaces_in_request_line_delimiters: c
                .allow_multiple_spaces_in_request_line_delimiters,
            allow_multiple_spaces_in_response_status_delimiters: c
                .allow_multiple_spaces_in_response_status_delimiters,
            allow_space_before_first_header_name: c.allow_space_before_first_header_name,
            ignore_invalid_headers_in_responses: c.ignore_invalid_headers_in_responses,
            ignore_invalid_headers_in_requests: c.ignore_invalid_headers_in_requests,
            allow_relaxed_header_values: false,
        }
    }
}

#[inline(always)]
fn is_val_byte(b: u8, relaxed: bool) -> bool {
    if relaxed {
        b != 0 && b != b'\r' && b != b'\n'
    } else {
        b == b'\t' || (b >= 0x20 && b != 0x7f)
    }
}
#[inline(always)]
fn consume_eol_scalar(buf: &[u8], pos: usize) -> Result<usize, Error> {
    if pos >= buf.len() {
        return Err(Error::Incomplete);
    }
    match buf[pos] {
        b'\r' => {
            if pos + 1 >= buf.len() {
                Err(Error::Incomplete)
            } else if buf[pos + 1] == b'\n' {
                Ok(pos + 2)
            } else {
                Err(Error::Invalid)
            }
        }
        b'\n' => Ok(pos + 1),
        _ => Err(Error::Invalid),
    }
}
fn skip_to_eol_scalar(buf: &[u8], mut pos: usize) -> Result<usize, Error> {
    while pos < buf.len() && buf[pos] != b'\r' && buf[pos] != b'\n' {
        pos += 1;
    }
    consume_eol_scalar(buf, pos)
}
fn parse_request_line_cfg(buf: &[u8], multi_sp: bool) -> Result<(Span, Span, u8, usize), Error> {
    if !multi_sp {
        return parse_request_line(buf, 0);
    }
    let (method, mut pstart) = request_line_prefix(buf, 0)?;
    while pstart < buf.len() && buf[pstart] == b' ' {
        pstart += 1;
    }
    if pstart >= buf.len() {
        return Err(Error::Incomplete);
    }
    let pend = match path_scan(buf, pstart) {
        PathScan::Space(p) if p > pstart => p,
        PathScan::Eof => return Err(Error::Incomplete),
        _ => return Err(Error::Invalid),
    };
    let mut vpos = pend + 1;
    while vpos < buf.len() && buf[vpos] == b' ' {
        vpos += 1;
    }
    if vpos >= buf.len() {
        return Err(Error::Incomplete);
    }
    let (ver, next) = version_and_crlf(buf, vpos)?;
    Ok((method, Span { off: pstart as u32, len: (pend - pstart) as u32 }, ver, next))
}
fn parse_response_line_cfg(
    buf: &[u8],
    multi_sp: bool,
    relaxed: bool,
) -> Result<(u8, u16, Span, usize), Error> {
    if !multi_sp && !relaxed {
        return parse_response_line(buf, 0);
    }
    let mut pos = skip_leading_empty_lines(buf, 0)?;
    let ver = parse_http_version(buf, pos)?;
    pos += 8;
    if pos >= buf.len() {
        return Err(Error::Incomplete);
    }
    if buf[pos] != b' ' {
        return Err(Error::Invalid);
    }
    pos += 1;
    if multi_sp {
        while pos < buf.len() && buf[pos] == b' ' {
            pos += 1;
        }
    }
    if pos + 3 > buf.len() {
        return Err(if buf[pos..].iter().any(|&b| !b.is_ascii_digit()) {
            Error::Invalid
        } else {
            Error::Incomplete
        });
    }
    let code = parse_status_code_3(buf[pos], buf[pos + 1], buf[pos + 2]).ok_or(Error::Invalid)?;
    pos += 3;
    if pos >= buf.len() {
        return Err(Error::Incomplete);
    }
    if buf[pos] != b' ' {
        return Ok((ver, code, Span { off: pos as u32, len: 0 }, consume_eol_scalar(buf, pos)?));
    }
    pos += 1;
    if multi_sp {
        while pos < buf.len() && buf[pos] == b' ' {
            pos += 1;
        }
    }
    let rstart = pos;
    while pos < buf.len() && buf[pos] != b'\r' && buf[pos] != b'\n' {
        if !is_val_byte(buf[pos], relaxed) {
            return Err(Error::Invalid);
        }
        pos += 1;
    }
    Ok((
        ver,
        code,
        Span { off: rstart as u32, len: (pos - rstart) as u32 },
        consume_eol_scalar(buf, pos)?,
    ))
}
fn parse_headers_cfg_step(
    buf: &[u8],
    mut pos: usize,
    dst: &mut [core::mem::MaybeUninit<Header>],
    mut count: usize,
    cfg: &SpanConfig,
    is_response: bool,
    mut cursor: Option<&mut ParseCursor>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if count == 0 && cfg.allow_space_before_first_header_name {
        while pos < total && (buf[pos] == b' ' || buf[pos] == b'\t') {
            pos += 1;
        }
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos] == b'\r' || buf[pos] == b'\n' {
            return Ok((consume_eol_scalar(buf, pos)?, 0));
        }
    }
    if !cfg.has_header_body_leniency(is_response) && cursor.is_none() && count == 0 {
        let (sub_end, n) = unsafe { dispatch_parse_headers(&buf[pos..], dst) }?;
        if pos > 0 {
            // SAFETY: dispatch_parse_headers initialized slots 0..n.
            for h in
                unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<Header>(), n) }
            {
                h.name.off += pos as u32;
                h.value.off += pos as u32;
            }
        }
        return Ok((pos + sub_end, n));
    }
    let (sp_after, fold, ignore, relaxed) = if is_response {
        (
            cfg.allow_spaces_after_header_name_in_responses,
            cfg.allow_obsolete_multiline_headers_in_responses,
            cfg.ignore_invalid_headers_in_responses,
            cfg.allow_relaxed_header_values,
        )
    } else {
        (false, false, cfg.ignore_invalid_headers_in_requests, cfg.allow_relaxed_header_values)
    };
    loop {
        if let Some(c) = cursor.as_deref_mut() {
            *c = ParseCursor { offset: pos as u32, count: count as u32, scan: 0, aux: 0, phase: 1 };
        }
        if pos >= total {
            return Err(Error::Incomplete);
        }
        let b0 = buf[pos];
        if b0 == b'\r' || b0 == b'\n' {
            return Ok((consume_eol_scalar(buf, pos)?, count));
        }
        if fold && (b0 == b' ' || b0 == b'\t') {
            if count == 0 {
                if ignore {
                    pos = skip_to_eol_scalar(buf, pos)?;
                    continue;
                }
                return Err(Error::Invalid);
            }
            let mut p = pos;
            while p < total && buf[p] != b'\r' && buf[p] != b'\n' {
                if !is_val_byte(buf[p], relaxed) {
                    if ignore {
                        pos = skip_to_eol_scalar(buf, p)?;
                        break;
                    }
                    return Err(Error::Invalid);
                }
                p += 1;
            }
            if p >= total {
                return Err(Error::Incomplete);
            }
            if buf[p] != b'\r' && buf[p] != b'\n' {
                continue;
            }
            let (next, mut vend) = (consume_eol_scalar(buf, p)?, p);
            while vend > pos && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') {
                vend -= 1;
            }
            // SAFETY: count > 0 and slots 0..count were initialized before reaching obs-fold.
            let prev = &mut unsafe { dst[count - 1].assume_init_mut() }.value;
            if prev.len == 0 {
                let mut vs = pos;
                while vs < vend && (buf[vs] == b' ' || buf[vs] == b'\t') {
                    vs += 1;
                }
                *prev = Span { off: vs as u32, len: (vend - vs) as u32 };
            } else if vend > prev.off as usize {
                prev.len = (vend - prev.off as usize) as u32;
            }
            pos = next;
            continue;
        }
        let (nstart, mut p) = (pos, pos);
        while p < total && crate::TOKEN_MAP[buf[p] as usize] {
            p += 1;
        }
        let nend = p;
        if sp_after {
            while p < total && (buf[p] == b' ' || buf[p] == b'\t') {
                p += 1;
            }
        }
        if p >= total {
            return Err(Error::Incomplete);
        }
        if buf[p] != b':' || nend == nstart {
            if ignore {
                pos = skip_to_eol_scalar(buf, p)?;
                continue;
            }
            return Err(Error::Invalid);
        }
        p += 1;
        while p < total && (buf[p] == b' ' || buf[p] == b'\t') {
            p += 1;
        }
        let (vstart, mut bad_val) = (p, false);
        while p < total && buf[p] != b'\r' && buf[p] != b'\n' {
            if !is_val_byte(buf[p], relaxed) {
                bad_val = true;
                break;
            }
            p += 1;
        }
        if bad_val {
            if ignore {
                pos = skip_to_eol_scalar(buf, p)?;
                continue;
            }
            return Err(Error::Invalid);
        }
        let (next, mut vend) = (consume_eol_scalar(buf, p)?, p);
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') {
            vend -= 1;
        }
        if count >= dst.len() {
            return Err(Error::TooManyHeaders);
        }
        dst[count].write(Header {
            name: Span { off: nstart as u32, len: (nend - nstart) as u32 },
            value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
        });
        count += 1;
        pos = next;
    }
}

fn parse_head_cfg_core(
    buf: &[u8],
    dst: &mut [core::mem::MaybeUninit<Header>],
    mut cursor: Option<&mut ParseCursor>,
    cfg: &SpanConfig,
    is_response: bool,
    parse_line: impl FnOnce(&[u8]) -> Result<usize, Error>,
) -> Result<(usize, usize), Error> {
    let head =
        if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    let res = (|| {
        let (pos, count) = match cursor.as_deref() {
            None => (parse_line(head)?, 0usize),
            Some(c) if c.is_fresh() => (parse_line(head)?, 0usize),
            Some(c)
                if c.phase == 1
                    && (c.count as usize) <= dst.len()
                    && (c.offset as usize) <= head.len() =>
            {
                (c.offset as usize, c.count as usize)
            }
            Some(_) => return Err(Error::Invalid),
        };
        parse_headers_cfg_step(head, pos, dst, count, cfg, is_response, cursor.as_deref_mut())
    })();
    match res {
        Ok(r) => {
            if let Some(c) = cursor {
                *c = ParseCursor::default();
            }
            Ok(r)
        }
        Err(Error::Incomplete) if buf.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete),
        Err(e) => {
            if let Some(c) = cursor {
                *c = ParseCursor::default();
            }
            Err(if e == Error::Incomplete { Error::Invalid } else { e })
        }
    }
}

fn parse_req_cfg_inner<const N: usize>(
    buf: &[u8],
    out: &mut RequestN<N>,
    cursor: Option<&mut ParseCursor>,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    let (mut m, mut p, mut v) = if cursor.as_deref().is_none_or(|c| c.is_fresh()) {
        (Span::default(), Span::default(), 0u8)
    } else {
        (out.method, out.path, out.version)
    };
    let is_res = cursor.is_some();
    match map_syntax_err(parse_head_cfg_core(
        buf,
        headers_as_uninit_mut(&mut out.headers),
        cursor,
        cfg,
        false,
        |h| {
            let (mm, pp, vv, pos) =
                parse_request_line_cfg(h, cfg.allow_multiple_spaces_in_request_line_delimiters)?;
            m = mm;
            p = pp;
            v = vv;
            Ok(pos)
        },
    )) {
        Ok((end, cnt)) => {
            out.method = m;
            out.path = p;
            out.version = v;
            out.count = cnt;
            Ok(end)
        }
        Err(Error::Incomplete) if is_res => {
            out.method = m;
            out.path = p;
            out.version = v;
            Err(Error::Incomplete)
        }
        Err(e) => {
            reset_request(out);
            Err(e)
        }
    }
}
/// Parses an HTTP/1.x request head using opt-in [`SpanConfig`] leniency toggles (default routes to [`parse_request`]).
pub fn parse_request_with_config<const N: usize>(
    buf: &[u8],
    out: &mut RequestN<N>,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    if cfg.is_default() {
        parse_request(buf, out)
    } else {
        parse_req_cfg_inner(buf, out, None, cfg)
    }
}
/// Resumable form of [`parse_request_with_config`] for a growing buffer.
pub fn parse_request_resume_with_config<const N: usize>(
    buf: &[u8],
    out: &mut RequestN<N>,
    cursor: &mut ParseCursor,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    if cfg.is_default() {
        return parse_request_resume(buf, out, cursor);
    }
    let r = parse_req_cfg_inner(buf, out, Some(cursor), cfg);
    if matches!(r, Err(Error::Incomplete)) {
        out.count = cursor.count as usize;
    }
    r
}
fn parse_resp_cfg_inner(
    buf: &[u8],
    head: &mut ResponseHead,
    headers: &mut [core::mem::MaybeUninit<Header>],
    cursor: Option<&mut ParseCursor>,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    let (mut v, mut c, mut r) = if cursor.as_deref().is_none_or(|c| c.is_fresh()) {
        (0u8, 0u16, Span::default())
    } else {
        (head.version, head.code, head.reason)
    };
    let is_res = cursor.is_some();
    match parse_head_cfg_core(buf, headers, cursor, cfg, true, |h| {
        let (vv, cc, rr, pos) = parse_response_line_cfg(
            h,
            cfg.allow_multiple_spaces_in_response_status_delimiters,
            cfg.allow_relaxed_header_values,
        )?;
        v = vv;
        c = cc;
        r = rr;
        Ok(pos)
    }) {
        Ok((end, cnt)) => {
            head.version = v;
            head.code = c;
            head.reason = r;
            head.count = cnt;
            Ok(end)
        }
        Err(Error::Incomplete) if is_res => {
            head.version = v;
            head.code = c;
            head.reason = r;
            Err(Error::Incomplete)
        }
        Err(e) => {
            reset_response_head(head);
            Err(e)
        }
    }
}
fn parse_response_with_config_raw(
    buf: &[u8],
    head: &mut ResponseHead,
    headers: &mut [core::mem::MaybeUninit<Header>],
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    parse_resp_cfg_inner(buf, head, headers, None, cfg)
}
fn parse_response_resume_with_config_raw(
    buf: &[u8],
    head: &mut ResponseHead,
    headers: &mut [Header],
    cursor: &mut ParseCursor,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    let r = parse_resp_cfg_inner(buf, head, headers_as_uninit_mut(headers), Some(cursor), cfg);
    if matches!(r, Err(Error::Incomplete)) {
        head.count = cursor.count as usize;
    }
    r
}
/// Parses an HTTP/1.x response head using opt-in [`SpanConfig`] leniency toggles (default routes to [`parse_response`]).
pub fn parse_response_with_config<const N: usize>(
    buf: &[u8],
    out: &mut ResponseN<N>,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    if cfg.is_default() {
        return parse_response(buf, out);
    }
    let mut head = ResponseHead::default();
    let r = map_syntax_err(parse_response_with_config_raw(
        buf,
        &mut head,
        headers_as_uninit_mut(&mut out.headers),
        cfg,
    ));
    if r.is_err() {
        reset_response(out);
    } else {
        out.apply_head(head);
    }
    r
}
/// Resumable form of [`parse_response_with_config`] for a growing buffer.
pub fn parse_response_resume_with_config<const N: usize>(
    buf: &[u8],
    out: &mut ResponseN<N>,
    cursor: &mut ParseCursor,
    cfg: &SpanConfig,
) -> Result<usize, Error> {
    if cfg.is_default() {
        return parse_response_resume(buf, out, cursor);
    }
    let mut head = out.head();
    let r = map_syntax_err(parse_response_resume_with_config_raw(
        buf,
        &mut head,
        &mut out.headers,
        cursor,
        cfg,
    ));
    if matches!(r, Err(Error::Invalid | Error::TooManyHeaders)) {
        reset_response(out);
    } else {
        out.apply_head(head);
    }
    r
}
/// Parses a standalone HTTP/1.x header block using opt-in [`SpanConfig`] leniency toggles (default routes to [`parse_headers`]).
pub fn parse_headers_with_config(
    buf: &[u8],
    out: &mut [Header],
    cfg: &SpanConfig,
) -> Result<(usize, usize), Error> {
    if cfg.is_default() {
        parse_headers(buf, out)
    } else {
        map_syntax_err(parse_head_cfg_core(
            buf,
            headers_as_uninit_mut(out),
            None,
            cfg,
            cfg.allow_spaces_after_header_name_in_responses
                || cfg.allow_obsolete_multiline_headers_in_responses
                || cfg.ignore_invalid_headers_in_responses,
            |_| Ok(0),
        ))
    }
}
/// Resumable form of [`parse_headers_with_config`] for a growing buffer.
pub fn parse_headers_resume_with_config(
    buf: &[u8],
    out: &mut [Header],
    cursor: &mut ParseCursor,
    cfg: &SpanConfig,
) -> Result<(usize, usize), Error> {
    if cfg.is_default() {
        parse_headers_resume(buf, out, cursor)
    } else {
        map_syntax_err(parse_head_cfg_core(
            buf,
            headers_as_uninit_mut(out),
            Some(cursor),
            cfg,
            cfg.allow_spaces_after_header_name_in_responses
                || cfg.allow_obsolete_multiline_headers_in_responses
                || cfg.ignore_invalid_headers_in_responses,
            |_| Ok(0),
        ))
    }
}

/// Resumable form of `parse_headers` for a growing buffer: the caller keeps
/// the same `out` slice and `cursor` across calls and only extends `buf`.
/// `Incomplete` preserves completed headers in `out[..cursor.count]` and
/// checkpoints the proven frontier in `cursor`. On `Ok` or any
/// non-`Incomplete` `Err`, `cursor` resets to default.
pub fn parse_headers_resume(
    buf: &[u8],
    out: &mut [Header],
    cursor: &mut ParseCursor,
) -> Result<(usize, usize), Error> {
    let head =
        if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    if cursor.is_fresh() && head.len() >= 32 {
        match unsafe { dispatch_parse_headers(head, headers_as_uninit_mut(out)) } {
            Ok(r) => {
                *cursor = ParseCursor::default();
                return Ok(r);
            }
            Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
                *cursor = ParseCursor::default();
                return Err(Error::Invalid);
            }
            Err(Error::Incomplete) => {}
            Err(e) => {
                *cursor = ParseCursor::default();
                return map_syntax_err(Err(e));
            }
        }
    }
    let pos = cursor.offset as usize;
    let count = cursor.count as usize;
    match crate::simd::swar_parse_headers_resume(head, pos, out, cursor, count) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
            *cursor = ParseCursor::default();
            Err(Error::Invalid)
        }
        Err(Error::Incomplete) => Err(Error::Incomplete),
        r => {
            *cursor = ParseCursor::default();
            map_syntax_err(r)
        }
    }
}

#[cfg(any(
    test,
    not(any(
        target_arch = "aarch64",
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            any(target_feature = "sse4.2", target_feature = "avx2")
        )
    ))
))]
mod scalar_fallback {
    use super::*;

    macro_rules! def_scalar_pair {
        ($fn_plain:ident, $fn_fused:ident, $fn_acc:ident, $Head:ty, $reset:ident, $line:ident, ($a:ident, $b:ident, $c:ident, $pos:ident) => |$o:ident| $set:block) => {
            #[cold]
            #[inline(never)]
            pub(crate) unsafe fn $fn_plain(
                buf: &[u8],
                out: &mut $Head,
                headers: &mut [core::mem::MaybeUninit<Header>],
            ) -> Result<usize, Error> {
                unsafe { $fn_acc::<false>(buf, out, headers, None) }
            }
            #[cold]
            #[inline(never)]
            pub(crate) unsafe fn $fn_fused(
                buf: &[u8],
                out: &mut $Head,
                headers: &mut [core::mem::MaybeUninit<Header>],
                accum: &mut FramingState,
            ) -> Result<usize, Error> {
                unsafe { $fn_acc::<true>(buf, out, headers, Some(accum)) }
            }
            #[inline(always)]
            unsafe fn $fn_acc<const FUSED: bool>(
                buf: &[u8],
                out: &mut $Head,
                headers: &mut [core::mem::MaybeUninit<Header>],
                accum: Option<&mut FramingState>,
            ) -> Result<usize, Error> {
                let r = (|| {
                    let ($a, $b, $c, $pos) = $line(buf, 0)?;
                    let $o = &mut *out;
                    let ver = $set;
                    let (end, count) = crate::simd::swar_parse_headers_into_const::<FUSED>(
                        buf, $pos, ver, headers, accum,
                    )?;
                    $o.count = count;
                    Ok(end)
                })();
                if r.is_err() {
                    $reset(out);
                }
                r
            }
        };
    }
    def_scalar_pair!(scalar_parse_request, scalar_parse_request_fused, scalar_parse_request_accum, RequestHead, reset_request_head, parse_request_line,
        (m, p, v, pos) => |o| { o.method = m; o.path = p; o.version = v; v });
    def_scalar_pair!(scalar_parse_response, scalar_parse_response_fused, scalar_parse_response_accum, ResponseHead, reset_response_head, parse_response_line,
        (v, c, r, pos) => |o| { o.version = v; o.code = c; o.reason = r; v });
}
#[cfg(any(
    test,
    not(any(
        target_arch = "aarch64",
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            any(target_feature = "sse4.2", target_feature = "avx2")
        )
    ))
))]
pub(crate) use scalar_fallback::{
    scalar_parse_request, scalar_parse_request_fused, scalar_parse_response,
    scalar_parse_response_fused,
};

#[inline(always)]
fn finish_resume_headers<H: crate::simd::HeaderSlot>(
    buf: &[u8],
    pos: usize,
    headers: &mut [H],
    cursor: &mut ParseCursor,
    count: usize,
    out_count: &mut usize,
) -> Result<usize, Error> {
    match crate::simd::swar_parse_headers_resume(buf, pos, headers, cursor, count) {
        Ok((end, count)) => {
            *out_count = count;
            Ok(end)
        }
        Err(Error::Incomplete) => {
            *out_count = cursor.count as usize;
            Err(Error::Incomplete)
        }
        Err(e) => Err(e),
    }
}

#[inline(always)]
fn resume_headers_tail<H: crate::simd::HeaderSlot>(
    buf: &[u8],
    pos: usize,
    headers: &mut [H],
    cursor: &mut ParseCursor,
    out_count: &mut usize,
) -> Result<usize, Error> {
    *out_count = 0;
    *cursor = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, phase: 0 };
    finish_resume_headers(buf, pos, headers, cursor, 0, out_count)
}

pub(crate) fn scalar_parse_request_resume<H: crate::simd::HeaderSlot>(
    buf: &[u8],
    out: &mut RequestHead,
    headers: &mut [H],
    cursor: &mut ParseCursor,
) -> Result<usize, Error> {
    if cursor.count as usize > headers.len() || cursor.phase == 4 || cursor.phase > 6 {
        return Err(Error::Invalid);
    }
    if cursor.phase == 3 || cursor.phase == 5 || cursor.phase == 6 || cursor.offset == 0 {
        if cursor.phase != 3 {
            let (method_span, pstart) = if cursor.phase == 5 {
                let mstart = skip_leading_empty_lines_resume(buf, cursor)?;
                request_line_method_from(buf, mstart, mstart, cursor)?
            } else if cursor.phase == 6 {
                request_line_method_resume(buf, cursor)?
            } else {
                if !cursor.is_fresh() {
                    return Err(Error::Invalid);
                }
                reset_request_head(out);
                let mstart = skip_leading_empty_lines_from(buf, 0, cursor)?;
                request_line_method_from(buf, mstart, mstart, cursor)?
            };
            *cursor = ParseCursor {
                offset: pstart as u32,
                count: 0,
                scan: pstart as u32,
                aux: method_span.off,
                phase: 3,
            };
        }
        let (method_span, path_span, version_val, pos) = request_line_path_resume(buf, cursor)?;
        out.method = method_span;
        out.path = path_span;
        out.version = version_val;
        return resume_headers_tail(buf, pos, headers, cursor, &mut out.count);
    }
    finish_resume_headers(
        buf,
        cursor.offset as usize,
        headers,
        cursor,
        cursor.count as usize,
        &mut out.count,
    )
}

pub(crate) fn scalar_parse_response_resume<H: crate::simd::HeaderSlot>(
    buf: &[u8],
    out: &mut ResponseHead,
    headers: &mut [H],
    cursor: &mut ParseCursor,
) -> Result<usize, Error> {
    if cursor.count as usize > headers.len() || cursor.phase == 3 || cursor.phase > 5 {
        return Err(Error::Invalid);
    }
    if cursor.phase == 4 || cursor.phase == 5 || cursor.offset == 0 {
        let (version_val, code, reason_span, pos) = if cursor.phase == 4 {
            response_line_reason_resume(buf, cursor)?
        } else {
            let start = if cursor.phase == 5 {
                skip_leading_empty_lines_resume(buf, cursor)?
            } else {
                if !cursor.is_fresh() {
                    return Err(Error::Invalid);
                }
                reset_response_head(out);
                skip_leading_empty_lines_from(buf, 0, cursor)?
            };
            if start > 0 {
                *cursor = ParseCursor { offset: 0, count: 0, scan: start as u32, aux: 0, phase: 5 };
            }
            match response_line_prefix_after_empty_lines(buf, start)? {
                ResponseLinePrefix::Done(v, c, r, p) => (v, c, r, p),
                ResponseLinePrefix::Reason(v, c, reason_start) => {
                    *cursor = ParseCursor {
                        offset: reason_start as u32,
                        count: 0,
                        scan: reason_start as u32,
                        aux: ((v as u32) << 16) | (c as u32),
                        phase: 4,
                    };
                    response_line_reason_resume(buf, cursor)?
                }
            }
        };
        out.version = version_val;
        out.code = code;
        out.reason = reason_span;
        return resume_headers_tail(buf, pos, headers, cursor, &mut out.count);
    }
    finish_resume_headers(
        buf,
        cursor.offset as usize,
        headers,
        cursor,
        cursor.count as usize,
        &mut out.count,
    )
}

// --- Start lines (request & response) ---

// Counts leading CRLF/LF empty lines, stopping at the first
// non-terminator byte or a lone CR. Stops after limit+1, so a
// 64 KiB block of '\n' costs O(limit).
pub(crate) fn count_leading_empty_lines(buf: &[u8], limit: usize) -> usize {
    let mut pos = 0usize;
    let mut n = 0usize;
    while pos < buf.len() && n <= limit {
        if buf[pos] == b'\r' {
            if pos + 1 < buf.len() && buf[pos + 1] == b'\n' {
                n += 1;
                pos += 2;
            } else {
                break;
            }
        } else if buf[pos] == b'\n' {
            n += 1;
            pos += 1;
        } else {
            break;
        }
    }
    n
}

// Fast known-method dispatch using a pre-loaded 4-byte word `w4`
// (for non-`GET ` methods). Caller guarantees `buf.len() - pos >= 4`.
#[inline(always)]
fn match_known_method_from_w4(buf: &[u8], pos: usize, w4: u32) -> Option<(usize, usize)> {
    const PUT_SP: u32 = u32::from_le_bytes(*b"PUT ");
    const POST4: u32 = u32::from_le_bytes(*b"POST");
    const HEAD4: u32 = u32::from_le_bytes(*b"HEAD");
    const DELE4: u32 = u32::from_le_bytes(*b"DELE");
    const PATC4: u32 = u32::from_le_bytes(*b"PATC");
    const TRAC4: u32 = u32::from_le_bytes(*b"TRAC");
    const OPTI4: u32 = u32::from_le_bytes(*b"OPTI");
    const CONN4: u32 = u32::from_le_bytes(*b"CONN");

    const POST_SP: u64 = u64::from_le_bytes(*b"POST \0\0\0");
    const HEAD_SP: u64 = u64::from_le_bytes(*b"HEAD \0\0\0");
    const PATCH_SP: u64 = u64::from_le_bytes(*b"PATCH \0\0");
    const TRACE_SP: u64 = u64::from_le_bytes(*b"TRACE \0\0");
    const DELETE_SP: u64 = u64::from_le_bytes(*b"DELETE \0");
    const OPTIONS_SP: u64 = u64::from_le_bytes(*b"OPTIONS ");
    const CONNECT_SP: u64 = u64::from_le_bytes(*b"CONNECT ");

    const MASK5: u64 = 0x0000_00FF_FFFF_FFFF;
    const MASK6: u64 = 0x0000_FFFF_FFFF_FFFF;
    const MASK7: u64 = 0x00FF_FFFF_FFFF_FFFF;

    let rem = buf.len() - pos;
    if rem >= 8 {
        // SAFETY: rem >= 8, so pos..pos+8 is in bounds.
        let w8 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
        return match w4 {
            POST4 if (w8 & MASK5) == POST_SP => Some((4, 5)),
            HEAD4 if (w8 & MASK5) == HEAD_SP => Some((4, 5)),
            PUT_SP => Some((3, 4)),
            DELE4 if (w8 & MASK7) == DELETE_SP => Some((6, 7)),
            PATC4 if (w8 & MASK6) == PATCH_SP => Some((5, 6)),
            TRAC4 if (w8 & MASK6) == TRACE_SP => Some((5, 6)),
            OPTI4 if w8 == OPTIONS_SP => Some((7, 8)),
            CONN4 if w8 == CONNECT_SP => Some((7, 8)),
            _ => None,
        };
    }
    match w4 {
        PUT_SP => Some((3, 4)),
        POST4 | HEAD4 if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5)),
        PATC4 if rem >= 6 && buf[pos + 4] == b'H' && buf[pos + 5] == b' ' => Some((5, 6)),
        TRAC4 if rem >= 6 && buf[pos + 4] == b'E' && buf[pos + 5] == b' ' => Some((5, 6)),
        DELE4
            if rem >= 7 && buf[pos + 4] == b'T' && buf[pos + 5] == b'E' && buf[pos + 6] == b' ' =>
        {
            Some((6, 7))
        }
        _ => None,
    }
}

#[inline(always)]
pub(crate) fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    let rem = buf.len() - pos;
    if rem < 4 {
        return None;
    }
    // SAFETY: rem >= 4, so pos..pos+4 is in bounds.
    let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
    if w4 == GET_SP {
        return Some((3, 4));
    }
    match_known_method_from_w4(buf, pos, w4)
}

#[inline(always)]
fn method_token_len_slow(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut end = pos;
    while end < total {
        let b = buf[end];
        if b == b' ' {
            break;
        }
        if !crate::TOKEN_MAP[b as usize] {
            return Err(Error::Invalid);
        }
        end += 1;
    }
    if end >= total {
        return Err(Error::Incomplete);
    }
    if end == pos {
        return Err(Error::Invalid);
    }
    Ok((end - pos, end - pos + 1))
}

// One method helper for scalar, tight and NEON: a token scan,
// identical on every path. The method is 1+ tchar bytes ended
// by exactly one space (token rule). No whitelist
// here; the known-method whitelist lives in secure mode only.
// Truncation (all token bytes, no space yet) is Incomplete; a
// non-token byte before the space, or an empty method, is
// Invalid.
#[inline(always)]
pub(crate) fn method_token_len(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if pos >= total {
        return Err(Error::Incomplete);
    }
    if let Some(m) = match_known_method(buf, pos) {
        return Ok(m);
    }
    method_token_len_slow(buf, pos)
}

#[inline(always)]
fn skip_crlf_loop(
    buf: &[u8],
    mut pos: usize,
    mut cursor: Option<&mut ParseCursor>,
) -> Result<usize, Error> {
    let total = buf.len();
    loop {
        if pos >= total {
            if pos > 0 {
                if let Some(c) = cursor.as_deref_mut() {
                    *c = ParseCursor { offset: 0, count: 0, scan: pos as u32, aux: 0, phase: 5 };
                }
            }
            return Err(Error::Incomplete);
        }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= total {
                if pos > 0 {
                    if let Some(c) = cursor.as_deref_mut() {
                        *c =
                            ParseCursor { offset: 0, count: 0, scan: pos as u32, aux: 0, phase: 5 };
                    }
                }
                return Err(Error::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            pos += 2;
        } else if b == b'\n' {
            pos += 1;
        } else {
            return Ok(pos);
        }
    }
}

#[inline(always)]
fn skip_leading_empty_lines(buf: &[u8], pos: usize) -> Result<usize, Error> {
    if pos >= buf.len() {
        return Err(Error::Incomplete);
    }
    // Fast path: 99.99% of requests/responses start directly with method or HTTP/.
    let first = unsafe { *buf.get_unchecked(pos) };
    if first != b'\r' && first != b'\n' {
        return Ok(pos);
    }
    skip_crlf_loop(buf, pos, None)
}

/// Resumable leading-empty-line skip starting at `pos`. Checkpoints `phase = 5`
/// whenever at least one empty line has been consumed (`pos > 0`).
fn skip_leading_empty_lines_from(
    buf: &[u8],
    pos: usize,
    cursor: &mut ParseCursor,
) -> Result<usize, Error> {
    skip_crlf_loop(buf, pos, Some(cursor))
}

/// Validates and resumes `phase == 5` (leading empty lines).
fn skip_leading_empty_lines_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<usize, Error> {
    let total = buf.len();
    let scan = cursor.scan as usize;
    if cursor.count != 0
        || cursor.offset != 0
        || cursor.aux != 0
        || scan == 0
        || scan > total
        || buf[scan - 1] != b'\n'
    {
        return Err(Error::Invalid);
    }
    skip_leading_empty_lines_from(buf, scan, cursor)
}

/// Resumable method-token scan starting at `scan` for a method beginning at `mstart`.
/// Checkpoints `phase = 6` on `Incomplete` once at least one tchar byte is proven.
fn request_line_method_from(
    buf: &[u8],
    mstart: usize,
    scan: usize,
    cursor: &mut ParseCursor,
) -> Result<(Span, usize), Error> {
    let total = buf.len();
    if scan == mstart {
        if mstart >= total {
            if mstart > 0 {
                *cursor =
                    ParseCursor { offset: 0, count: 0, scan: mstart as u32, aux: 0, phase: 5 };
            }
            return Err(Error::Incomplete);
        }
        if let Some((mlen, mws)) = match_known_method(buf, mstart) {
            return Ok((Span { off: mstart as u32, len: mlen as u32 }, mstart + mws));
        }
    }
    let mut end = scan;
    while end < total {
        let b = buf[end];
        if b == b' ' {
            break;
        }
        if !crate::TOKEN_MAP[b as usize] {
            return Err(Error::Invalid);
        }
        end += 1;
    }
    if end >= total {
        if end > mstart {
            *cursor =
                ParseCursor { offset: mstart as u32, count: 0, scan: end as u32, aux: 0, phase: 6 };
        } else if mstart > 0 {
            *cursor = ParseCursor { offset: 0, count: 0, scan: mstart as u32, aux: 0, phase: 5 };
        }
        return Err(Error::Incomplete);
    }
    if end == mstart {
        return Err(Error::Invalid);
    }
    Ok((Span { off: mstart as u32, len: (end - mstart) as u32 }, end + 1))
}

/// Validates and resumes `phase == 6` (inside request method token).
fn request_line_method_resume(
    buf: &[u8],
    cursor: &mut ParseCursor,
) -> Result<(Span, usize), Error> {
    let total = buf.len();
    let mstart = cursor.offset as usize;
    let scan = cursor.scan as usize;
    if cursor.count != 0
        || cursor.aux != 0
        || mstart >= total
        || scan <= mstart
        || scan > total
        || (mstart > 0 && buf[mstart - 1] != b'\n')
        || !crate::TOKEN_MAP[buf[mstart] as usize]
        || !crate::TOKEN_MAP[buf[scan - 1] as usize]
    {
        return Err(Error::Invalid);
    }
    request_line_method_from(buf, mstart, scan, cursor)
}

// Path rule: bytes 33..=126, ASCII-only (RFC 9112 §3.2 /
// RFC 3986 pchar). Strict keeps its own URI map plus valid
// UTF-8; Normal deliberately differs.
// One request-line helper for scalar, AVX512, SSE4.2 and AVX2.
// Input pos is the request start; output pos is just past the
// request-line newline.
// Validate before Incomplete: a bad path byte with no space
// before EOF is Invalid, not Incomplete. Only a clean ASCII
// prefix at EOF is Incomplete.
#[inline(always)]
pub(crate) fn parse_request_line(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize), Error> {
    let (method_span, pstart) = request_line_prefix(buf, pos)?;
    let pos = match path_scan(buf, pstart) {
        PathScan::Space(p) => p,
        PathScan::Invalid => return Err(Error::Invalid),
        PathScan::Eof => return Err(Error::Incomplete),
    };
    if pos == pstart {
        return Err(Error::Invalid);
    }
    let path_span = Span { off: pstart as u32, len: (pos - pstart) as u32 };
    let (version_val, next_pos) = version_and_crlf(buf, pos + 1)?;
    Ok((method_span, path_span, version_val, next_pos))
}

// The request line up to the path: leading empty lines plus
// the method token. Split from parse_request_line so the
// resume path can checkpoint at the path stage (see
// request_line_path_resume); the two share this prefix and
// version_and_crlf, so the only duplicated logic is the
// path-stage checkpointing itself.
#[inline(always)]
pub(crate) fn request_line_prefix(buf: &[u8], pos: usize) -> Result<(Span, usize), Error> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    if buf.len().saturating_sub(pos) >= 4 {
        // SAFETY: pos..pos+4 is in bounds.
        let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
        if w4 == GET_SP {
            return Ok((Span { off: pos as u32, len: 3 }, pos + 4));
        }
        let b0 = w4 as u8;
        if b0 != b'\r' && b0 != b'\n' {
            if let Some((mlen, mws)) = match_known_method_from_w4(buf, pos, w4) {
                return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws));
            }
            let (mlen, mws) = method_token_len_slow(buf, pos)?;
            return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws));
        }
    }
    let pos = skip_leading_empty_lines(buf, pos)?;
    let (mlen, mws) = method_token_len(buf, pos)?;
    let method_span = Span { off: pos as u32, len: mlen as u32 };
    Ok((method_span, pos + mws))
}

// The path stage of the request line, resumable: the cursor
// (phase 3) holds the path start in offset, the method
// offset in aux, and the proven frontier in scan. Bytes
// before scan were validated by earlier calls, so only the
// new bytes are scanned here; the verdicts are
// parse_request_line's, reached incrementally.
pub(crate) fn request_line_path_resume(
    buf: &[u8],
    cursor: &mut ParseCursor,
) -> Result<(Span, Span, u8, usize), Error> {
    let total = buf.len();
    let pstart = cursor.offset as usize;
    let moff = cursor.aux as usize;
    let scan = cursor.scan as usize;
    if cursor.count != 0 || pstart <= moff || pstart > total || scan < pstart || scan > total {
        return Err(Error::Invalid);
    }
    let method_span = Span { off: cursor.aux, len: cursor.offset - cursor.aux - 1 };
    let pos = match path_scan(buf, scan) {
        PathScan::Space(p) => p,
        PathScan::Invalid => return Err(Error::Invalid),
        PathScan::Eof => {
            cursor.scan = total as u32;
            return Err(Error::Incomplete);
        }
    };
    if pos == pstart {
        return Err(Error::Invalid);
    }
    let path_span = Span { off: pstart as u32, len: (pos - pstart) as u32 };
    // A partial version keeps the checkpoint at the space:
    // the next call re-enters here, the search returns at
    // once, and only the version stage repeats.
    cursor.scan = pos as u32;
    let (version_val, end) = version_and_crlf(buf, pos + 1)?;
    Ok((method_span, path_span, version_val, end))
}

// Valid path bytes are 33..=126 (0x21..=0x7e):
// - < 0x21: (x - 0x21..) & !x sets bit 7
// - == 0x7f: x + 0x01.. sets bit 7 (0x80)
// - >= 0x80: x itself has bit 7 set
#[inline(always)]
pub(crate) fn path_stop_mask(x: u64) -> u64 {
    ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64))
        & 0x8080_8080_8080_8080u64
}

#[cfg(test)]
pub(crate) fn path_valid(span: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 8 <= span.len() {
        // SAFETY: i + 8 <= span.len().
        let x = unsafe { core::ptr::read_unaligned(span.as_ptr().add(i) as *const u64) }.to_le();
        if path_stop_mask(x) != 0 {
            return false;
        }
        i += 8;
    }
    for &b in &span[i..] {
        if !(33..=126).contains(&b) {
            return false;
        }
    }
    true
}

#[inline(always)]
fn parse_http_version_ge8(buf: &[u8], pos: usize) -> Result<u8, Error> {
    const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
    // SAFETY: caller guarantees buf.len() - pos >= 8.
    let v = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
    if (v ^ H10) & !(1u64 << 56) != 0 {
        return Err(Error::Invalid);
    }
    Ok(((v >> 56) & 1) as u8)
}

#[inline(always)]
fn parse_http_version(buf: &[u8], pos: usize) -> Result<u8, Error> {
    if buf.len() - pos < 8 {
        let avail = &buf[pos..];
        if avail != &b"HTTP/1."[..avail.len()] {
            return Err(Error::Invalid);
        }
        return Err(Error::Incomplete);
    }
    parse_http_version_ge8(buf, pos)
}

// Version (8 bytes, HTTP/1.0 or HTTP/1.1) plus its line
// terminator, shared by the scalar request line and both
// AVX512 request-line paths. One definition, so a version
// rule change cannot drift between paths.
#[inline(always)]
pub(crate) fn version_and_crlf(buf: &[u8], pos: usize) -> Result<(u8, usize), Error> {
    const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

    let total = buf.len();
    let rem = total - pos;
    if rem >= 10 {
        let version_val = parse_http_version_ge8(buf, pos)?;
        // SAFETY: rem >= 10, so pos+8..pos+10 is in bounds.
        let nl =
            unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
        if nl == CRLF {
            return Ok((version_val, pos + 10));
        }
        if (nl as u8) == b'\n' {
            return Ok((version_val, pos + 9));
        }
        return Err(Error::Invalid);
    }
    let version_val = parse_http_version(buf, pos)?;
    let pos = pos + 8;
    if pos >= total {
        return Err(Error::Incomplete);
    }
    let b = buf[pos];
    if b == b'\r' {
        if pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        Ok((version_val, pos + 2))
    } else if b == b'\n' {
        Ok((version_val, pos + 1))
    } else {
        Err(Error::Invalid)
    }
}

pub(crate) enum PathScan {
    Space(usize),
    Invalid,
    Eof,
}

// One pass over the path: finds the space that ends it and
// validates the bytes on the way (33..=126, see the path
// rule above). Stop lanes are the space and every byte
// outside that range; subtraction borrows can only flag a
// lane that follows a real stop byte, so the first stop
// lane is always the space or a bad byte, never a valid
// path byte shadowed by a borrow. Running out of input
// leaves a proven-clean prefix: Eof.
#[inline(always)]
pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
    let total = buf.len();
    let ptr = buf.as_ptr();
    while pos + 8 <= total {
        // SAFETY: pos + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let stop = path_stop_mask(chunk);
        if stop == 0 {
            pos += 8;
            continue;
        }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        // SAFETY: at < pos + 8 <= total.
        if unsafe { *ptr.add(at) } == b' ' {
            return PathScan::Space(at);
        }
        return PathScan::Invalid;
    }
    while pos < total {
        // SAFETY: pos < total.
        let b = unsafe { *ptr.add(pos) };
        if b == b' ' {
            return PathScan::Space(pos);
        }
        if !(33..=126).contains(&b) {
            return PathScan::Invalid;
        }
        pos += 1;
    }
    PathScan::Eof
}

#[inline(always)]
pub(crate) fn parse_status_code_3(b0: u8, b1: u8, b2: u8) -> Option<u16> {
    let d0 = b0.wrapping_sub(b'0');
    let d1 = b1.wrapping_sub(b'0');
    let d2 = b2.wrapping_sub(b'0');
    if (d0 > 9) | (d1 > 9) | (d2 > 9) {
        return None;
    }
    Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}

/// Result of parsing the HTTP/1.x response status-line prefix up to
/// either the line terminator (`Done`) or the start of the reason phrase (`Reason`).
pub(crate) enum ResponseLinePrefix {
    Done(u8, u16, Span, usize),
    Reason(u8, u16, usize),
}

#[inline(always)]
fn try_fast_200_ok(buf: &[u8], pos: usize) -> Option<ResponseLinePrefix> {
    const H11_200_OK_CR: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");
    if buf.len().saturating_sub(pos) >= 17 {
        // SAFETY: pos..pos+17 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        let w16 = unsafe { core::ptr::read_unaligned(p as *const u128) }.to_le();
        if w16 == H11_200_OK_CR && unsafe { *p.add(16) } == b'\n' {
            return Some(ResponseLinePrefix::Done(
                1,
                200,
                Span { off: (pos + 13) as u32, len: 2 },
                pos + 17,
            ));
        }
    }
    None
}

/// Parses the response status line up to the reason phrase (or through the
/// line terminator if no reason-phrase space is present or on the
/// `HTTP/1.1 200 OK\r\n` fast path). Shared by `parse_response_line` and
/// `scalar_parse_response_resume`.
#[inline(always)]
pub(crate) fn response_line_prefix(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
    if let Some(done) = try_fast_200_ok(buf, pos) {
        return Ok(done);
    }
    let new_pos = skip_leading_empty_lines(buf, pos)?;
    if new_pos != pos {
        if let Some(done) = try_fast_200_ok(buf, new_pos) {
            return Ok(done);
        }
    }
    response_line_prefix_body(buf, new_pos)
}

#[inline(always)]
fn response_line_prefix_after_empty_lines(
    buf: &[u8],
    pos: usize,
) -> Result<ResponseLinePrefix, Error> {
    if let Some(done) = try_fast_200_ok(buf, pos) {
        return Ok(done);
    }
    response_line_prefix_body(buf, pos)
}

#[inline(always)]
fn response_line_prefix_body(buf: &[u8], mut pos: usize) -> Result<ResponseLinePrefix, Error> {
    let total = buf.len();
    let (version, code, b) = if total - pos >= 13 {
        let version = parse_http_version_ge8(buf, pos)?;
        // SAFETY: pos..pos+13 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        if unsafe { *p.add(8) } != b' ' {
            return Err(Error::Invalid);
        }
        let code = unsafe { parse_status_code_3(*p.add(9), *p.add(10), *p.add(11)) }
            .ok_or(Error::Invalid)?;
        let b = unsafe { *p.add(12) };
        pos += 12;
        (version, code, b)
    } else {
        let version = parse_http_version(buf, pos)?;
        pos += 8;
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos] != b' ' {
            return Err(Error::Invalid);
        }
        pos += 1;
        let code = if total - pos >= 3 {
            let code =
                parse_status_code_3(buf[pos], buf[pos + 1], buf[pos + 2]).ok_or(Error::Invalid)?;
            pos += 3;
            code
        } else {
            if buf[pos..].iter().any(|&byte| !byte.is_ascii_digit()) {
                return Err(Error::Invalid);
            }
            return Err(Error::Incomplete);
        };
        if pos >= total {
            return Err(Error::Incomplete);
        }
        (version, code, buf[pos])
    };
    if b == b' ' {
        Ok(ResponseLinePrefix::Reason(version, code, pos + 1))
    } else if b == b'\r' {
        if pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        Ok(ResponseLinePrefix::Done(version, code, Span { off: pos as u32, len: 0 }, pos + 2))
    } else if b == b'\n' {
        Ok(ResponseLinePrefix::Done(version, code, Span { off: pos as u32, len: 0 }, pos + 1))
    } else {
        Err(Error::Invalid)
    }
}

#[inline(always)]
fn scan_reason_line(
    buf: &[u8],
    reason_start: usize,
    scan: usize,
    cursor: Option<&mut ParseCursor>,
) -> Result<(Span, usize), Error> {
    let total = buf.len();
    let (eol_pos, is_cr) = match crate::simd::swar_value_scan(buf, scan) {
        crate::simd::SwarValueScan::Eol(e, cr) => (e, cr),
        crate::simd::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::simd::SwarValueScan::Eof => {
            if let Some(c) = cursor {
                c.scan = total as u32;
            }
            return Err(Error::Incomplete);
        }
    };
    let next_pos = if is_cr {
        if eol_pos + 1 >= total {
            if let Some(c) = cursor {
                c.scan = eol_pos as u32;
            }
            return Err(Error::Incomplete);
        }
        if buf[eol_pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        eol_pos + 2
    } else {
        eol_pos + 1
    };
    Ok((Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 }, next_pos))
}

/// Resumable reason-phrase stage of the response status line (`phase == 4`):
/// `cursor.offset` holds `reason_start`, `cursor.scan` holds the proven
/// frontier, and `cursor.aux` packs `((version as u32) << 16) | (code as u32)`.
/// Preserves the invariant that `reason.off + reason.len` points to the exact
/// CR or LF terminator byte of the status line.
pub(crate) fn response_line_reason_resume(
    buf: &[u8],
    cursor: &mut ParseCursor,
) -> Result<(u8, u16, Span, usize), Error> {
    let total = buf.len();
    let reason_start = cursor.offset as usize;
    let scan = cursor.scan as usize;
    let version = (cursor.aux >> 16) as u8;
    let code = (cursor.aux & 0xFFFF) as u16;
    if cursor.count != 0
        || (cursor.aux >> 17) != 0
        || code > 999
        || reason_start < 13
        || reason_start > total
        || scan < reason_start
        || scan > total
        || buf[reason_start - 1] != b' '
    {
        return Err(Error::Invalid);
    }
    let (reason, next_pos) = scan_reason_line(buf, reason_start, scan, Some(cursor))?;
    Ok((version, code, reason, next_pos))
}

/// Parses an HTTP/1.x response status line:
/// `HTTP/1.x SP 3DIGIT [SP reason-phrase] (CRLF | LF)`
/// Returns `(version, status_code, reason_span, next_pos)`.
#[inline(always)]
pub(crate) fn parse_response_line(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize), Error> {
    let (version, code, reason_start) = match response_line_prefix(buf, pos)? {
        ResponseLinePrefix::Done(v, c, r, next) => return Ok((v, c, r, next)),
        ResponseLinePrefix::Reason(v, c, rs) => (v, c, rs),
    };
    let (reason, next_pos) = scan_reason_line(buf, reason_start, reason_start, None)?;
    Ok((version, code, reason, next_pos))
}

// --- Secure entry points ---

fn map_parse_err(e: Error) -> marbhttp_header_secure::ParseError {
    match e {
        Error::Incomplete => marbhttp_header_secure::ParseError::Incomplete,
        Error::Invalid => marbhttp_header_secure::ParseError::Invalid,
        Error::TooManyHeaders => marbhttp_header_secure::ParseError::TooManyHeaders,
    }
}

#[cold]
fn check_leading_crlf(buf: &[u8], limit: usize) -> Result<(), SecureError> {
    let mut i = 0usize;
    while i < limit && (buf[i] == b'\r' || buf[i] == b'\n') {
        if buf[i] == b'\n' || i + 1 >= limit || buf[i + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        i += 2;
    }
    Ok(())
}

#[inline(always)]
fn prepare_secure_prefix<'a>(
    buf: &'a [u8],
    config: &SecureConfig,
) -> Result<(&'a [u8], usize), SecureError> {
    if count_leading_empty_lines(buf, config.max_leading_empty_lines)
        > config.max_leading_empty_lines
    {
        return Err(SecureError::TooManyLeadingEmptyLines);
    }
    let max_head = config.max_head.min(crate::simd::MAX_TOTAL);
    let prefix_len =
        if buf.len() > max_head { (max_head + 1).min(crate::simd::MAX_TOTAL) } else { buf.len() };
    Ok((&buf[..prefix_len], max_head))
}

#[cold]
fn map_secure_err<S>(
    err: Error,
    buf_len: usize,
    max_head: usize,
    partial: S,
) -> Result<S, SecureError> {
    match err {
        Error::Incomplete => {
            if buf_len > max_head {
                return Err(SecureError::TooLarge);
            }
            Ok(partial)
        }
        Error::TooManyHeaders => Err(SecureError::TooLarge),
        e => Err(SecureError::Parse(map_parse_err(e))),
    }
}
#[inline(always)]
fn check_strict_crlf_headers_and_blank(
    buf: &[u8],
    headers: &[Header],
    n: usize,
    framing: Option<&FramingState>,
) -> Result<(), SecureError> {
    match framing {
        Some(f) => {
            if !f.crlf_ok() {
                return Err(SecureError::BareLineEnding);
            }
        }
        None => {
            for h in headers {
                let mut j = h.value.off as usize + h.value.len as usize;
                while j < n && (buf[j] == b' ' || buf[j] == b'\t') {
                    j += 1;
                }
                if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' {
                    return Err(SecureError::BareLineEnding);
                }
            }
        }
    }
    if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' {
        return Err(SecureError::BareLineEnding);
    }
    Ok(())
}

#[inline(always)]
fn secure_complete(
    buf: &[u8],
    head: &RequestHead,
    headers: &[Header],
    n: usize,
    config: &SecureConfig,
    max_head: usize,
    framing: Option<&FramingState>,
) -> Result<SecureStatus, SecureError> {
    if n > max_head {
        return Err(SecureError::TooLarge);
    }
    if config.strict_crlf {
        let moff = head.method.off as usize;
        if moff > 0 {
            check_leading_crlf(buf, moff)?;
        }
        let req_end = moff + head.method.len as usize + 1 + head.path.len as usize + 1 + 8;
        if req_end + 1 >= n || buf[req_end] != b'\r' || buf[req_end + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        check_strict_crlf_headers_and_blank(buf, headers, n, framing)?;
    }
    let meta = match framing {
        Some(f) => {
            marbhttp_header_secure::validate_method(buf, head.method, config)?;
            if head.count > config.max_headers {
                return Err(SecureError::TooLarge);
            }
            f.finish(buf, Some(head.method), Some(head.path), head.version, None)?
        }
        None => marbhttp_header_secure::validate_preparsed_request_headers(
            buf,
            headers,
            config,
            Some(head.path),
            head.version,
            Some(head.method),
        )?,
    };
    Ok(SecureStatus::Complete(SecureOutcome {
        consumed: n,
        method: head.method,
        path: head.path,
        version: head.version,
        header_count: head.count,
        content_length: meta.content_length,
        is_chunked: meta.is_chunked,
        host: meta.host,
        upgrade: meta.upgrade,
        h2c_upgrade: meta.h2c_upgrade,
        connection: meta.connection,
    }))
}

#[inline(always)]
fn secure_complete_response(
    buf: &[u8],
    head: &ResponseHead,
    headers: &[Header],
    n: usize,
    config: &SecureConfig,
    max_head: usize,
    framing: Option<&FramingState>,
) -> Result<SecureResponseStatus, SecureError> {
    if n > max_head {
        return Err(SecureError::TooLarge);
    }
    if head.count > config.max_headers {
        return Err(SecureError::TooLarge);
    }
    if config.strict_crlf {
        if buf[0] == b'\r' || buf[0] == b'\n' {
            check_leading_crlf(buf, n)?;
        }
        let status_eol = head.reason.off as usize + head.reason.len as usize;
        if status_eol + 1 >= n || buf[status_eol] != b'\r' || buf[status_eol + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        check_strict_crlf_headers_and_blank(buf, headers, n, framing)?;
    }
    let meta = match framing {
        Some(f) => f.finish(buf, None, None, head.version, Some(head.code))?,
        None => marbhttp_header_secure::validate_preparsed_response_headers(
            buf,
            headers,
            config,
            head.version,
            Some(head.code),
        )?,
    };
    Ok(SecureResponseStatus::Complete(SecureResponseOutcome {
        consumed: n,
        version: head.version,
        code: head.code,
        reason: head.reason,
        header_count: head.count,
        content_length: meta.content_length,
        is_chunked: meta.is_chunked,
        upgrade: meta.upgrade,
        h2c_upgrade: meta.h2c_upgrade,
        connection: meta.connection,
    }))
}

#[inline(always)]
fn try_lenient_req_raw(
    _: &[u8],
    _: &[u8],
    _: &mut RequestHead,
    _: &mut [core::mem::MaybeUninit<Header>],
    _: &SecureConfig,
    _: usize,
) -> Option<Result<SecureStatus, SecureError>> {
    None
}
#[inline(always)]
fn try_lenient_req_resume(
    _: &[u8],
    _: &[u8],
    _: &mut RequestHead,
    _: &mut [Header],
    _: &mut ParseCursor,
    _: &SecureConfig,
    _: usize,
) -> Option<Result<SecureStatus, SecureError>> {
    None
}
#[inline(always)]
fn try_lenient_resp_raw(
    buf: &[u8],
    prefix: &[u8],
    head: &mut ResponseHead,
    headers: &mut [core::mem::MaybeUninit<Header>],
    config: &SecureConfig,
    max_head: usize,
) -> Option<Result<SecureResponseStatus, SecureError>> {
    if !config.has_response_leniency() {
        return None;
    }
    Some(
        match parse_response_with_config_raw(
            prefix,
            head,
            headers,
            &SpanConfig::from_secure_response(config),
        ) {
            // SAFETY: parser initialized 0..head.count slots in `headers`.
            Ok(n) => secure_complete_response(
                buf,
                head,
                unsafe {
                    core::slice::from_raw_parts(headers.as_ptr().cast::<Header>(), head.count)
                },
                n,
                config,
                max_head,
                None,
            ),
            Err(e) => map_secure_err(e, buf.len(), max_head, SecureResponseStatus::Partial),
        },
    )
}
#[inline(always)]
fn try_lenient_resp_resume(
    buf: &[u8],
    prefix: &[u8],
    head: &mut ResponseHead,
    headers: &mut [Header],
    cursor: &mut ParseCursor,
    config: &SecureConfig,
    max_head: usize,
) -> Option<Result<SecureResponseStatus, SecureError>> {
    if !config.has_response_leniency() {
        return None;
    }
    Some(
        match parse_response_resume_with_config_raw(
            prefix,
            head,
            headers,
            cursor,
            &SpanConfig::from_secure_response(config),
        ) {
            Ok(n) => secure_complete_response(
                buf,
                head,
                &headers[..head.count],
                n,
                config,
                max_head,
                None,
            ),
            Err(e) => map_secure_err(e, buf.len(), max_head, SecureResponseStatus::Partial),
        },
    )
}

macro_rules! define_secure_pipeline {
    (
        head: $Head:ty,
        container: $Container:ident,
        status: $Status:ident,
        reset_head: $reset_head:ident,
        reset_container: $reset_container:ident,
        framing_new: $framing_new:path,
        fused_raw: $fused_raw:ident,
        resume_slice_scalar: $resume_slice_scalar:ident,
        complete: $complete:ident,
        try_lenient_raw: $try_lenient_raw:ident,
        try_lenient_resume: $try_lenient_resume:ident,
        secure: $secure:ident,
        with_headers: $with_headers:ident,
        with_uninit: $with_uninit:ident,
        raw: $raw:ident,
        resume_inner: $resume_inner:ident,
        default_fn: $default_fn:ident,
        resume: $resume:ident,
        resume_with_headers: $resume_with_headers:ident,
        default_resume: $default_resume:ident,
        secure_doc: $secure_doc:expr,
        with_headers_doc: $with_headers_doc:expr,
        with_uninit_doc: $with_uninit_doc:expr,
        default_doc: $default_doc:expr,
        resume_doc: $resume_doc:expr,
        resume_with_headers_doc: $resume_with_headers_doc:expr,
        default_resume_doc: $default_resume_doc:expr $(,)?
    ) => {
        #[doc = $secure_doc]
        #[inline]
        pub fn $secure<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let mut head = <$Head>::default();
            let r = $raw(buf, &mut head, headers_as_uninit_mut(&mut out.headers), config);
            if r.is_err() {
                $reset_container(out);
            } else {
                out.apply_head(head);
            }
            r
        }

        #[doc = $with_headers_doc]
        pub fn $with_headers(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [Header],
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let r = $raw(buf, head, headers_as_uninit_mut(headers), config);
            if !matches!(r, Ok($Status::Complete(_))) {
                $reset_head(head);
            }
            r
        }

        #[doc = $with_uninit_doc]
        pub fn $with_uninit<'h>(
            buf: &[u8],
            head: &mut $Head,
            headers: &'h mut [core::mem::MaybeUninit<Header>],
            config: &SecureConfig,
        ) -> Result<($Status, &'h [Header]), SecureError> {
            let hcap = headers.len();
            match $raw(buf, head, headers, config) {
                Ok($Status::Complete(o)) => {
                    assert!(head.count <= hcap);
                    // SAFETY: parser initialized `0..head.count` slots in `headers`.
                    let init = unsafe {
                        core::slice::from_raw_parts(headers.as_ptr().cast::<Header>(), head.count)
                    };
                    Ok(($Status::Complete(o), init))
                }
                Ok($Status::Partial) => {
                    $reset_head(head);
                    Ok(($Status::Partial, &[]))
                }
                Err(e) => {
                    $reset_head(head);
                    Err(e)
                }
            }
        }

        #[inline(always)]
        fn $raw(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [core::mem::MaybeUninit<Header>],
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
            if let Some(r) = $try_lenient_raw(buf, prefix, head, headers, config, max_head) {
                return r;
            }
            let mut framing = $framing_new(config);
            match unsafe { $fused_raw(prefix, head, headers, &mut framing) } {
                Ok(n) => $complete(buf, head, &[], n, config, max_head, Some(&framing)),
                Err(e) => map_secure_err(e, buf.len(), max_head, $Status::Partial),
            }
        }

        #[inline(always)]
        fn $resume_inner(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [Header],
            cursor: &mut ParseCursor,
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
            if let Some(r) =
                $try_lenient_resume(buf, prefix, head, headers, cursor, config, max_head)
            {
                return r;
            }
            if cursor.is_fresh() && prefix.len() >= 16 {
                let mut framing = $framing_new(config);
                match unsafe {
                    $fused_raw(prefix, head, headers_as_uninit_mut(headers), &mut framing)
                } {
                    Ok(n) => {
                        *cursor = ParseCursor::default();
                        return $complete(buf, head, &[], n, config, max_head, Some(&framing));
                    }
                    Err(Error::Incomplete) if buf.len() <= max_head => {}
                    Err(e) => return map_secure_err(e, buf.len(), max_head, $Status::Partial),
                }
            }
            match $resume_slice_scalar(prefix, head, headers, cursor) {
                Ok(n) => $complete(buf, head, &headers[..head.count], n, config, max_head, None),
                Err(e) => map_secure_err(e, buf.len(), max_head, $Status::Partial),
            }
        }

        #[doc = $default_doc]
        #[inline]
        pub fn $default_fn<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
        ) -> Result<$Status, SecureError> {
            let cfg = SecureConfig { max_headers: N, ..Default::default() };
            $secure(buf, out, &cfg)
        }

        #[doc = $resume_doc]
        pub fn $resume<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            cursor: &mut ParseCursor,
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let mut head = out.head();
            let r = $resume_inner(buf, &mut head, &mut out.headers, cursor, config);
            if r.is_err() {
                $reset_container(out);
                *cursor = ParseCursor::default();
            } else {
                out.apply_head(head);
            }
            r
        }

        #[doc = $resume_with_headers_doc]
        pub fn $resume_with_headers(
            buf: &[u8],
            head: &mut $Head,
            headers: &mut [Header],
            cursor: &mut ParseCursor,
            config: &SecureConfig,
        ) -> Result<$Status, SecureError> {
            let r = $resume_inner(buf, head, headers, cursor, config);
            if r.is_err() {
                $reset_head(head);
                *cursor = ParseCursor::default();
            }
            r
        }

        #[doc = $default_resume_doc]
        pub fn $default_resume<const N: usize>(
            buf: &[u8],
            out: &mut $Container<N>,
            cursor: &mut ParseCursor,
        ) -> Result<$Status, SecureError> {
            let cfg = SecureConfig { max_headers: N, ..Default::default() };
            $resume(buf, out, cursor, &cfg)
        }
    };
}

define_secure_pipeline! {
    head: RequestHead,
    container: RequestN,
    status: SecureStatus,
    reset_head: reset_request_head,
    reset_container: reset_request,
    framing_new: FramingState::new,
    fused_raw: parse_request_internal_fused_raw,
    resume_slice_scalar: parse_request_internal_resume_slice_scalar,
    complete: secure_complete,
    try_lenient_raw: try_lenient_req_raw,
    try_lenient_resume: try_lenient_req_resume,
    secure: parse_request_secure,
    with_headers: parse_request_secure_with_headers,
    with_uninit: parse_request_secure_with_uninit_headers,
    raw: parse_request_secure_raw,
    resume_inner: parse_request_secure_resume_inner,
    default_fn: parse_request_secure_default,
    resume: parse_request_secure_resume,
    resume_with_headers: parse_request_secure_resume_with_headers,
    default_resume: parse_request_secure_default_resume,
    secure_doc: "Primary span API for untrusted input: span parse + framing validation in one call, returning metadata so the caller never re-parses Content-Length or re-searches headers. On any `Err`, `out` is reset to default.",
    with_headers_doc: "Slice-based variant of [`parse_request_secure`]: writes headers into a runtime-sized `&mut [Header]` slice and populates `head`. On any `Err` or `Partial`, `head` is reset to default.",
    with_uninit_doc: "Uninitialized-slice variant of [`parse_request_secure`]: writes headers into `&mut [MaybeUninit<Header>]` without pre-zeroing and returns `(status, initialized_headers)`. On `Partial` or `Err`, `head` is reset to default and no uninitialized memory is exposed.",
    default_doc: "Convenience wrapper with the secure defaults, scaled to `N` headers.",
    resume_doc: "Resumable form of `parse_request_secure`: fresh-cursor complete heads use fused SIMD validation; `Partial` leaves `out` and `cursor` intact for the next call; any `Err` resets both.",
    resume_with_headers_doc: "Slice-based resumable variant of [`parse_request_secure`]. `Partial` leaves `head`, `headers[..head.count]`, and `cursor` intact; any `Err` resets `head` and `cursor`.",
    default_resume_doc: "Resumable form of `parse_request_secure_default` with the default config scaled to `N`.",
}

define_secure_pipeline! {
    head: ResponseHead,
    container: ResponseN,
    status: SecureResponseStatus,
    reset_head: reset_response_head,
    reset_container: reset_response,
    framing_new: FramingState::new_response,
    fused_raw: parse_response_internal_fused_raw,
    resume_slice_scalar: parse_response_internal_resume_slice_scalar,
    complete: secure_complete_response,
    try_lenient_raw: try_lenient_resp_raw,
    try_lenient_resume: try_lenient_resp_resume,
    secure: parse_response_secure,
    with_headers: parse_response_secure_with_headers,
    with_uninit: parse_response_secure_with_uninit_headers,
    raw: parse_response_secure_raw,
    resume_inner: parse_response_secure_resume_inner,
    default_fn: parse_response_secure_default,
    resume: parse_response_secure_resume,
    resume_with_headers: parse_response_secure_resume_with_headers,
    default_resume: parse_response_secure_default_resume,
    secure_doc: "Primary span API for untrusted HTTP/1.x response heads: span parse + response framing validation in a single pass, enforcing RFC 9112 §6.3 `1xx`/`204`/`304` body-disallowed checks, HTTP/1.0 `Transfer-Encoding` rejection, `max_head`, `max_headers`, `max_leading_empty_lines`, and `strict_crlf`. On any `Err`, `out` is reset to default.",
    with_headers_doc: "Slice-based variant of [`parse_response_secure`]: writes headers into a runtime-sized `&mut [Header]` slice and populates `head`. On any `Err` or `Partial`, `head` is reset to default.",
    with_uninit_doc: "Uninitialized-slice variant of [`parse_response_secure`]: writes headers into `&mut [MaybeUninit<Header>]` without pre-zeroing and returns `(status, initialized_headers)`. On `Partial` or `Err`, `head` is reset to default and no uninitialized memory is exposed.",
    default_doc: "Convenience wrapper with the secure defaults for HTTP/1.x response heads, scaled to `N` headers.",
    resume_doc: "Resumable form of `parse_response_secure`: fresh-cursor complete heads use fused SIMD validation; `Partial` leaves `out` and `cursor` intact for the next call; any `Err` resets both.",
    resume_with_headers_doc: "Slice-based resumable variant of [`parse_response_secure`]. `Partial` leaves `head`, `headers[..head.count]`, and `cursor` intact; any `Err` resets `head` and `cursor`.",
    default_resume_doc: "Resumable form of `parse_response_secure_default` with the default config scaled to `N`.",
}
/// Response validator facade over `marbhttp_header_secure::validate_response_headers`:
/// the header types are the secure crate's own, so the first `count` entries of
/// `headers` are validated in place by the single secure implementation.
///
/// Header count limits are delegated to `config.max_headers` (returning
/// `SecureError::TooLarge` when exceeded). A `count` beyond `headers.len()`
/// returns `SecureError::Parse(ParseError::Invalid)`. Callers holding a
/// `&[Header]` slice (such as `resp.headers_slice()`) may also call
/// [`marbhttp_header_secure::validate_response_headers`] directly.
pub fn validate_response_headers(
    buf: &[u8],
    headers: &[Header],
    count: usize,
    config: &SecureConfig,
    version: u8,
    status: Option<u16>,
) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() {
        return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid));
    }
    marbhttp_header_secure::validate_response_headers(
        buf,
        &headers[..count],
        config,
        version,
        status,
    )
}
/// Response validator facade over `marbhttp_header_secure::validate_preparsed_response_headers`:
/// skips redundant OWS trimming, value control-byte, tchar, and CRLF re-checks
/// while enforcing all response framing rules. Callers MUST only pass spans
/// produced directly by `marbhttp-header`'s syntax parser in the same call;
/// prefer [`validate_response_headers`] for any caller-supplied or untrusted spans.
pub fn validate_preparsed_response_headers(
    buf: &[u8],
    headers: &[Header],
    count: usize,
    config: &SecureConfig,
    version: u8,
    status: Option<u16>,
) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() {
        return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid));
    }
    marbhttp_header_secure::validate_preparsed_response_headers(
        buf,
        &headers[..count],
        config,
        version,
        status,
    )
}

// --- Cold syntax diagnostics ---

pub mod diagnostic {
    //! Cold syntax diagnostics for HTTP/1.x request and response heads.
    //!
    //! The hot-path parsers (`parse_request`, `parse_response`) return a compact
    //! `span::Error` without byte offsets or syntax categories so `Result<usize, Error>`
    //! stays 16 bytes with zero overhead. When a parse fails with `Error::Invalid`,
    //! callers may invoke [`diagnose_request`] or [`diagnose_response`] on the same
    //! buffer to pinpoint the exact failing [`SyntaxErrorKind`] and 0-based byte offset.

    use core::fmt;

    /// Category of an HTTP/1.x syntax failure reported by [`SyntaxDiagnostic`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SyntaxErrorKind {
        /// Invalid or empty HTTP request method token.
        Method,
        /// Invalid or empty HTTP request-target (path).
        Path,
        /// Invalid HTTP version (expected `HTTP/1.0` or `HTTP/1.1`).
        Version,
        /// Invalid HTTP response status code or delimiter.
        Status,
        /// Invalid byte in HTTP response reason phrase.
        Reason,
        /// Invalid or empty header field name (or obsolete line folding).
        HeaderName,
        /// Invalid byte in header field value.
        HeaderValue,
        /// Invalid line ending (e.g. bare CR not followed by LF).
        NewLine,
        /// Header count exceeded the configured cap.
        TooManyHeaders,
        /// Message head did not complete within the 1 MiB parser limit.
        HeadTooLarge,
    }

    impl fmt::Display for SyntaxErrorKind {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match *self {
                SyntaxErrorKind::Method => "invalid HTTP method",
                SyntaxErrorKind::Path => "invalid HTTP request path",
                SyntaxErrorKind::Version => "invalid HTTP version",
                SyntaxErrorKind::Status => "invalid HTTP status code",
                SyntaxErrorKind::Reason => "invalid HTTP reason phrase",
                SyntaxErrorKind::HeaderName => "invalid HTTP header name",
                SyntaxErrorKind::HeaderValue => "invalid HTTP header value",
                SyntaxErrorKind::NewLine => "invalid HTTP line ending",
                SyntaxErrorKind::TooManyHeaders => "too many HTTP headers",
                SyntaxErrorKind::HeadTooLarge => "HTTP head too large",
            })
        }
    }

    /// Pinpointed syntax error returned by the cold diagnostic entry points.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SyntaxDiagnostic {
        /// Category of the syntax failure.
        pub kind: SyntaxErrorKind,
        /// 0-based byte offset in the input buffer where the error occurred.
        pub offset: usize,
    }

    impl fmt::Display for SyntaxDiagnostic {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} at byte offset {}", self.kind, self.offset)
        }
    }

    impl core::error::Error for SyntaxDiagnostic {}

    enum DiagOutcome {
        Incomplete,
        Invalid(SyntaxDiagnostic),
    }

    #[inline]
    fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome {
        DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset })
    }

    /// Consumes CRLF or LF at `pos` when `buf[pos]` is already known to be `\r` or `\n`.
    fn diag_eol_at(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
        if buf[pos] == b'\r' {
            if pos + 1 >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(err(SyntaxErrorKind::NewLine, pos + 1));
            }
            Ok(pos + 2)
        } else {
            Ok(pos + 1)
        }
    }

    fn diag_newline(
        buf: &[u8],
        pos: usize,
        non_eol: SyntaxErrorKind,
    ) -> Result<usize, DiagOutcome> {
        if pos >= buf.len() {
            return Err(DiagOutcome::Incomplete);
        }
        let b = buf[pos];
        if b == b'\r' || b == b'\n' {
            diag_eol_at(buf, pos)
        } else {
            Err(err(non_eol, pos))
        }
    }

    fn diag_leading_empty_lines(buf: &[u8]) -> Result<usize, DiagOutcome> {
        let mut pos = 0usize;
        loop {
            if pos >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            let b = buf[pos];
            if b == b'\r' || b == b'\n' {
                pos = diag_eol_at(buf, pos)?;
            } else {
                return Ok(pos);
            }
        }
    }

    fn diag_version(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
        for (i, &expected) in b"HTTP/1.".iter().enumerate() {
            if pos + i >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos + i] != expected {
                return Err(err(SyntaxErrorKind::Version, pos + i));
            }
        }
        if pos + 7 >= buf.len() {
            return Err(DiagOutcome::Incomplete);
        }
        if !matches!(buf[pos + 7], b'0' | b'1') {
            return Err(err(SyntaxErrorKind::Version, pos + 7));
        }
        Ok(pos + 8)
    }

    /// Scans a header value or response reason phrase through its terminating CRLF/LF.
    fn diag_text_line(
        buf: &[u8],
        mut pos: usize,
        kind: SyntaxErrorKind,
        relaxed: bool,
    ) -> Result<usize, DiagOutcome> {
        loop {
            if pos >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            let b = buf[pos];
            if b == b'\r' || b == b'\n' {
                return diag_eol_at(buf, pos);
            }
            if !super::is_val_byte(b, relaxed) {
                return Err(err(kind, pos));
            }
            pos += 1;
        }
    }

    fn diag_skip_line(buf: &[u8], mut pos: usize) -> Result<usize, DiagOutcome> {
        while pos < buf.len() && buf[pos] != b'\r' && buf[pos] != b'\n' {
            pos += 1;
        }
        if pos >= buf.len() {
            return Err(DiagOutcome::Incomplete);
        }
        diag_eol_at(buf, pos)
    }

    fn diag_headers(
        buf: &[u8],
        mut pos: usize,
        max_headers: usize,
        cfg: &super::SpanConfig,
        is_resp: bool,
    ) -> Result<(), DiagOutcome> {
        let (sp_after, fold, ignore, relaxed) = if is_resp {
            (
                cfg.allow_spaces_after_header_name_in_responses,
                cfg.allow_obsolete_multiline_headers_in_responses,
                cfg.ignore_invalid_headers_in_responses,
                cfg.allow_relaxed_header_values,
            )
        } else {
            (false, false, cfg.ignore_invalid_headers_in_requests, cfg.allow_relaxed_header_values)
        };
        if cfg.allow_space_before_first_header_name {
            while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') {
                pos += 1;
            }
            if pos >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos] == b'\r' || buf[pos] == b'\n' {
                diag_eol_at(buf, pos)?;
                return Ok(());
            }
        }
        let mut count = 0usize;
        loop {
            if pos >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            let b0 = buf[pos];
            if b0 == b'\r' || b0 == b'\n' {
                diag_eol_at(buf, pos)?;
                return Ok(());
            }
            if fold && (b0 == b' ' || b0 == b'\t') {
                if count == 0 {
                    if ignore {
                        pos = diag_skip_line(buf, pos)?;
                        continue;
                    }
                    return Err(err(SyntaxErrorKind::HeaderName, pos));
                }
                match diag_text_line(buf, pos, SyntaxErrorKind::HeaderValue, relaxed) {
                    Ok(next) => {
                        pos = next;
                        continue;
                    }
                    Err(DiagOutcome::Invalid(_)) if ignore => {
                        pos = diag_skip_line(buf, pos)?;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            if b0 <= 32 {
                if ignore {
                    pos = diag_skip_line(buf, pos)?;
                    continue;
                }
                return Err(err(SyntaxErrorKind::HeaderName, pos));
            }
            if !ignore && count >= max_headers {
                return Err(err(SyntaxErrorKind::TooManyHeaders, pos));
            }
            let (nstart, mut bad_name) = (pos, None);
            loop {
                if pos >= buf.len() {
                    return Err(DiagOutcome::Incomplete);
                }
                let b = buf[pos];
                if crate::TOKEN_MAP[b as usize] {
                    pos += 1;
                    continue;
                }
                if sp_after && (b == b' ' || b == b'\t') {
                    while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') {
                        pos += 1;
                    }
                    if pos >= buf.len() {
                        return Err(DiagOutcome::Incomplete);
                    }
                    if buf[pos] == b':' && pos > nstart {
                        pos += 1;
                        break;
                    }
                    bad_name = Some(pos);
                    break;
                }
                if b == b':' && pos > nstart {
                    pos += 1;
                    break;
                }
                bad_name = Some(if b == b':' { nstart } else { pos });
                break;
            }
            if let Some(off) = bad_name {
                if ignore {
                    pos = diag_skip_line(buf, off)?;
                    continue;
                }
                return Err(err(SyntaxErrorKind::HeaderName, off));
            }
            while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') {
                pos += 1;
            }
            match diag_text_line(buf, pos, SyntaxErrorKind::HeaderValue, relaxed) {
                Ok(next) => {
                    if count >= max_headers {
                        return Err(err(SyntaxErrorKind::TooManyHeaders, nstart));
                    }
                    pos = next;
                    count += 1;
                }
                Err(DiagOutcome::Invalid(_)) if ignore => {
                    pos = diag_skip_line(buf, pos)?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn diag_request_core(
        buf: &[u8],
        max_headers: usize,
        cfg: &super::SpanConfig,
    ) -> Result<(), DiagOutcome> {
        let mut pos = diag_leading_empty_lines(buf)?;
        for (kind, ok) in [
            (SyntaxErrorKind::Method, (|b: u8| crate::TOKEN_MAP[b as usize]) as fn(u8) -> bool),
            (SyntaxErrorKind::Path, |b: u8| (33..=126).contains(&b)),
        ] {
            let start = pos;
            loop {
                if pos >= buf.len() {
                    return Err(DiagOutcome::Incomplete);
                }
                let b = buf[pos];
                if b == b' ' {
                    if pos == start {
                        return Err(err(kind, start));
                    }
                    pos += 1;
                    if cfg.allow_multiple_spaces_in_request_line_delimiters {
                        while pos < buf.len() && buf[pos] == b' ' {
                            pos += 1;
                        }
                    }
                    break;
                }
                if !ok(b) {
                    return Err(err(kind, pos));
                }
                pos += 1;
            }
        }
        pos = diag_version(buf, pos)?;
        pos = diag_newline(buf, pos, SyntaxErrorKind::NewLine)?;
        diag_headers(buf, pos, max_headers, cfg, false)
    }

    fn diag_response_core(
        buf: &[u8],
        max_headers: usize,
        cfg: &super::SpanConfig,
    ) -> Result<(), DiagOutcome> {
        let mut pos = diag_version(buf, diag_leading_empty_lines(buf)?)?;
        if pos >= buf.len() {
            return Err(DiagOutcome::Incomplete);
        }
        if buf[pos] != b' ' {
            return Err(err(SyntaxErrorKind::Status, pos));
        }
        pos += 1;
        if cfg.allow_multiple_spaces_in_response_status_delimiters {
            while pos < buf.len() && buf[pos] == b' ' {
                pos += 1;
            }
        }
        for i in 0..3 {
            if pos + i >= buf.len() {
                return Err(DiagOutcome::Incomplete);
            }
            if !buf[pos + i].is_ascii_digit() {
                return Err(err(SyntaxErrorKind::Status, pos + i));
            }
        }
        pos += 3;
        if pos >= buf.len() {
            return Err(DiagOutcome::Incomplete);
        }
        pos = if buf[pos] == b' ' {
            pos += 1;
            if cfg.allow_multiple_spaces_in_response_status_delimiters {
                while pos < buf.len() && buf[pos] == b' ' {
                    pos += 1;
                }
            }
            diag_text_line(buf, pos, SyntaxErrorKind::Reason, cfg.allow_relaxed_header_values)?
        } else {
            diag_newline(buf, pos, SyntaxErrorKind::Status)?
        };
        diag_headers(buf, pos, max_headers, cfg, true)
    }

    fn diagnose_head(
        buf: &[u8],
        max_headers: usize,
        cfg: &super::SpanConfig,
        core_fn: fn(&[u8], usize, &super::SpanConfig) -> Result<(), DiagOutcome>,
    ) -> Option<SyntaxDiagnostic> {
        let head =
            if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
        match core_fn(head, max_headers, cfg) {
            Ok(()) => None,
            Err(DiagOutcome::Incomplete) => {
                (buf.len() > crate::simd::MAX_TOTAL).then_some(SyntaxDiagnostic {
                    kind: SyntaxErrorKind::HeadTooLarge,
                    offset: crate::simd::MAX_TOTAL,
                })
            }
            Err(DiagOutcome::Invalid(d)) => Some(d),
        }
    }

    /// Diagnoses a syntax failure in an HTTP/1.x request head using the default
    /// header cap (`48`).
    ///
    /// Returns `None` if `buf` is a valid or `Incomplete` request head within
    /// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
    #[cold]
    #[inline(never)]
    pub fn diagnose_request(buf: &[u8]) -> Option<SyntaxDiagnostic> {
        diagnose_request_with_cap(buf, super::MAX_HEADERS)
    }

    /// Diagnoses a syntax failure in an HTTP/1.x request head with a custom
    /// `max_headers` cap (matching `RequestN<N>`).
    ///
    /// Returns `None` if `buf` is a valid or `Incomplete` request head within
    /// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
    #[cold]
    #[inline(never)]
    pub fn diagnose_request_with_cap(buf: &[u8], max_headers: usize) -> Option<SyntaxDiagnostic> {
        diagnose_head(buf, max_headers, &super::SpanConfig::new(), diag_request_core)
    }

    /// Diagnoses a syntax failure in an HTTP/1.x request head under [`super::SpanConfig`].
    #[cold]
    #[inline(never)]
    pub fn diagnose_request_with_config(
        buf: &[u8],
        max_headers: usize,
        cfg: &super::SpanConfig,
    ) -> Option<SyntaxDiagnostic> {
        diagnose_head(buf, max_headers, cfg, diag_request_core)
    }

    /// Diagnoses a syntax failure in an HTTP/1.x response head using the default
    /// header cap (`48`).
    ///
    /// Returns `None` if `buf` is a valid or `Incomplete` response head within
    /// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
    #[cold]
    #[inline(never)]
    pub fn diagnose_response(buf: &[u8]) -> Option<SyntaxDiagnostic> {
        diagnose_response_with_cap(buf, super::MAX_HEADERS)
    }

    /// Diagnoses a syntax failure in an HTTP/1.x response head with a custom
    /// `max_headers` cap (matching `ResponseN<N>`).
    ///
    /// Returns `None` if `buf` is a valid or `Incomplete` response head within
    /// the 1 MiB limit, or `Some(SyntaxDiagnostic)` pinpointing the first error.
    #[cold]
    #[inline(never)]
    pub fn diagnose_response_with_cap(buf: &[u8], max_headers: usize) -> Option<SyntaxDiagnostic> {
        diagnose_head(buf, max_headers, &super::SpanConfig::new(), diag_response_core)
    }

    /// Diagnoses a syntax failure in an HTTP/1.x response head under [`super::SpanConfig`].
    #[cold]
    #[inline(never)]
    pub fn diagnose_response_with_config(
        buf: &[u8],
        max_headers: usize,
        cfg: &super::SpanConfig,
    ) -> Option<SyntaxDiagnostic> {
        diagnose_head(buf, max_headers, cfg, diag_response_core)
    }
}

#[cfg(test)]
mod test_support {
    use super::*;
    use marbhttp_header_secure::{
        validate_preparsed_request_headers as sec_val_req,
        validate_preparsed_response_headers as sec_val_resp, Header as SecHeader, SecureMetadata,
    };

    pub(super) fn sec(buf: &[u8]) -> Result<SecureStatus, SecureError> {
        parse_request_secure(buf, &mut Request::default(), &SecureConfig::default())
    }
    pub(super) fn sec_err(buf: &[u8]) -> SecureError {
        sec(buf).unwrap_err()
    }
    pub(super) fn lcg(st: &mut u64) -> u64 {
        *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *st >> 33
    }
    pub(super) fn norm_err(r: Result<usize, Error>) -> Result<usize, Error> {
        match r {
            Err(Error::TooManyHeaders) => Err(Error::Invalid),
            x => x,
        }
    }
    pub(super) fn req_with_headers(prefix: &[u8], extra: usize, tail: &[u8]) -> Vec<u8> {
        let mut b = prefix.to_vec();
        for i in 0..extra {
            b.extend_from_slice(format!("X{i}: v\r\n").as_bytes());
        }
        b.extend_from_slice(tail);
        b
    }
    pub(super) fn resp_with_headers(n: usize) -> Vec<u8> {
        let mut b = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..n {
            b.extend_from_slice(format!("X-Resp-{i:02}: val-{i:02}\r\n").as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b
    }
    pub(super) fn padded(prefix: &[u8], pad: usize, fill: u8, suffix: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(prefix.len() + pad + suffix.len());
        b.extend_from_slice(prefix);
        b.resize(b.len() + pad, fill);
        b.extend_from_slice(suffix);
        b
    }
    pub(super) fn assert_request_reset<const N: usize>(r: &RequestN<N>) {
        assert_eq!(
            (r.count, r.method, r.path, r.version),
            (0, Span::default(), Span::default(), 0)
        );
    }
    pub(super) fn assert_response_reset<const N: usize>(r: &ResponseN<N>) {
        assert_eq!((r.count, r.code, r.version, r.reason), (0, 0, 0, Span::default()));
    }
    pub(super) fn trickle_bytes<T, E, F: FnMut(&[u8]) -> Option<Result<T, E>>>(
        buf: &[u8],
        mut step: F,
    ) -> Result<T, E> {
        for i in 0..=buf.len() {
            if let Some(res) = step(&buf[..i]) {
                return res;
            }
        }
        panic!("trickle_bytes did not terminate on len={}", buf.len());
    }
    pub(super) fn trickle_random_chunks<T, E, F: FnMut(&[u8]) -> Option<Result<T, E>>>(
        buf: &[u8],
        rng: &mut u64,
        max_step: usize,
        mut step: F,
    ) -> Result<T, E> {
        let mut pos = 0;
        while pos < buf.len() {
            pos = (pos + 1 + (lcg(rng) as usize % max_step)).min(buf.len());
            if let Some(res) = step(&buf[..pos]) {
                return res;
            }
        }
        panic!("trickle_random_chunks did not terminate on len={}", buf.len());
    }
    pub(super) fn assert_req_fused_matches_preparsed(
        buf: &[u8],
        cfg: &SecureConfig,
        label: &str,
    ) -> Result<SecureMetadata, SecureError> {
        let fused = match parse_request_secure(buf, &mut Request::default(), cfg) {
            Ok(SecureStatus::Complete(o)) => Ok(SecureMetadata {
                content_length: o.content_length,
                is_chunked: o.is_chunked,
                host: o.host,
                upgrade: o.upgrade,
                h2c_upgrade: o.h2c_upgrade,
                connection: o.connection,
            }),
            Ok(SecureStatus::Partial) => panic!("unexpected Partial ({label})"),
            Err(e) => Err(e),
        };
        let mut n = Request::default();
        parse_request(buf, &mut n).unwrap();
        let sh: Vec<SecHeader> = n.headers[..n.count]
            .iter()
            .map(|h| SecHeader { name: h.name, value: h.value })
            .collect();
        let exp = sec_val_req(buf, &sh, cfg, Some(n.path), n.version, Some(n.method));
        assert_eq!(fused, exp, "{label}");
        exp
    }
    pub(super) fn assert_resp_fused_matches_preparsed(
        buf: &[u8],
        cfg: &SecureConfig,
        label: &str,
    ) -> Result<SecureMetadata, SecureError> {
        let fused = match parse_response_secure(buf, &mut Response::default(), cfg) {
            Ok(SecureResponseStatus::Complete(o)) => Ok(SecureMetadata {
                content_length: o.content_length,
                is_chunked: o.is_chunked,
                host: None,
                upgrade: o.upgrade,
                h2c_upgrade: o.h2c_upgrade,
                connection: o.connection,
            }),
            Ok(SecureResponseStatus::Partial) => panic!("unexpected Partial ({label})"),
            Err(e) => Err(e),
        };
        let mut n = Response::default();
        parse_response(buf, &mut n).unwrap();
        let sh: Vec<SecHeader> = n.headers[..n.count]
            .iter()
            .map(|h| SecHeader { name: h.name, value: h.value })
            .collect();
        let exp = sec_val_resp(buf, &sh, cfg, n.version, Some(n.code));
        assert_eq!(fused, exp, "{label}");
        exp
    }

    pub(super) const RESP_SECURE_VALID_CASES: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Req-Id: abc\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
        b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nHost: a.example\r\nHost: b.example\r\nContent-Length: 1\r\n\r\nx",
        b"\r\nHTTP/1.1 200 Very Long Reason Phrase That Spans Multiple SWAR Words For Testing\r\nX-One:   spaced   \r\nContent-Length: 3\r\n\r\nabc",
    ];
    pub(super) const RESP_SECURE_FRAMING_ERR_CASES: &[(&[u8], SecureError)] = &[
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            SecureError::DuplicateContentLength,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::DuplicateTransferEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::ContentLengthAndTransferEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            SecureError::MalformedTransferEncoding,
        ),
        (
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::MalformedTransferEncoding,
        ),
        (b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
        (
            b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::UnexpectedBody,
        ),
        (b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
        (
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::UnexpectedBody,
        ),
        (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", SecureError::UnexpectedBody),
        (
            b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
            SecureError::UnexpectedBody,
        ),
        (b"HTTP/1.1 200 OK\r\nX_Custom: 1\r\n\r\n", SecureError::UnderscoreInHeaderName),
        (
            b"HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n",
            SecureError::ConnectionListsFramingHeader,
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 12abc\r\n\r\n", SecureError::MalformedContentLength),
    ];
    pub(super) const RESP_SECURE_CRLF_ERR_CASES: &[&[u8]] = &[
        b"\nHTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\n\r\n",
        b"HTTP/1.1 200\n\r\n",
        b"HTTP/1.1 200 \n\r\n",
        b"HTTP/1.1 200 OK\r\nX-A: 1\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-A: 1   \n\r\n",
        b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\n",
        b"HTTP/1.1 200 OK\r\n\n",
        b"HTTP/1.1 200 OK\nX-A: 1\n\n",
    ];

    pub(super) trait TestHeadContainer {
        type Head;
        fn head_val(&self) -> Self::Head;
        fn apply_head_val(&mut self, h: Self::Head);
        fn headers_mut(&mut self) -> &mut [Header];
    }
    impl<const N: usize> TestHeadContainer for RequestN<N> {
        type Head = RequestHead;
        fn head_val(&self) -> RequestHead {
            self.head()
        }
        fn apply_head_val(&mut self, h: RequestHead) {
            self.apply_head(h);
        }
        fn headers_mut(&mut self) -> &mut [Header] {
            &mut self.headers
        }
    }
    impl<const N: usize> TestHeadContainer for ResponseN<N> {
        type Head = ResponseHead;
        fn head_val(&self) -> ResponseHead {
            self.head()
        }
        fn apply_head_val(&mut self, h: ResponseHead) {
            self.apply_head(h);
        }
        fn headers_mut(&mut self) -> &mut [Header] {
            &mut self.headers
        }
    }

    pub(super) type TierFn<H> =
        unsafe fn(&[u8], &mut H, &mut [core::mem::MaybeUninit<Header>]) -> Result<usize, Error>;
    pub(super) type FusedTierFn<H> = unsafe fn(
        &[u8],
        &mut H,
        &mut [core::mem::MaybeUninit<Header>],
        &mut FramingState,
    ) -> Result<usize, Error>;

    pub(super) unsafe fn call_tier<C: TestHeadContainer>(
        buf: &[u8],
        out: &mut C,
        f: TierFn<C::Head>,
    ) -> Result<usize, Error> {
        let mut h = out.head_val();
        let r = unsafe { f(buf, &mut h, headers_as_uninit_mut(out.headers_mut())) };
        out.apply_head_val(h);
        r
    }
    pub(super) unsafe fn call_tier_fused<C: TestHeadContainer>(
        buf: &[u8],
        out: &mut C,
        accum: &mut FramingState,
        f: FusedTierFn<C::Head>,
    ) -> Result<usize, Error> {
        let mut h = out.head_val();
        let r = unsafe { f(buf, &mut h, headers_as_uninit_mut(out.headers_mut()), accum) };
        out.apply_head_val(h);
        r
    }
    pub(super) fn scalar_req<const N: usize>(
        buf: &[u8],
        out: &mut RequestN<N>,
    ) -> Result<usize, Error> {
        unsafe { call_tier(buf, out, scalar_parse_request) }
    }
    pub(super) fn scalar_resp<const N: usize>(
        buf: &[u8],
        out: &mut ResponseN<N>,
    ) -> Result<usize, Error> {
        unsafe { call_tier(buf, out, scalar_parse_response) }
    }

    macro_rules! for_each_simd_tier {
        (buf: $buf:expr, sse42: $sse:expr, avx2: $avx2:expr, avx512: $avx512:expr $(, neon: $neon:expr)?) => {{
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            { if has_sse42() { $sse; } if has_avx2() { $avx2; } }
            #[cfg(target_arch = "x86_64")]
            if has_avx512() { $avx512; }
            $( #[cfg(target_arch = "aarch64")] { $neon; } )?
            let _ = $buf;
        }};
    }

    pub(super) fn assert_all_req_tiers(
        buf: &[u8],
        raw_cap: bool,
    ) -> (Result<usize, Error>, Request) {
        let fix = |r| if raw_cap { r } else { norm_err(r) };
        let mut s = Request::default();
        let sr = fix(scalar_req(buf, &mut s));
        let check = |lbl: &str, r: Result<usize, Error>, o: Request| {
            assert_eq!(r, sr, "{lbl} vs swar req len={}", buf.len());
            if sr.is_ok() {
                assert_eq!(o, s);
            } else {
                assert_eq!(o.count, 0);
            }
        };
        if !raw_cap {
            let mut d = Request::default();
            check("dispatch", parse_request(buf, &mut d), d);
        }
        macro_rules! run {
            ($lbl:expr, $f:expr) => {{
                let mut o = Request::default();
                check($lbl, fix(unsafe { call_tier(buf, &mut o, $f) }), o);
            }};
        }
        for_each_simd_tier!(
            buf: buf,
            sse42: run!("sse42", crate::simd::parse_request_sse42),
            avx2: run!("avx2", crate::simd::parse_request_avx2),
            avx512: run!("avx512", if (32..64).contains(&buf.len()) { crate::simd::parse_request_tight_small } else { crate::simd::parse_request_tight }),
            neon: run!("neon", crate::simd::parse_request_neon)
        );
        (sr, s)
    }

    pub(super) fn assert_all_req_tiers_fused(buf: &[u8], cfg: &SecureConfig) {
        let (mut so, mut sf) = (Request::default(), FramingState::new(cfg));
        let sr = unsafe { call_tier_fused(buf, &mut so, &mut sf, scalar_parse_request_fused) };
        let sfin = sr.map(|n| {
            (n, sf.crlf_ok(), sf.finish(buf, Some(so.method), Some(so.path), so.version, None))
        });
        let check = |lbl: &str, r: Result<usize, Error>, o: Request, fs: FramingState| {
            assert_eq!(
                r.map(|n| (
                    n,
                    fs.crlf_ok(),
                    fs.finish(buf, Some(o.method), Some(o.path), o.version, None)
                )),
                sfin,
                "{lbl} fused req len={}",
                buf.len()
            );
            assert_eq!(o, so);
        };
        let (mut d, mut df) = (Request::default(), FramingState::new(cfg));
        check("dispatch", parse_request_internal_fused(buf, &mut d, &mut df), d, df);
        macro_rules! run {
            ($lbl:expr, $f:expr) => {{
                let (mut o, mut fs) = (Request::default(), FramingState::new(cfg));
                check($lbl, unsafe { call_tier_fused(buf, &mut o, &mut fs, $f) }, o, fs);
            }};
        }
        for_each_simd_tier!(
            buf: buf,
            sse42: run!("sse42", crate::simd::parse_request_sse42_fused),
            avx2: run!("avx2", crate::simd::parse_request_avx2_fused),
            avx512: run!("avx512", if (32..64).contains(&buf.len()) { crate::simd::parse_request_tight_small_fused } else { crate::simd::parse_request_tight_fused }),
            neon: run!("neon", crate::simd::parse_request_neon_fused)
        );
    }

    pub(super) fn assert_all_resp_tiers(buf: &[u8]) -> (Result<usize, Error>, Response) {
        let mut s = Response::default();
        let sr = scalar_resp(buf, &mut s);
        let check = |lbl: &str, r: Result<usize, Error>, o: Response| {
            assert_eq!(r, sr, "{lbl} vs swar resp len={}", buf.len());
            if sr.is_ok() {
                assert_eq!(o, s);
            }
        };
        let mut d = Response::default();
        check("dispatch", parse_response(buf, &mut d), d);
        macro_rules! run {
            ($lbl:expr, $f:expr) => {{
                let mut o = Response::default();
                check($lbl, unsafe { call_tier(buf, &mut o, $f) }, o);
            }};
        }
        for_each_simd_tier!(
            buf: buf,
            sse42: run!("sse42", crate::simd::parse_response_sse42),
            avx2: run!("avx2", crate::simd::parse_response_avx2),
            avx512: run!("avx512", if (32..64).contains(&buf.len()) { crate::simd::parse_response_tight_small } else { crate::simd::parse_response_tight })
        );
        (sr, s)
    }

    pub(super) fn assert_all_resp_tiers_fused(buf: &[u8], cfg: &SecureConfig) {
        let (mut so, mut sf) = (Response::default(), FramingState::new_response(cfg));
        let sr = unsafe { call_tier_fused(buf, &mut so, &mut sf, scalar_parse_response_fused) };
        let sfin =
            sr.map(|n| (n, sf.crlf_ok(), sf.finish(buf, None, None, so.version, Some(so.code))));
        let check = |lbl: &str, r: Result<usize, Error>, o: Response, fs: FramingState| {
            assert_eq!(
                r.map(|n| (n, fs.crlf_ok(), fs.finish(buf, None, None, o.version, Some(o.code)))),
                sfin,
                "{lbl} fused resp len={}",
                buf.len()
            );
            assert_eq!(o, so);
        };
        let (mut d, mut df) = (Response::default(), FramingState::new_response(cfg));
        check("dispatch", parse_response_internal_fused(buf, &mut d, &mut df), d, df);
        macro_rules! run {
            ($lbl:expr, $f:expr) => {{
                let (mut o, mut fs) = (Response::default(), FramingState::new_response(cfg));
                check($lbl, unsafe { call_tier_fused(buf, &mut o, &mut fs, $f) }, o, fs);
            }};
        }
        for_each_simd_tier!(
            buf: buf,
            sse42: run!("sse42", crate::simd::parse_response_sse42_fused),
            avx2: run!("avx2", crate::simd::parse_response_avx2_fused),
            avx512: run!("avx512", if (32..64).contains(&buf.len()) { crate::simd::parse_response_tight_small_fused } else { crate::simd::parse_response_tight_fused })
        );
    }

    pub(super) fn assert_all_headers_tiers(
        buf: &[u8],
        cap: usize,
    ) -> (Result<(usize, usize), Error>, Vec<Header>) {
        let mut sh = vec![Header::default(); cap];
        let sr = crate::simd::swar_parse_headers_into_const::<false>(
            buf,
            0,
            0,
            headers_as_uninit_mut(&mut sh),
            None,
        );
        let check = |lbl: &str, r: Result<(usize, usize), Error>, h: &[Header]| {
            assert_eq!(r, sr, "{lbl} vs swar headers len={}", buf.len());
            if let Ok((_, cnt)) = r {
                assert_eq!(&h[..cnt], &sh[..cnt], "{lbl} headers mismatch");
            }
        };
        let mut dh = vec![Header::default(); cap];
        check("dispatch", parse_headers(buf, &mut dh), &dh);
        for_each_simd_tier!(
            buf: buf,
            sse42: { let mut h = vec![Header::default(); cap]; check("sse42", unsafe { crate::simd::parse_headers_sse42(buf, &mut h) }, &h); },
            avx2: { let mut h = vec![Header::default(); cap]; check("avx2", unsafe { crate::simd::parse_headers_avx2(buf, &mut h) }, &h); },
            avx512: { let mut h = vec![Header::default(); cap]; check("avx512", unsafe { crate::simd::parse_headers_avx512(buf, &mut h) }, &h); },
            neon: { let mut h = vec![Header::default(); cap]; check("neon", unsafe { crate::simd::parse_headers_neon(buf, headers_as_uninit_mut(&mut h)) }, &h); }
        );
        (sr, sh)
    }

    pub(super) fn agree_all_req_tiers_8(buf: &[u8], sse42: bool, avx2: bool, avx512: bool) -> bool {
        let (mut sh, mut shdrs) = (RequestHead::default(), [Header::default(); 8]);
        let sr = norm_err(unsafe {
            scalar_parse_request(buf, &mut sh, headers_as_uninit_mut(&mut shdrs))
        });
        let check = |r: Result<usize, Error>, h: RequestHead, hdrs: &[Header; 8]| {
            norm_err(r) == sr
                && if sr.is_ok() {
                    h == sh && hdrs[..h.count] == shdrs[..sh.count]
                } else {
                    h.count == 0
                }
        };
        let (mut dh, mut hdrs) = (RequestHead::default(), [Header::default(); 8]);
        if !check(parse_request_with_headers(buf, &mut dh, &mut hdrs), dh, &hdrs) {
            return false;
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if sse42 {
                let mut h = RequestHead::default();
                if !check(
                    unsafe {
                        crate::simd::parse_request_sse42(
                            buf,
                            &mut h,
                            headers_as_uninit_mut(&mut hdrs),
                        )
                    },
                    h,
                    &hdrs,
                ) {
                    return false;
                }
            }
            if avx2 && (avx512 || buf.len() < 32) {
                let mut h = RequestHead::default();
                if !check(
                    unsafe {
                        crate::simd::parse_request_avx2(
                            buf,
                            &mut h,
                            headers_as_uninit_mut(&mut hdrs),
                        )
                    },
                    h,
                    &hdrs,
                ) {
                    return false;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if avx512 {
            let mut h = RequestHead::default();
            let f = if (32..64).contains(&buf.len()) {
                crate::simd::parse_request_tight_small
            } else {
                crate::simd::parse_request_tight
            };
            if !check(unsafe { f(buf, &mut h, headers_as_uninit_mut(&mut hdrs)) }, h, &hdrs) {
                return false;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let _ = (sse42, avx2, avx512);
            let mut h = RequestHead::default();
            if !check(
                unsafe {
                    crate::simd::parse_request_neon(buf, &mut h, headers_as_uninit_mut(&mut hdrs))
                },
                h,
                &hdrs,
            ) {
                return false;
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = (sse42, avx2, avx512);
        true
    }
}

#[cfg(test)]
mod secure_and_tier_tests {
    use super::test_support::{
        assert_all_req_tiers, assert_request_reset, lcg, padded, req_with_headers, scalar_req, sec,
        sec_err,
    };
    use super::*;

    fn req(buf: &[u8]) -> Result<usize, Error> {
        parse_request(buf, &mut Request::default())
    }
    fn both(buf: &[u8]) -> (Result<usize, Error>, Result<usize, Error>) {
        (req(buf), scalar_req(buf, &mut Request::default()))
    }
    fn verdicts_match(buf: &[u8]) {
        let (a, b) = both(buf);
        assert_eq!(a, b, "AVX vs scalar for {:?}", buf);
    }

    #[test]
    fn path_valid_swar_matches_scalar_oracle() {
        let oracle = |s: &[u8]| s.iter().all(|&b| (33..=126).contains(&b));
        for b in 0..=255u8 {
            assert_eq!(path_valid(&[b; 8]), oracle(&[b; 8]), "b={b:#x}");
            assert_eq!(path_valid(&[b; 9]), oracle(&[b; 9]), "b={b:#x}");
        }
        for pos in 0..16 {
            for bad in [0u8, 9, 31, 32, 127, 128, 200, 255] {
                let mut s = [b'a'; 16];
                s[pos] = bad;
                assert_eq!(path_valid(&s), oracle(&s));
            }
        }
        for bad in ["/café".as_bytes(), b"/\xc3\xa9", b"/\xff", b"/\xc3"] {
            assert!(!path_valid(bad));
        }
        let mut st = 0xabcdefu64;
        for _ in 0..2000 {
            let s: Vec<u8> =
                (0..(lcg(&mut st) % 41) as usize).map(|_| (lcg(&mut st) % 256) as u8).collect();
            assert_eq!(path_valid(&s), oracle(&s));
        }
        for _ in 0..500 {
            let s: Vec<u8> =
                (0..(lcg(&mut st) % 33) as usize).map(|_| 33 + (lcg(&mut st) % 94) as u8).collect();
            assert!(path_valid(&s));
        }
    }

    #[test]
    fn truncated_version_methods_colonless_and_trim() {
        assert_eq!(req(b"GET / HTXX"), Err(Error::Invalid));
        assert_eq!(req(b"GET / HTTP/1."), Err(Error::Incomplete));
        for (s, want) in [
            (&b"GET / HTXX"[..], Error::Invalid),
            (b"GET / HTTP/1.", Error::Incomplete),
            (b"GET / H", Error::Incomplete),
            (b"GET / X", Error::Invalid),
            (b"GET / HTTP/2", Error::Invalid),
            (b"GET / ", Error::Incomplete),
        ] {
            assert_eq!(version_and_crlf(s, 6).unwrap_err(), want);
        }

        for m in [
            &b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"CONNXXX / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"OPTIxxx / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"TRACx / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"PATCx / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"POSTAL / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"DELETEX / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GETX / HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            assert!(req(m).is_ok() && scalar_req(m, &mut Request::default()).is_ok());
            assert_eq!(sec_err(m), SecureError::UnknownMethod);
        }
        for m in [&b"DELE"[..], b"POST", b"GET", b"CONNEC"] {
            assert_eq!(both(m), (Err(Error::Incomplete), Err(Error::Incomplete)));
        }
        for p in [
            &b"GET /a\r\nX: HTTP/1.1\r\n\r\n"[..],
            b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            assert_eq!(req(p), Err(Error::Invalid));
        }

        let trailing =
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nbadline\r\n\r\n";
        assert!(trailing.len() >= 64);
        verdicts_match(trailing);
        assert_eq!(both(trailing).0, Err(Error::Invalid));
        assert_eq!(both(b"GET / HTTP/1.1\r\nHost: a.example\r\nBad").0, Err(Error::Incomplete));
        assert_eq!(
            both(b"GET / HTTP/1.1\r\nHost: a.example\r\nbadline\r\nX: y\r\n\r\n").0,
            Err(Error::Invalid)
        );
        assert_eq!(
            both(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length : 5\r\n\r\n").0,
            Err(Error::Invalid)
        );
        let trim_buf = b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n";
        let mut out = Request::default();
        parse_request(trim_buf, &mut out).unwrap();
        assert_eq!(out.header_slice(trim_buf, 1), (b"X".as_slice(), b"v".as_slice()));
    }

    #[test]
    fn secure_framing_host_underscores_target_and_limits() {
        let Ok(SecureStatus::Complete(o)) =
            sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello")
        else {
            panic!()
        };
        assert_eq!(
            (
                o.consumed,
                o.content_length,
                o.is_chunked,
                o.header_count,
                o.method.len,
                o.path.len,
                o.version,
                o.host.is_some()
            ),
            (54, Some(5), false, 2, 3, 1, 1, true)
        );
        let Ok(SecureStatus::Complete(o)) =
            sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n")
        else {
            panic!()
        };
        assert_eq!((o.is_chunked, o.content_length), (true, None));
        assert!(matches!(sec(b"GET / HTTP/1.0\r\nX: y\r\n\r\n"), Ok(SecureStatus::Complete(_))));

        for &(buf, want) in &[
            (&b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"[..], SecureError::DuplicateContentLength),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::DuplicateTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::ContentLengthAndTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", SecureError::DuplicateHost),
            (b"GET / HTTP/1.1\r\nX: y\r\n\r\n", SecureError::MissingHost),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: ___\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX_Forwarded_For: 1.2.3.4\r\n\r\n", SecureError::UnderscoreInHeaderName),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent_Length: 5\r\n\r\n", SecureError::UnderscoreInHeaderName),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHo_st: x\r\n\r\n", SecureError::UnderscoreInHeaderName),
            (b"GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"CONNECT internal-vault.corp:443 HTTP/1.1\r\nHost: public-allowed.com:443\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET * HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET //evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET http:/evil.com HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET http:evil.com HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT /path HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET http://user@evil.com/ HTTP/1.0\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n", SecureError::UnexpectedBody),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"GET / HTTP/1.1\nHost: a\n\n", SecureError::BareLineEnding),
            (b"GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", SecureError::BareLineEnding),
            (b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::TooManyLeadingEmptyLines),
            (b"\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", SecureError::TooManyLeadingEmptyLines),
        ] { assert_eq!(sec_err(buf), want, "{:?}", buf); }

        for v in [&b"+5"[..], b"5 5", b"5,5", b"", b"99999999999999999999999999"] {
            assert_eq!(
                sec_err(
                    &[b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: ", v, b"\r\n\r\n"].concat()
                ),
                SecureError::MalformedContentLength
            );
        }
        let cfg_te = SecureConfig { allow_te_list: true, ..Default::default() };
        assert!(matches!(
            parse_request_secure(
                b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                &mut Request::default(),
                &cfg_te
            ),
            Ok(SecureStatus::Complete(_))
        ));
        assert_eq!(
            parse_request_secure(
                b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
                &mut Request::default(),
                &cfg_te
            ),
            Err(SecureError::MalformedTransferEncoding)
        );

        for &h in &[
            &b"evil.com@legit.com"[..],
            b"legit.com/admin?x=1#",
            b"legit.com:80:8080",
            b"legit.com:abc",
            b"[::1",
            b"",
            b".example.com",
            b"example..com",
            b"evil[0].example.com",
            b"ex]ample.com",
            b"a%zz.example",
            b"a%b.example",
            b"[:::::::]",
            b"[::1%eth0]",
            b"[1:2:3:4:5:6:7:8:9]",
            b"[12345::1]",
            b"[:::]",
            b"[1::2::3]",
            b"[1:2:3:4:5:6:7:8:]",
            b"[:1]",
            b"[:::1]",
            b"[1:::2]",
            b"[1:2:::3]",
            b"[:::192.0.2.1]",
            b"[1:::192.0.2.1]",
            b"[:::ffff:1.2.3.4]",
            b"[1:::]",
            b"[1::2:3:4:5:6:7:8]",
            b"[::1:]",
            b"[1::2:]",
            b"[:1::]",
            b"[1:2:3:4:5:6:7:]",
            b"[1:2:3:4:5:6:7]",
        ] {
            assert_eq!(
                sec_err(&[b"GET / HTTP/1.1\r\nHost: ", h, b"\r\n\r\n"].concat()),
                SecureError::MalformedHost,
                "{:?}",
                h
            );
        }
        for &h in &[
            &b"legit.com:"[..],
            b"[::1]:8080",
            b"example.com:80",
            b"example.com.",
            b"[::]",
            b"[::1]",
            b"[1::]",
            b"[1::2]",
            b"[2001:db8::1]",
            b"[1::2:3:4:5:6:7]",
            b"[::1:2:3:4:5:6:7]",
            b"[1:2:3:4:5:6:7::]",
            b"[1:2:3:4:5:6:7:8]",
            b"[::ffff:192.0.2.1]",
            b"[1::192.0.2.1]",
            b"[1:2:3:4:5:6:192.0.2.1]",
            b"a%20b.example",
            b"example.com",
        ] {
            assert!(
                matches!(
                    sec(&[b"GET / HTTP/1.1\r\nHost: ", h, b"\r\n\r\n"].concat()),
                    Ok(SecureStatus::Complete(_))
                ),
                "{:?}",
                h
            );
        }

        for ok in [
            &b"GET /path?q=1 HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET http://a.example/ HTTP/1.0\r\n\r\n", b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"CONNECT Example.COM:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
            b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /%D8%A7%D9%84%D8%B1%D8%A6%D9%8A%D8%B3%D9%8A%D8%A9/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
        ] { assert!(matches!(sec(ok), Ok(SecureStatus::Complete(_))), "{:?}", ok); }

        for buf in [
            &b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length;foo: 5\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding(x): chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost/x: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX\x80: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX;foo: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x01b\r\n\r\n",
            "GET /الرئيسية/ HTTP/1.1\r\nHost: a.example\r\n\r\n".as_bytes(),
            "GET /中文/ HTTP/1.1\r\nHost: a.example\r\n\r\n".as_bytes(),
            b"GET /\xff HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET /\xc3\x28 HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET /a\x80b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /\xc3 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            verdicts_match(buf);
            assert_eq!(req(buf), Err(Error::Invalid));
            assert_eq!(sec_err(buf), SecureError::Parse(ParseError::Invalid));
        }
        for buf in [&b"GET /caf\xc3"[..], b"GET /\xe2\x82"] {
            verdicts_match(buf);
            assert_eq!(req(buf), Err(Error::Invalid));
        }

        let cfg_us = SecureConfig { strict_no_underscores: false, ..Default::default() };
        assert!(matches!(
            parse_request_secure(
                b"GET / HTTP/1.1\r\nHost: a\r\nX_Foo: v\r\n\r\n",
                &mut Request::default(),
                &cfg_us
            ),
            Ok(SecureStatus::Complete(_))
        ));
        for name in [b"H_ost".as_slice(), b"_Host", b"Host_", b"Ho_st", b"Content_Length"] {
            assert_eq!(
                parse_request_secure(
                    &[b"GET / HTTP/1.1\r\nHost: a\r\n", name, b": v\r\n\r\n"].concat(),
                    &mut Request::default(),
                    &cfg_us
                ),
                Err(SecureError::UnderscoreInHeaderName)
            );
        }

        let cfg_crlf = SecureConfig { strict_crlf: false, ..Default::default() };
        assert!(matches!(
            parse_request_secure(
                b"GET / HTTP/1.1\nHost: a\n\n",
                &mut Request::default(),
                &cfg_crlf
            ),
            Ok(SecureStatus::Complete(_))
        ));
        let cfg_lead = SecureConfig { max_leading_empty_lines: 4, ..Default::default() };
        assert!(matches!(
            parse_request_secure(
                b"\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
                &mut Request::default(),
                &cfg_lead
            ),
            Ok(SecureStatus::Complete(_))
        ));
        assert_eq!(
            parse_request_secure(
                b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
                &mut Request::default(),
                &cfg_lead
            ),
            Err(SecureError::TooManyLeadingEmptyLines)
        );
        let mut out2 = Request::default();
        assert!(
            parse_request(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out2).is_ok()
                && out2.count == 1
        );

        let head = b"POST /upload HTTP/1.1\r\nHost: a.example\r\nContent-Length: 2000000\r\n\r\n";
        let big_body = padded(head, 2_000_000, b'a', b"");
        let Ok(SecureStatus::Complete(o)) = sec(&big_body) else { panic!() };
        assert_eq!((o.consumed, o.content_length), (head.len(), Some(2_000_000)));
        assert_eq!(
            sec_err(&padded(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 70_000, b'a', b"")),
            SecureError::TooLarge
        );
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: a"), Ok(SecureStatus::Partial)));
        assert_eq!(
            parse_request_secure(
                &padded(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 20_000, b'a', b"\r\n\r\n"),
                &mut Request::default(),
                &SecureConfig { max_head: 16_384, ..Default::default() }
            ),
            Err(SecureError::TooLarge)
        );
    }

    #[test]
    fn secure_response_validator_and_stale_reset() {
        let cfg = SecureConfig::default();
        let p = |b: &[u8]| {
            let mut o = Request::default();
            parse_request(b, &mut o).unwrap();
            o
        };
        let (b_cl, b_dup, b_te) = (
            b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let (o_cl, o_dup, o_te) = (p(b_cl), p(b_dup), p(b_te));
        assert!(
            validate_response_headers(b_cl, &o_cl.headers, o_cl.count, &cfg, 1, Some(200)).is_ok()
        );
        assert!(validate_response_headers(b_cl, &o_cl.headers, o_cl.count, &cfg, 1, None).is_ok());
        for code in [100u16, 204, 304] {
            assert_eq!(
                validate_response_headers(b_cl, &o_cl.headers, o_cl.count, &cfg, 1, Some(code)),
                Err(SecureError::UnexpectedBody)
            );
        }
        assert_eq!(
            validate_response_headers(b_dup, &o_dup.headers, o_dup.count, &cfg, 1, Some(200)),
            Err(SecureError::DuplicateContentLength)
        );
        assert_eq!(
            validate_response_headers(b_te, &o_te.headers, o_te.count, &cfg, 0, Some(200)),
            Err(SecureError::MalformedTransferEncoding)
        );
        assert!(
            validate_response_headers(b_te, &o_te.headers, o_te.count, &cfg, 2, Some(200)).is_err()
        );
        assert!(
            validate_response_headers(b_te, &o_te.headers, o_te.count, &cfg, 1, Some(200)).is_ok()
        );
        assert_eq!(
            validate_response_headers(b_te, &o_te.headers, o_te.count, &cfg, 1, Some(304)),
            Err(SecureError::UnexpectedBody)
        );

        let mut out = Request::default();
        assert!(
            parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n", &mut out).is_ok()
                && out.count == 2
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\n\r\n", &mut out),
            Err(Error::Invalid)
        );
        assert_request_reset(&out);
        assert!(
            scalar_req(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out).is_ok() && out.count == 1
        );
        assert_eq!(
            scalar_req(b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\n\r\n", &mut out),
            Err(Error::Invalid)
        );
        assert_request_reset(&out);
        for (bad, want) in [
            (
                &b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
                SecureError::TooManyLeadingEmptyLines,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                SecureError::DuplicateContentLength,
            ),
        ] {
            assert!(matches!(
                parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n", &mut out, &cfg),
                Ok(SecureStatus::Complete(_))
            ));
            assert_eq!(parse_request_secure(bad, &mut out, &cfg), Err(want));
            assert_request_reset(&out);
        }

        let buf = b"GET / HTTP/1.1\r\nHost: a.example\r\nX: y\r\n\r\n";
        parse_request(buf, &mut out).unwrap();
        assert_eq!(
            out.header_slice_checked(buf, 0),
            Some((b"Host".as_slice(), b"a.example".as_slice()))
        );
        assert_eq!(out.header_slice_checked(buf, 1), Some((b"X".as_slice(), b"y".as_slice())));
        assert_eq!(out.header_slice_checked(buf, 2), None);
        for off in [1000u32, u32::MAX] {
            let mut forged = out.clone();
            forged.headers[0] =
                Header { name: Span { off, len: 10 }, value: Span { off: 0, len: 1 } };
            assert_eq!(forged.header_slice_checked(buf, 0), None);
        }
        assert_eq!(out.header_slice(buf, 0), (b"Host".as_slice(), b"a.example".as_slice()));
    }

    #[test]
    fn truncation_empty_name_and_header_cap_differential() {
        for buf in [&b"GET /a\x00b"[..], b"GET /a\x7fb", b"GET /0123456789\x00abc"] {
            verdicts_match(buf);
            assert_eq!(both(buf).0, Err(Error::Invalid));
        }
        for buf in [
            &b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX\x00"[..],
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX: v\x00",
            b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\nX: y",
        ] {
            verdicts_match(buf);
        }
        for buf in [
            &b"GET / HTTP/1.1\r\nHost: a.example\r\nBad"[..],
            b"GET /coo",
            b"GET / HTTP/1.1\r\nHost: a.example\r\nX: v",
        ] {
            verdicts_match(buf);
            assert_eq!(both(buf).0, Err(Error::Incomplete));
        }
        let small = b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n";
        let mid = padded(b"GET / HTTP/1.1\r\nHost: ", 33, b'a', b"\r\n: x\r\n\r\n");
        let big =
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\n: x\r\n\r\n";
        assert!(small.len() < 64 && mid.len() == 64 && big.len() > 64);
        for buf in [&small[..], &mid[..], &big[..]] {
            verdicts_match(buf);
            assert_eq!(both(buf).0, Err(Error::Invalid));
        }

        let buf48 = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, b"\r\n");
        let buf49 = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 48, b"\r\n");
        let trunc49 = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, b"X47: v");
        assert!(matches!(sec(&buf48), Ok(SecureStatus::Complete(_))));
        assert_eq!(req(&buf49), Err(Error::Invalid));
        assert_eq!(scalar_req(&buf49, &mut Request::default()), Err(Error::TooManyHeaders));
        assert_eq!(
            (sec_err(&buf49), sec_err(&trunc49)),
            (SecureError::TooLarge, SecureError::TooLarge)
        );
        assert_eq!(
            parse_request_secure(
                &buf49,
                &mut Request::default(),
                &SecureConfig { max_headers: 100, ..Default::default() }
            ),
            Err(SecureError::TooLarge)
        );
        assert!(matches!(
            sec(&req_with_headers(b"\r\nGET / HTTP/1.1\r\nHost: a\r\n", 47, b"\r\n")),
            Ok(SecureStatus::Complete(_))
        ));
        assert_eq!(
            sec_err(&req_with_headers(b"\r\nGET / HTTP/1.1\r\nHost: a\r\n", 48, b"\r\n")),
            SecureError::TooLarge
        );

        let full = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n", 70, b"\r\n");
        assert_eq!(sec_err(&full), SecureError::Parse(ParseError::Invalid));
        assert_eq!(sec_err(&full[..38]), SecureError::Parse(ParseError::Invalid));
        let mut failed = false;
        for len in 0..=full.len() {
            match sec(&full[..len]) {
                Ok(SecureStatus::Partial) => assert!(!failed),
                Err(SecureError::Parse(ParseError::Invalid)) => failed = true,
                other => panic!("prefix {len}: {other:?}"),
            }
        }
        assert!(failed && both(&full) == (Err(Error::Invalid), Err(Error::Invalid)));

        for first in [b" Fold: v\r\n\r\n".as_slice(), b"\tFold: v\r\n\r\n", b"\x00bad: v\r\n\r\n"] {
            let buf = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, first);
            assert_eq!(assert_all_req_tiers(&buf, true).0, Err(Error::Invalid));
            assert_eq!(sec_err(&buf), SecureError::Parse(ParseError::Invalid));
        }
    }

    #[test]
    fn swar_chunks_tabs_tchar_and_all_tiers_corpus() {
        for nlen in 1..=20usize {
            for vlen in [0usize, 1, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33] {
                verdicts_match(
                    &[
                        b"GET / HTTP/1.1\r\n",
                        &vec![b'X'; nlen][..],
                        b": ",
                        &vec![b'v'; vlen][..],
                        b"\r\n\r\n",
                    ]
                    .concat(),
                );
            }
        }
        let base = b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n";
        for bad in [0u8, 9, 10, 13, 31, 32, 127, 128] {
            for i in 0..base.len() {
                let mut m = base.to_vec();
                m[i] = bad;
                verdicts_match(&m);
            }
        }
        verdicts_match(b"GET / HTTP/1.1\r\nHost: a\r\nX1234567: v\x00\r\n\r\n");
        verdicts_match(b"GET / HTTP/1.1\r\nHost: a\r\nX12345678: v\r\nBad Name: x\r\n\r\n");

        for buf in [
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567\t89\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567890123456\t7890\r\n\r\n".to_vec(),
            padded(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 130, b'a', b"\tb\r\n\r\n"),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567890123\t\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: \t\r\n\r\n".to_vec(),
        ] {
            let (ra, b) = assert_all_req_tiers(&buf, false);
            if ra.is_ok() {
                let raw = &buf[b.headers[b.count - 1].value.off as usize..];
                let raw_val = &raw[..raw.iter().position(|&c| c == b'\r').unwrap_or(raw.len())];
                if raw_val.windows(2).any(|w| w[0] == b'\t' && w[1] != b' ' && w[1] != b'\t')
                    || (raw_val.len() > 1 && raw_val[0] == b'\t')
                {
                    assert!(b.headers[b.count - 1].value.as_slice(&buf).contains(&b'\t'));
                }
            }
        }

        for buf in [
            &b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n"[..],
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCookie: name=wookie\r\n\r\n",
            b"POST /x HTTP/1.0\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
            b"DELETE /y HTTP/1.1\r\nHost: a\r\nX:  v   \r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: v\x00\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX-no-colon\r\n\r\n", b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nX: v",
            b"GET / HTTP/1.1\r\nHost: a\r\n", b"GET /coo",
        ] { let _ = assert_all_req_tiers(buf, false); }
        let buf49 = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 48, b"\r\n");
        assert_eq!(assert_all_req_tiers(&buf49, true).0, Err(Error::TooManyHeaders));

        for b in 0..=255u8 {
            assert_eq!(crate::is_tchar_range(b), crate::TOKEN_MAP[b as usize], "byte {b}");
            let mut buf = b"GET / HTTP/1.1\r\n".to_vec();
            buf.push(b);
            buf.extend_from_slice(&padded(b": v", 60, b'a', b"\r\n\r\n"));
            let (r, out) = assert_all_req_tiers(&buf, false);
            if b == b'\n' {
                assert!(r.is_ok() && out.count == 0);
            } else {
                assert_eq!(r.is_ok(), crate::is_tchar_range(b));
            }
        }
    }

    #[test]
    fn normal_mode_checklist() {
        for buf in
            [&b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"CONNXXX / HTTP/1.1\r\nHost: a\r\n\r\n"]
        {
            assert!(req(buf).is_ok());
            assert_eq!(sec_err(buf), SecureError::UnknownMethod);
        }
        for buf in [
            &b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a\x7fb HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a\r\nX: HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHo st: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHo\x00st: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHo\x7fst: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHo;st: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x7fb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\tFold: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n",
        ] {
            assert_eq!(req(buf), Err(Error::Invalid), "{:?}", buf);
        }
        assert!(req(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n").is_ok());
        for buf in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHo st: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n",
            b"GET /a\x00b",
            b"GET / HTTP/1.1\r\nHost: a.example\r\nBad",
        ] {
            verdicts_match(buf);
        }
        assert!(req(
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"
        )
        .is_ok());
    }

    #[test]
    fn generic_cap_and_prefix_boundaries() {
        let rw = |k: usize| {
            req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", k.saturating_sub(1), b"\r\n")
        };
        let (mut r128, b100) = (RequestN::<128>::default(), rw(100));
        assert_eq!(parse_request(&b100, &mut r128).unwrap(), b100.len());
        assert_eq!(
            (r128.count, r128.headers_slice().len(), r128.header_slice(&b100, 99)),
            (100, 100, (b"X98".as_slice(), b"v".as_slice()))
        );
        assert_eq!(parse_request(&rw(129), &mut RequestN::<128>::default()), Err(Error::Invalid));
        let mut r256 = RequestN::<256>::default();
        parse_request(&rw(200), &mut r256).unwrap();
        assert_eq!(r256.count, 200);
        let mut r0 = RequestN::<0>::default();
        parse_request(b"GET / HTTP/1.1\r\n\r\n", &mut r0).unwrap();
        assert_eq!(r0.count, 0);
        assert_eq!(parse_request(&rw(1), &mut RequestN::<0>::default()), Err(Error::Invalid));
        let mut r48 = Request::default();
        parse_request(&rw(48), &mut r48).unwrap();
        assert_eq!(r48.count, 48);
        assert_eq!(parse_request(&rw(49), &mut Request::default()), Err(Error::Invalid));
        assert!(
            matches!(parse_request_secure_default(&b100, &mut RequestN::<128>::default()), Ok(SecureStatus::Complete(o)) if o.header_count == 100)
        );
        assert_eq!(
            parse_request_secure_default(&rw(129), &mut RequestN::<128>::default()),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_request_secure(
                &b100,
                &mut RequestN::<128>::default(),
                &SecureConfig { max_headers: 48, ..Default::default() }
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_request_secure(
                &rw(129),
                &mut RequestN::<128>::default(),
                &SecureConfig { max_headers: 200, ..Default::default() }
            ),
            Err(SecureError::TooLarge)
        );

        let full = b"GET /some/path?x=1 HTTP/1.1\r\nHost: example.com\r\nX-Custom: some-value-here\r\nAccept: */*\r\n\r\n";
        for l in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129] {
            if l >= full.len() {
                continue;
            }
            let p = &full[..l];
            assert_eq!(req(p), Err(Error::Incomplete), "normal {l}");
            assert!(
                matches!(
                    parse_request_secure_default(p, &mut Request::default()),
                    Ok(SecureStatus::Partial)
                ),
                "secure {l}"
            );
            assert_eq!(
                scalar_req(p, &mut Request::default()),
                Err(Error::Incomplete),
                "scalar {l}"
            );
        }
        let mut out = Request::default();
        assert_eq!(parse_request(full, &mut out).unwrap(), full.len());
        assert_eq!(out.count, 3);
        assert!(
            matches!(parse_request_secure_default(full, &mut Request::default()), Ok(SecureStatus::Complete(o)) if o.header_count == 3)
        );
    }
}

#[cfg(test)]
mod resume_tests {
    use super::test_support::{
        assert_all_headers_tiers, assert_response_reset, padded, req_with_headers, trickle_bytes,
        trickle_random_chunks, RESP_SECURE_CRLF_ERR_CASES, RESP_SECURE_FRAMING_ERR_CASES,
        RESP_SECURE_VALID_CASES,
    };
    use super::*;

    fn scratch(buf: &[u8]) -> (Result<usize, Error>, Request) {
        let mut out = Request::default();
        (parse_request(buf, &mut out), out)
    }
    fn hdr40() -> Vec<u8> {
        let mut b = b"GET /index HTTP/1.1\r\nHost: example.com\r\n".to_vec();
        for _ in 0..38 {
            b.extend_from_slice(b"X-H: v\r\n");
        }
        b.extend_from_slice(b"Cookie: a=b\r\n\r\n");
        b
    }
    fn big_like() -> Vec<u8> {
        let mut b =
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n".to_vec();
        b.extend_from_slice(b"X-Long: ");
        b.extend_from_slice(&[b'a'; 1500]);
        b.extend_from_slice(b"\r\nX-Long2: ");
        b.extend_from_slice(&[b'b'; 1200]);
        b.extend_from_slice(b"\r\n\r\n");
        b
    }

    #[test]
    fn resume_single_packet_fast_path_and_trickle_match_scratch() {
        for full in [b"GET /a HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n".to_vec(), hdr40(), big_like()] {
            let (sr, sout) = scratch(&full);
            // Fresh-cursor single-packet SIMD fast path matches one-shot and resets cursor.
            let (mut fout, mut fcur) = (Request::default(), ParseCursor::default());
            assert_eq!(parse_request_resume(&full, &mut fout, &mut fcur), sr);
            assert_eq!((fout, fcur), (sout.clone(), ParseCursor::default()));

            let (mut out, mut cur) = (Request::default(), ParseCursor::default());
            let r = trickle_bytes(&full, |s| match parse_request_resume(s, &mut out, &mut cur) {
                Err(Error::Incomplete) if s.len() < full.len() => None,
                res => Some(res),
            });
            assert_eq!((r, out, cur), (sr, sout, ParseCursor::default()));
        }
        for (full, mut st) in [(hdr40(), 0x1234u64), (big_like(), 0xabcdefu64)] {
            let (mut out, mut cur) = (Request::default(), ParseCursor::default());
            let r = trickle_random_chunks(&full, &mut st, 317, |s| {
                match parse_request_resume(s, &mut out, &mut cur) {
                    Err(Error::Incomplete) if s.len() < full.len() => None,
                    res => Some(res),
                }
            });
            let (sr, sout) = scratch(&full);
            assert_eq!((r, out, cur), (sr, sout, ParseCursor::default()));
        }
    }

    #[test]
    fn resume_checkpoints_cap_and_reuse() {
        for &(prefix, suffix, phase, pad_len, check_at) in &[
            (
                &b"GET /a HTTP/1.1\r\nHost: a\r\nX-Big: "[..],
                &b"\r\n\r\n"[..],
                2u8,
                40_000usize,
                20_000usize,
            ),
            (b"GET /a HTTP/1.1\r\nHost: a\r\n", b": v\r\n\r\n", 1, 5_000, 2_600),
            (b"GET /", b" HTTP/1.1\r\nHost: a\r\n\r\n", 3, 20_000, 10_000),
        ] {
            let full = padded(prefix, pad_len, b'a', suffix);
            let (mut out, mut cur) = (Request::default(), ParseCursor::default());
            for n in 1..=full.len() {
                let r = parse_request_resume(&full[..n], &mut out, &mut cur);
                if n < full.len() {
                    assert_eq!(r, Err(Error::Incomplete));
                    if n == check_at {
                        assert!(cur.phase == phase && cur.scan as usize >= n - 16);
                    }
                } else {
                    assert_eq!(r, Ok(full.len()));
                }
            }
            assert_eq!(out, scratch(&full).1);
        }

        let full = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 48, b"\r\n");
        assert_eq!(scratch(&full).0, Err(Error::Invalid));
        let (mut out, mut cur, mut n) = (Request::default(), ParseCursor::default(), 0usize);
        loop {
            n = (n + 13).min(full.len());
            match parse_request_resume(&full[..n], &mut out, &mut cur) {
                Err(Error::Incomplete) => assert!(n < full.len()),
                Err(Error::Invalid) => {
                    assert_eq!((out.count, cur), (0, ParseCursor::default()));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            parse_request_resume(b"GET /a HTTP/1.1\r\nHost: a\r\n", &mut out, &mut cur),
            Err(Error::Incomplete)
        );
        assert!(out.count == 1 && cur != ParseCursor::default());
        assert_eq!(
            parse_request_resume(
                b"GET /a HTTP/1.1\r\nHost: a\r\nBad Header: v\r\n\r\n",
                &mut out,
                &mut cur
            ),
            Err(Error::Invalid)
        );
        assert_eq!((out.count, cur, out.method), (0, ParseCursor::default(), Span::default()));
        let good = b"GET /b HTTP/1.1\r\nHost: b\r\n\r\n";
        for _ in 0..2 {
            assert_eq!(parse_request_resume(good, &mut out, &mut cur), Ok(good.len()));
            assert_eq!((out.count, cur), (1, ParseCursor::default()));
        }
    }

    #[test]
    fn secure_resume_matches_single_shot() {
        let cfg = SecureConfig::default();
        let valid: Vec<Vec<u8>> = vec![
            b"GET /index HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\n".to_vec(),
            b"POST /chunk HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec(),
            b"\r\nGET /lead HTTP/1.1\r\nHost: example.com\r\nX-Space:   val   \r\n\r\n".to_vec(),
            hdr40(),
            big_like(),
        ];
        let mut rng = 0xfeed_face_cafe_beefu64;
        for full in &valid {
            let mut single_out = Request::default();
            let single_st = parse_request_secure(full, &mut single_out, &cfg).unwrap();
            // Single-packet fresh-cursor SIMD fast path.
            let (mut fo, mut fc) = (Request::default(), ParseCursor::default());
            assert_eq!(parse_request_secure_resume(full, &mut fo, &mut fc, &cfg), Ok(single_st));
            assert_eq!((fo, fc), (single_out.clone(), ParseCursor::default()));
            for use_def in [false, true] {
                let (mut out, mut cur) = (Request::default(), ParseCursor::default());
                let got = trickle_bytes(full, |s| {
                    let r = if use_def {
                        parse_request_secure_default_resume(s, &mut out, &mut cur)
                    } else {
                        parse_request_secure_resume(s, &mut out, &mut cur, &cfg)
                    };
                    match r {
                        Ok(SecureStatus::Partial) => {
                            assert!(s.len() < full.len());
                            None
                        }
                        other => Some(other),
                    }
                });
                assert_eq!(
                    (got, cur, out),
                    (Ok(single_st), ParseCursor::default(), single_out.clone())
                );
            }
            for _ in 0..6 {
                let (mut ro, mut rc) = (Request::default(), ParseCursor::default());
                let got =
                    trickle_random_chunks(
                        full,
                        &mut rng,
                        29,
                        |s| match parse_request_secure_resume(s, &mut ro, &mut rc, &cfg) {
                            Ok(SecureStatus::Partial) => None,
                            other => Some(other),
                        },
                    );
                assert_eq!(
                    (got, rc, ro),
                    (Ok(single_st), ParseCursor::default(), single_out.clone())
                );
            }
        }

        let strict_cfg = SecureConfig::new().with_strict_crlf(true);
        let lim_hdr_cfg = SecureConfig { max_headers: 2, ..Default::default() };
        let small_head_cfg = SecureConfig { max_head: 32, ..Default::default() };
        for &(buf, ecfg, exp) in &[
            (&b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"[..], &cfg, SecureError::ContentLengthAndTransferEncoding),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", &cfg, SecureError::DuplicateContentLength),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg, SecureError::DuplicateTransferEncoding),
            (b"GET / HTTP/1.1\nHost: a\n\n", &strict_cfg, SecureError::BareLineEnding),
            (b"GET / HTTP/1.1\r\nX-A: 1\r\n\r\n", &cfg, SecureError::MissingHost),
            (b"FOOBAR / HTTP/1.1\r\nHost: a\r\n\r\n", &cfg, SecureError::UnknownMethod),
            (b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &cfg, SecureError::TooManyLeadingEmptyLines),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX-1: 1\r\nX-2: 2\r\n\r\n", &lim_hdr_cfg, SecureError::TooLarge),
            (b"GET /index HTTP/1.1\r\nHost: example.com\r\nX: y\r\n\r\n", &small_head_cfg, SecureError::TooLarge),
        ] {
            assert_eq!(parse_request_secure(buf, &mut Request::default(), ecfg), Err(exp));
            let (mut out, mut cur) = (Request::default(), ParseCursor::default());
            let got = trickle_bytes(buf, |s| match parse_request_secure_resume(s, &mut out, &mut cur, ecfg) {
                Ok(SecureStatus::Partial) => None, other => Some(other),
            });
            assert_eq!((got, out.count, cur), (Err(exp), 0, ParseCursor::default()));
            let good = b"GET /ok HTTP/1.1\r\nHost: ok\r\n\r\n";
            assert!(matches!(parse_request_secure_resume(good, &mut out, &mut cur, &cfg), Ok(SecureStatus::Complete(_))));
            assert_eq!((out.count, cur), (1, ParseCursor::default()));
            assert!(matches!(parse_request_secure_default_resume(good, &mut out, &mut cur), Ok(SecureStatus::Complete(_))));
            assert_eq!(cur, ParseCursor::default());
        }

        let (mut sr, mut sc) = (RequestN::<4>::default(), ParseCursor::default());
        assert_eq!(
            parse_request_secure_resume(
                b"GET / HTTP/1.1\r\nHost: a\r\nH1: 1\r\nH2: 2\r\nH3: 3\r\nH4: 4\r\n\r\n",
                &mut sr,
                &mut sc,
                &cfg
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!((sr.count, sc), (0, ParseCursor::default()));
        let fifty_two = req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 51, b"\r\n");
        let (mut br, mut bc) = (RequestN::<64>::default(), ParseCursor::default());
        assert!(
            matches!(parse_request_secure_resume(&fifty_two, &mut br, &mut bc, &SecureConfig { max_headers: 64, ..Default::default() }), Ok(SecureStatus::Complete(o)) if o.header_count == 52)
        );
        assert_eq!((br.count, bc), (52, ParseCursor::default()));

        let sample = b"\r\nGET /path HTTP/1.1\r\nHost: a.example\r\n\r\n";
        for (offset, count, scan, aux, phase) in [
            (999, 0, 0, 0, 0),
            (0, 99, 0, 0, 0),
            (22, 0, 10, 0, 1),
            (22, 0, 25, 24, 2),
            (2, 0, 10, 5, 3),
            (0, 0, 0, 0, 4),
            (0, 0, 0, 0, 5),
            (1, 0, 2, 1, 5),
            (0, 0, 3, 1, 5),
            (2, 0, 2, 0, 6),
            (0, 0, 2, 0, 6),
            (2, 0, 6, 0, 6),
            (0, 0, 0, 0, 7),
            (0, 0, 0, 0, 99),
        ] {
            let fc = ParseCursor { offset, count, scan, aux, phase };
            let (mut o1, mut c1) = (Request::default(), fc);
            assert_eq!(parse_request_resume(sample, &mut o1, &mut c1), Err(Error::Invalid));
            assert_eq!((o1.count, c1), (0, ParseCursor::default()));
            let (mut o2, mut c2) = (Request::default(), fc);
            assert!(parse_request_secure_resume(sample, &mut o2, &mut c2, &cfg).is_err());
            assert_eq!((o2.count, c2), (0, ParseCursor::default()));
        }
    }

    #[test]
    fn resume_linear_progress_leading_ows_method_and_empty_lines() {
        fn check_linear<T: PartialEq + core::fmt::Debug>(
            buf: &[u8],
            range: core::ops::Range<usize>,
            phase: u8,
            lag: usize,
            expected: T,
            mut step: impl FnMut(&[u8], &mut ParseCursor) -> Result<T, Error>,
        ) {
            let (mut cur, mut max_s, mut saw) = (ParseCursor::default(), 0u32, false);
            for i in 1..=buf.len() {
                let r = step(&buf[..i], &mut cur);
                if i < buf.len() {
                    assert_eq!(r, Err(Error::Incomplete));
                    if range.contains(&i) {
                        assert!(
                            cur.phase == phase
                                && cur.scan >= max_s
                                && (lag == usize::MAX || cur.scan as usize >= i - lag)
                        );
                        max_s = cur.scan;
                        saw = true;
                    }
                } else {
                    assert_eq!(r, Ok(expected));
                    break;
                }
            }
            assert!(saw);
        }

        let mut req_ows = b"GET / HTTP/1.1\r\nHost: a\r\nX-Ows: ".to_vec();
        for i in 0..2048usize {
            req_ows.push(if i % 2 == 0 { b' ' } else { b'\t' });
        }
        req_ows.extend_from_slice(b"tail-value  \r\n\r\n");

        let mut out = Request::default();
        check_linear(&req_ows, 101..2000, 2, 16, req_ows.len(), |s, c| {
            parse_request_resume(s, &mut out, c)
        });
        assert!(
            out.get_header(&req_ows, b"X-Ows") == Some(b"tail-value".as_slice())
                && out == scratch(&req_ows).1
        );

        let hdr_ows = &req_ows[16..];
        let mut hdrs = [Header::default(); 8];
        check_linear(hdr_ows, 101..2000, 2, 16, (hdr_ows.len(), 2), |s, c| {
            parse_headers_resume(s, &mut hdrs, c)
        });
        assert_eq!(hdrs[1].value.as_slice(hdr_ows), b"tail-value");

        let req_meth = padded(b"", 2048, b'M', b" /path HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut mout = Request::default();
        check_linear(&req_meth, 33..2000, 6, 0, req_meth.len(), |s, c| {
            parse_request_resume(s, &mut mout, c)
        });
        assert!(
            mout.method_slice(&req_meth) == &vec![b'M'; 2048][..] && mout == scratch(&req_meth).1
        );

        let req_empty =
            [b"\r\n".repeat(512), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()].concat();
        let mut eout = Request::default();
        check_linear(&req_empty, 4..1000, 5, 1, req_empty.len(), |s, c| {
            parse_request_resume(s, &mut eout, c)
        });
        assert_eq!(eout.count, 1);

        let resp_empty =
            [b"\r\n".repeat(128), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]
                .concat();
        let mut rout = Response::default();
        check_linear(&resp_empty, 4..250, 5, usize::MAX, resp_empty.len(), |s, c| {
            parse_response_resume(s, &mut rout, c)
        });
        assert_eq!((rout.code, rout.count), (200, 1));
    }

    #[test]
    fn parse_headers_and_resume_full_matrix() {
        assert_eq!(parse_headers(b"\r\n", &mut []), Ok((2, 0)));
        assert_eq!(parse_headers(b"\n", &mut []), Ok((1, 0)));
        assert_eq!(parse_headers(b"", &mut []), Err(Error::Incomplete));
        assert_eq!(parse_headers(b"\r", &mut []), Err(Error::Incomplete));
        let mut cursor = ParseCursor::default();
        assert_eq!(parse_headers_resume(b"\r\n", &mut [], &mut cursor), Ok((2, 0)));
        assert_eq!(parse_headers_resume(b"\n", &mut [], &mut cursor), Ok((1, 0)));
        assert_eq!(cursor, ParseCursor::default());

        let (b31, b32, b33) = (
            b"X-A: 0123456789012345678901\r\n\r\n",
            b"X-A: 01234567890123456789012\r\n\r\n",
            b"X-A: 012345678901234567890123\r\n\r\n",
        );
        let (b63, b64, b65) = (
            b"X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef012\r\n\r\n",
            b"X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef0123\r\n\r\n",
            b"X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef01234\r\n\r\n",
        );
        for &buf in &[
            &b"\r\n"[..], b"\n", b"X-A: 1\r\n\r\n", b"X-A:  \tval\t  \r\nX-Empty:\r\n\r\nbody",
            b31, b32, b33, b"Host: example.com\r\nContent-Length: 42\r\n\r\n", b63, b64, b65,
            b"Trailer-One: alpha-beta-gamma\r\nTrailer-Two:   0123456789abcdef0123456789abcdef   \r\nTrailer-Three: ok\r\n\r\ntrailing",
        ] {
            let (sr, sh) = assert_all_headers_tiers(buf, 16);
            let (end, cnt) = sr.unwrap();
            let (mut fh, mut fc) = ([Header::default(); 16], ParseCursor::default());
            assert_eq!(parse_headers_resume(buf, &mut fh, &mut fc), Ok((end, cnt)));
            assert_eq!((&fh[..cnt], fc), (&sh[..cnt], ParseCursor::default()));
            let (mut rh, mut cur) = ([Header::default(); 16], ParseCursor::default());
            let done = trickle_bytes(buf, |s| match parse_headers_resume(s, &mut rh, &mut cur) {
                Err(Error::Incomplete) => None, other => Some(other),
            });
            assert_eq!((done, cur, &rh[..cnt]), (Ok((end, cnt)), ParseCursor::default(), &sh[..cnt]));
            assert_eq!(parse_headers_resume(b"Reuse: ok\r\n\r\n", &mut rh, &mut cur), Ok((13, 1)));
            assert_eq!(cur, ParseCursor::default());
        }

        for &buf in &[
            &b"\rX"[..], b" bad: 1\r\n\r\n", b"\tbad: 1\r\n\r\n", b": val\r\n\r\n", b"NoColon\r\n\r\n",
            b"Bad Name: 1\r\n\r\n", b"X-A: a\x00b\r\n\r\n", b"X-A: a\x7fb\r\n\r\n", b"X-A: val\rX\r\n\r\n",
            b"X-Long-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nNoColonLine\r\n\r\n",
            b"X-Long-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nBad(Name): 1\r\n\r\n",
        ] {
            assert_eq!(assert_all_headers_tiers(buf, 8).0, Err(Error::Invalid));
            let (mut h3, mut cur) = ([Header::default(); 8], ParseCursor::default());
            assert_eq!(parse_headers_resume(buf, &mut h3, &mut cur), Err(Error::Invalid));
            assert_eq!(cur, ParseCursor::default());
            assert_eq!(parse_headers_resume(b"Ok: 1\r\n\r\n", &mut h3, &mut cur), Ok((9, 1)));
        }

        let (mut one_slot, mut cur) = ([Header::default(); 1], ParseCursor::default());
        assert_eq!(parse_headers(b"A: 1\r\nB: 2\r\n\r\n", &mut one_slot), Err(Error::Invalid));
        assert_eq!(
            parse_headers_resume(b"A: 1\r\nB: 2\r\n\r\n", &mut one_slot, &mut cur),
            Err(Error::Invalid)
        );
        let huge = padded(b"X-Big: ", crate::simd::MAX_TOTAL + 16, b'a', b"");
        let mut slots = [Header::default(); 4];
        assert_eq!(parse_headers(&huge, &mut slots), Err(Error::Invalid));
        assert_eq!(parse_headers_resume(&huge, &mut slots, &mut cur), Err(Error::Invalid));

        for (offset, count, scan, aux, phase) in [
            (0, 0, 0, 0, 3),
            (0, 0, 0, 0, 4),
            (0, 0, 0, 0, 99),
            (0, 1, 0, 0, 0),
            (0, 10, 0, 0, 0),
            (999, 0, 0, 0, 0),
            (5, 0, 2, 0, 1),
            (0, 0, 999, 0, 1),
            (0, 0, 5, 0, 2),
            (0, 0, 5, 3, 2),
            (0, 0, 8, 8, 2),
        ] {
            let mut fc = ParseCursor { offset, count, scan, aux, phase };
            assert_eq!(
                parse_headers_resume(b"X-Header: value\r\n\r\n", &mut slots, &mut fc),
                Err(Error::Invalid)
            );
            assert_eq!(fc, ParseCursor::default());
        }
    }

    #[test]
    fn parse_response_resume_and_secure_resume_full_matrix() {
        let cfg = SecureConfig::default();
        let mut rng = 0x1234_5678_9abc_def0u64;
        let good = b"HTTP/1.1 204 No Content\r\n\r\n";

        for &buf in RESP_SECURE_VALID_CASES {
            let (mut single, mut sec_single) = (Response::default(), Response::default());
            let sn = parse_response(buf, &mut single).unwrap();
            let sst = parse_response_secure(buf, &mut sec_single, &cfg).unwrap();
            // Fresh-cursor single-packet SIMD fast path.
            let (mut fo, mut fc) = (Response::default(), ParseCursor::default());
            assert_eq!(parse_response_resume(buf, &mut fo, &mut fc), Ok(sn));
            assert_eq!((&fo, fc), (&single, ParseCursor::default()));
            assert_eq!(parse_response_secure_resume(buf, &mut fo, &mut fc, &cfg), Ok(sst));
            assert_eq!((&fo, fc), (&sec_single, ParseCursor::default()));

            let (mut out, mut cur) = (Response::default(), ParseCursor::default());
            let got = trickle_bytes(buf, |s| match parse_response_resume(s, &mut out, &mut cur) {
                Err(Error::Incomplete) => None,
                other => Some(other),
            });
            assert_eq!((got, cur, &out), (Ok(sn), ParseCursor::default(), &single));
            assert_eq!(parse_response_resume(good, &mut out, &mut cur), Ok(good.len()));

            for use_def in [false, true] {
                let (mut so, mut sc) = (Response::default(), ParseCursor::default());
                let gst = trickle_bytes(buf, |s| {
                    let r = if use_def {
                        parse_response_secure_default_resume(s, &mut so, &mut sc)
                    } else {
                        parse_response_secure_resume(s, &mut so, &mut sc, &cfg)
                    };
                    match r {
                        Ok(SecureResponseStatus::Partial) => None,
                        other => Some(other),
                    }
                });
                assert_eq!((gst, sc, &so), (Ok(sst), ParseCursor::default(), &sec_single));
                let reuse = if use_def {
                    parse_response_secure_default_resume(good, &mut so, &mut sc)
                } else {
                    parse_response_secure_resume(good, &mut so, &mut sc, &cfg)
                };
                assert!(
                    matches!(reuse, Ok(SecureResponseStatus::Complete(_)))
                        && sc == ParseCursor::default()
                );
            }
            for _ in 0..10 {
                let (mut ro, mut rc) = (Response::default(), ParseCursor::default());
                let res =
                    trickle_random_chunks(
                        buf,
                        &mut rng,
                        7,
                        |s| match parse_response_secure_resume(s, &mut ro, &mut rc, &cfg) {
                            Ok(SecureResponseStatus::Partial) => None,
                            other => Some(other),
                        },
                    );
                assert_eq!((res, rc, &ro), (Ok(sst), ParseCursor::default(), &sec_single));
            }
        }

        for &(buf, exp) in RESP_SECURE_FRAMING_ERR_CASES {
            let (mut out, mut cur) = (Response::default(), ParseCursor::default());
            let got = trickle_bytes(buf, |s| {
                match parse_response_secure_resume(s, &mut out, &mut cur, &cfg) {
                    Ok(SecureResponseStatus::Partial) => None,
                    other => Some(other),
                }
            });
            assert_eq!(got, Err(exp));
            assert_response_reset(&out);
            assert_eq!(cur, ParseCursor::default());
        }

        let (bad, ok) = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        );
        let (mut r1, mut c1) = (Response::default(), ParseCursor::default());
        assert_eq!(
            parse_response_resume(b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", &mut r1, &mut c1),
            Err(Error::Invalid)
        );
        assert_eq!((r1.count, c1), (0, ParseCursor::default()));
        assert_eq!(parse_response_resume(ok, &mut r1, &mut c1), Ok(ok.len()));
        for use_def in [false, true] {
            let (mut r, mut c) = (Response::default(), ParseCursor::default());
            let err = if use_def {
                parse_response_secure_default_resume(bad, &mut r, &mut c)
            } else {
                parse_response_secure_resume(bad, &mut r, &mut c, &cfg)
            };
            assert_eq!(
                (err, r.count, c),
                (Err(SecureError::ContentLengthAndTransferEncoding), 0, ParseCursor::default())
            );
            let res = if use_def {
                parse_response_secure_default_resume(ok, &mut r, &mut c)
            } else {
                parse_response_secure_resume(ok, &mut r, &mut c, &cfg)
            };
            assert!(matches!(res, Ok(SecureResponseStatus::Complete(_))));
        }

        let lenient = SecureConfig::new().with_strict_crlf(false);
        for &buf in RESP_SECURE_CRLF_ERR_CASES {
            let (mut out, mut cur) = (Response::default(), ParseCursor::default());
            assert_eq!(
                parse_response_secure_resume(buf, &mut out, &mut cur, &cfg),
                Err(SecureError::BareLineEnding)
            );
            assert_response_reset(&out);
            assert!(
                matches!(
                    parse_response_secure_resume(buf, &mut out, &mut cur, &lenient),
                    Ok(SecureResponseStatus::Complete(_))
                ) && cur == ParseCursor::default()
            );
        }
        let (mut out, mut cur) = (Response::default(), ParseCursor::default());
        assert_eq!(
            parse_response_secure_resume(
                b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
                &mut out,
                &mut cur,
                &cfg
            ),
            Err(SecureError::TooManyLeadingEmptyLines)
        );
        let small_head = SecureConfig::new().with_max_head(64);
        let big_inc = padded(b"HTTP/1.1 200 OK\r\nX-Pad: ", 57, b'a', b"");
        assert_eq!(
            parse_response_secure_resume(&big_inc[..40], &mut out, &mut cur, &small_head),
            Ok(SecureResponseStatus::Partial)
        );
        assert_eq!(
            parse_response_secure_resume(&big_inc, &mut out, &mut cur, &small_head),
            Err(SecureError::TooLarge)
        );
        assert_response_reset(&out);
        assert_eq!(
            parse_response_secure_resume(
                b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n",
                &mut out,
                &mut cur,
                &SecureConfig::new().with_max_headers(1)
            ),
            Err(SecureError::TooLarge)
        );
        assert_response_reset(&out);

        // Monotonic scan + forged cursors.
        let msg = b"HTTP/1.1 200 ReasonPhraseLongEnoughToCheckMonotonicScan\r\nX-Long-Header-Name: SomeLongHeaderValueForScanCheck\r\n\r\n";
        let (mut saw, mut prev) = ([false; 5], [0u32; 5]);
        for i in 1..=msg.len() {
            match parse_response_resume(&msg[..i], &mut out, &mut cur) {
                Ok(n) => {
                    assert_eq!((n, cur), (msg.len(), ParseCursor::default()));
                    break;
                }
                Err(Error::Incomplete) => {
                    if let p @ (1 | 2 | 4) = cur.phase {
                        let idx = p as usize;
                        if saw[idx] {
                            assert!(cur.scan >= prev[idx]);
                        }
                        saw[idx] = true;
                        prev[idx] = cur.scan;
                    }
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(saw[4] && saw[1] && saw[2] && out.code == 200);
        assert_eq!(out.reason_slice(msg), b"ReasonPhraseLongEnoughToCheckMonotonicScan");
        assert_eq!(
            out.get_header(msg, b"x-long-header-name"),
            Some(b"SomeLongHeaderValueForScanCheck".as_slice())
        );

        let sample = b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n";
        for (offset, count, scan, aux, phase) in [
            (0, 0, 0, 0, 3),
            (0, 0, 0, 0, 5),
            (0, 1, 0, 0, 0),
            (999, 0, 0, 0, 0),
            (13, 0, 13, (2 << 16) | 200, 4),
            (13, 0, 13, (1 << 16) | 1000, 4),
            (5, 0, 5, (1 << 16) | 200, 4),
            (13, 0, 10, (1 << 16) | 200, 4),
            (14, 0, 14, (1 << 16) | 200, 4),
            (17, 49, 0, 0, 0),
        ] {
            let fc = ParseCursor { offset, count, scan, aux, phase };
            let (mut r1, mut c1) = (Response::default(), fc);
            assert_eq!(parse_response_resume(sample, &mut r1, &mut c1), Err(Error::Invalid));
            assert_eq!((c1, r1), (ParseCursor::default(), Response::default()));
            let (mut r2, mut c2) = (Response::default(), fc);
            assert_eq!(
                parse_response_secure_resume(sample, &mut r2, &mut c2, &cfg),
                Err(SecureError::Parse(ParseError::Invalid))
            );
            assert_eq!((c2, r2), (ParseCursor::default(), Response::default()));
        }
    }
}

#[cfg(test)]
mod byte_pair_and_truncation_tests {
    use super::test_support::{assert_all_req_tiers, norm_err, padded};
    use super::*;

    #[test]
    fn truncated_inputs_and_oversize_buffer() {
        let pad = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        for (tail, want) in [
            (&b"X("[..], Err(Error::Invalid)),
            (b"X\xff", Err(Error::Invalid)),
            (b"X;Y", Err(Error::Invalid)),
            (b"X@Y", Err(Error::Invalid)),
            (b"X{Y", Err(Error::Invalid)),
            (b"X", Err(Error::Incomplete)),
            (b"X: v\x01", Err(Error::Invalid)),
            (b"X: v", Err(Error::Incomplete)),
        ] {
            let (r, out) = assert_all_req_tiers(&[pad.as_slice(), tail].concat(), false);
            assert_eq!((r, out.count), (want, 0));
        }
        let full = padded(b"GET / HTTP/1.1\r\nHost: ", 40, b'a', b"\r\nX(Y: v\r\nZ: w\x01\r\n\r\n");
        for len in 0..=full.len() {
            let _ = assert_all_req_tiers(&full[..len], false);
        }
        assert_eq!(parse_request(&full, &mut Request::default()), Err(Error::Invalid));

        let big = padded(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 2_000_000, b'a', b"");
        let mut out = Request::default();
        assert_eq!(parse_request(&big, &mut out), Ok(27));
        assert_eq!(out.count, 1);
        assert_eq!(
            parse_request(
                &padded(b"GET / HTTP/1.1\r\nHost: a\r\n", 2_000_000, b'a', b""),
                &mut Request::default()
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            parse_request(
                &padded(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", crate::simd::MAX_TOTAL, b'a', b""),
                &mut Request::default()
            ),
            Ok(27)
        );
    }

    fn check_byte_pairs(pre: &[u8], fill: usize, post: &[u8], label: &str) {
        let total = pre.len() + fill + post.len();
        let mut buf = [b'a'; 96];
        buf[..pre.len()].copy_from_slice(pre);
        buf[pre.len() + fill..total].copy_from_slice(post);
        #[cfg(target_arch = "x86_64")]
        let (s, a2, a5) = (has_sse42(), has_avx2(), has_avx512());
        #[cfg(target_arch = "x86")]
        let (s, a2, a5) = (has_sse42(), has_avx2(), false);
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let (s, a2, a5) = (false, false, false);
        for off in 0..8usize {
            let p = pre.len() + off;
            for x in 0..=255u8 {
                buf[p] = x;
                for y in 0..=255u8 {
                    buf[p + 1] = y;
                    assert!(
                        test_support::agree_all_req_tiers_8(&buf[..total], s, a2, a5),
                        "{label} divergence ({x:#x},{y:#x})@{off}"
                    );
                }
            }
            buf[p] = b'a';
            buf[p + 1] = b'a';
        }
    }

    #[test]
    fn all_byte_pairs_agree_in_value() {
        check_byte_pairs(
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nX-Test: ",
            24,
            b"\r\n\r\n",
            "value",
        );
    }
    #[test]
    fn all_byte_pairs_agree_in_name() {
        check_byte_pairs(
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n",
            16,
            b": v\r\n\r\n",
            "name",
        );
    }
    #[test]
    fn all_byte_pairs_agree_in_path() {
        check_byte_pairs(
            b"GET /",
            24,
            b" HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
            "path",
        );
    }

    #[test]
    fn tab_then_control_byte_rejected_on_every_path() {
        for c in (0u8..32).filter(|&b| !matches!(b, 9 | 10 | 13)).chain(core::iter::once(127)) {
            let buf =
                [b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t".as_slice(), &[c], b"b\r\n\r\n"].concat();
            let _ = assert_all_req_tiers(&buf, false);
            assert_eq!(norm_err(parse_request(&buf, &mut Request::default())), Err(Error::Invalid));
            assert_eq!(
                norm_err(parse_request_resume(
                    &buf,
                    &mut Request::default(),
                    &mut ParseCursor::default()
                )),
                Err(Error::Invalid)
            );
        }
        for off in 0..16usize {
            let mut val = vec![b'a'; 200];
            val[136 + off] = 9;
            val[136 + off + 1] = 0x08;
            let buf = [b"GET / HTTP/1.1\r\nHost: a\r\nX: ".as_slice(), &val, b"\r\n\r\n"].concat();
            let _ = assert_all_req_tiers(&buf, false);
            assert_eq!(norm_err(parse_request(&buf, &mut Request::default())), Err(Error::Invalid));
        }
        assert!(parse_request_secure_default(
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t\x08b\r\n\r\n",
            &mut Request::default()
        )
        .is_err());
    }
}

#[cfg(test)]
mod span_response_tests {
    use super::test_support::{
        assert_all_req_tiers, assert_all_req_tiers_fused, assert_all_resp_tiers,
        assert_all_resp_tiers_fused, assert_response_reset, padded, resp_with_headers, scalar_resp,
        trickle_bytes, RESP_SECURE_CRLF_ERR_CASES, RESP_SECURE_FRAMING_ERR_CASES,
        RESP_SECURE_VALID_CASES,
    };
    use super::*;

    fn diff_with_strict(buf: &[u8]) {
        let (mut so, mut sc) = (Response::default(), Response::default());
        let (sr, scr) = (parse_response(buf, &mut so), scalar_resp(buf, &mut sc));
        assert_eq!(sr, scr, "SIMD vs scalar resp for {:?}", buf);
        if sr.is_ok() {
            assert_eq!(so, sc);
        }
        let mut strict_hdrs = [crate::EMPTY_HEADER; MAX_HEADERS];
        let mut strict_resp = crate::Response::new(&mut strict_hdrs);
        match (sr, strict_resp.parse(buf)) {
            (Ok(sn), Ok(crate::Status::Complete(rn))) => {
                assert_eq!(
                    (sn, Some(so.version), Some(so.code), so.count),
                    (rn, strict_resp.version, strict_resp.code, strict_resp.headers.len())
                );
                let rb = so.reason_slice(buf);
                if rb.iter().all(|&b| b < 0x80) {
                    assert_eq!(rb, strict_resp.reason.unwrap().as_bytes());
                }
                for (i, h) in strict_resp.headers.iter().enumerate().take(so.count) {
                    assert_eq!(so.header_slice(buf, i), (h.name.as_bytes(), h.value));
                }
            }
            (Err(Error::Incomplete), Ok(crate::Status::Partial))
            | (Err(Error::Invalid), Err(_)) => {}
            (a, b) => panic!("diff mismatch {:?}: span={a:?} strict={b:?}", buf),
        }
    }

    #[test]
    fn response_basic_differential_cap_and_error_display() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        let mut out = Response::default();
        assert_eq!(parse_response(buf, &mut out).unwrap(), buf.len() - 5);
        assert_eq!(
            (out.version, out.code, out.reason_slice(buf), out.count, out.headers_slice().len()),
            (1, 200, b"OK".as_slice(), 2, 2)
        );
        assert_eq!(
            out.header_slice(buf, 0),
            (b"Content-Type".as_slice(), b"text/plain".as_slice())
        );
        assert_eq!(out.header_slice(buf, 1), (b"Content-Length".as_slice(), b"5".as_slice()));
        assert_eq!(
            out.header_slice_checked(buf, 0),
            Some((b"Content-Type".as_slice(), b"text/plain".as_slice()))
        );
        assert_eq!(out.header_slice_checked(buf, 2), None);
        let mut forged = out.clone();
        forged.headers[0] =
            Header { name: Span { off: u32::MAX, len: 4 }, value: Span { off: 0, len: 1 } };
        assert_eq!(forged.header_slice_checked(buf, 0), None);

        for c in [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..], b"HTTP/1.0 404 Not Found\r\nServer: test\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 07:00:00 GMT\r\n\r\n",
            b"HTTP/1.1 200 \r\nHost: a\r\n\r\n", b"HTTP/1.1 200\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 200\nHost: a\n\n", b"HTTP/1.1 200 OK\nX-A: 1\nX-B:  2 \t \n\n",
            b"\r\nHTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\n\r\n",
            b"\n\nHTTP/1.1 503 Service Unavailable\r\nRetry-After: 120\r\n\r\n",
            b"HTTP/1.1 200 A very long reason phrase that crosses 32 and 64 byte SIMD block boundaries easily!!\r\nX-Long: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n",
            b"HTTP/1.1 200 OK\twith\ttab\r\nX-Val: a\tb\r\n\r\n",
            b"HTTP/1.1 200 \xe3\x81\xb2\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 000 Custom\r\n\r\n", b"HTTP/1.1 999 MaxCode\r\n\r\n",
        ] {
            diff_with_strict(c);
            for cut in 0..c.len() { diff_with_strict(&c[..cut]); }
        }
        for c in [
            &b"HTTP/2.0 200 OK\r\n\r\n"[..],
            b"HTTP/1.2 200 OK\r\n\r\n",
            b"HTTX",
            b"HTTP/1.1\t200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 20a OK\r\n\r\n",
            b"HTTP/1.1 2a",
            b"HTTP/1.1 a",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\rX\n\r\n",
            b"HTTP/1.1 200 O\x00K\r\n\r\n",
            b"HTTP/1.1 200 O\x7fK\r\n\r\n",
            b"HTTP/1.1 200\rX\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n: empty\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: bad\x01val\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: 1\r\n\rX",
        ] {
            diff_with_strict(c);
        }

        let mut b48 = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..48 {
            b48.extend_from_slice(
                format!("X-Resp-{i:02}: val-{i:02}-0123456789abcdef\r\n").as_bytes(),
            );
        }
        b48.extend_from_slice(b"\r\n");
        diff_with_strict(&b48);
        let b49 = resp_with_headers(49);
        assert_eq!(parse_response(&b49, &mut out), Err(Error::Invalid));
        assert_eq!((out.count, out.code), (0, 0));
        let mut out64 = ResponseN::<64>::default();
        assert_eq!(parse_response(&b49, &mut out64), Ok(b49.len()));
        assert_eq!((out64.count, out64.code), (49, 200));

        let mut big = b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Type: application/json; charset=utf-8\r\n".to_vec();
        for i in 0..12 {
            big.extend_from_slice(
                format!("Set-Cookie: c{i}={}\r\n", "0123456789abcdef".repeat(4)).as_bytes(),
            );
        }
        big.extend_from_slice(b"\r\n");
        assert!(assert_all_resp_tiers(&big).0.is_ok());

        fn assert_err<E: core::error::Error>(e: E, s: &str) {
            assert_eq!(format!("{e}"), s);
        }
        assert_err(Error::Incomplete, "incomplete HTTP message");
        assert_err(Error::Invalid, "invalid HTTP syntax");
        assert_err(Error::TooManyHeaders, "too many HTTP headers");
    }

    #[test]
    fn secure_limits_and_error_precedence_parity() {
        let check_err = |buf: &[u8], cfg: &SecureConfig, exp: SecureError, lbl: &str| {
            assert_eq!(
                parse_request_secure(buf, &mut Request::default(), cfg),
                Err(exp),
                "fused {lbl}"
            );
            assert_eq!(
                parse_request_secure_resume(
                    buf,
                    &mut Request::default(),
                    &mut ParseCursor::default(),
                    cfg
                ),
                Err(exp),
                "resume {lbl}"
            );
            let mut raw = Request::default();
            if exp != SecureError::BareLineEnding {
                if let Ok(n) = parse_request(buf, &mut raw) {
                    if n <= cfg.max_head {
                        assert_eq!(
                            marbhttp_header_secure::validate_request_headers_strict(
                                buf,
                                &raw.headers[..raw.count],
                                cfg,
                                Some(raw.path),
                                raw.version,
                                Some(raw.method)
                            ),
                            Err(exp),
                            "val {lbl}"
                        );
                    }
                }
            }
        };
        let check_ok = |buf: &[u8], cfg: &SecureConfig, lbl: &str| {
            let rf = parse_request_secure(buf, &mut Request::default(), cfg);
            let rr = parse_request_secure_resume(
                buf,
                &mut Request::default(),
                &mut ParseCursor::default(),
                cfg,
            );
            assert!(matches!(rf, Ok(SecureStatus::Complete(_))) && rf == rr, "ok {lbl}");
        };

        let def = SecureConfig::default();
        let n256 = padded(b"GET / HTTP/1.1\r\nHost: example.com\r\n", 256, b'A', b": v\r\n\r\n");
        check_ok(&n256, &def, "name 256");
        assert!(matches!(
            parse_request_secure_default(&n256, &mut Request::default()),
            Ok(SecureStatus::Complete(_))
        ));
        assert!(matches!(
            parse_request_secure_default_resume(
                &n256,
                &mut Request::default(),
                &mut ParseCursor::default()
            ),
            Ok(SecureStatus::Complete(_))
        ));
        for len in [257usize, 300] {
            let r = padded(b"GET / HTTP/1.1\r\nHost: example.com\r\n", len, b'A', b": v\r\n\r\n");
            check_err(&r, &def, SecureError::TooLarge, "name over");
            assert_eq!(
                parse_request_secure_default(&r, &mut Request::default()),
                Err(SecureError::TooLarge)
            );
            assert_eq!(
                parse_request_secure_default_resume(
                    &r,
                    &mut Request::default(),
                    &mut ParseCursor::default()
                ),
                Err(SecureError::TooLarge)
            );
        }

        let cfg_v = SecureConfig { max_value: 128, ..Default::default() };
        check_ok(
            &padded(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", 128, b'v', b"\r\n\r\n"),
            &cfg_v,
            "val 128",
        );
        for len in [129usize, 512] {
            check_err(
                &padded(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", len, b'v', b"\r\n\r\n"),
                &cfg_v,
                SecureError::TooLarge,
                "val over",
            );
        }

        let cfg_big = SecureConfig { max_head: 131_072, ..Default::default() };
        check_ok(
            &padded(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", 65_536, b'v', b"\r\n\r\n"),
            &cfg_big,
            "val 64k",
        );
        for len in [65_537usize, 70_000] {
            check_err(
                &padded(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", len, b'v', b"\r\n\r\n"),
                &cfg_big,
                SecureError::TooLarge,
                "val >64k",
            );
        }

        check_err(
            &padded(b"GET / HTTP/1.1\r\nHost: bad..host\r\n", 300, b'A', b": v\r\n\r\n"),
            &def,
            SecureError::MalformedHost,
            "host<name",
        );
        check_err(
            &padded(b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Big: ", 512, b'v', b"\r\n\r\n"),
            &cfg_v,
            SecureError::MalformedHost,
            "host<val",
        );
        check_err(
            &padded(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ",
                200,
                b'v',
                b"\r\nX-Bare: 1\n\r\n",
            ),
            &cfg_v,
            SecureError::BareLineEnding,
            "crlf<val",
        );
        check_err(
            &padded(b"FOOBAR / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", 200, b'v', b"\r\n\r\n"),
            &cfg_v,
            SecureError::UnknownMethod,
            "method<val",
        );
        check_err(
            &padded(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ", 200, b'v', b"\r\n\r\n"),
            &SecureConfig { max_headers: 1, max_value: 128, ..Default::default() },
            SecureError::TooLarge,
            "hdrs+val",
        );
        check_err(
            &padded(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ",
                200,
                b'v',
                b"\r\nBad Name: x\r\n\r\n",
            ),
            &cfg_v,
            SecureError::Parse(ParseError::Invalid),
            "syntax<val",
        );

        // Simultaneous max_headers overflow + BareLineEnding + UnknownMethod precedence (request & response, one-shot & resumable).
        // Request precedence: strict_crlf > validate_method > max_headers.
        // Response precedence: max_headers > strict_crlf.
        let tight = SecureConfig { max_headers: 1, ..Default::default() };
        let req_combo = b"FOOBAR / HTTP/1.1\nHost: a\r\nX-2: 2\r\n\r\n";
        assert_eq!(
            parse_request_secure(req_combo, &mut Request::default(), &tight),
            Err(SecureError::BareLineEnding)
        );
        assert_eq!(
            parse_request_secure_resume(
                req_combo,
                &mut Request::default(),
                &mut ParseCursor::default(),
                &tight
            ),
            Err(SecureError::BareLineEnding)
        );
        let req_method_hdrs = b"FOOBAR / HTTP/1.1\r\nHost: a\r\nX-2: 2\r\n\r\n";
        assert_eq!(
            parse_request_secure(req_method_hdrs, &mut Request::default(), &tight),
            Err(SecureError::UnknownMethod)
        );
        assert_eq!(
            parse_request_secure_resume(
                req_method_hdrs,
                &mut Request::default(),
                &mut ParseCursor::default(),
                &tight
            ),
            Err(SecureError::UnknownMethod)
        );
        let resp_combo = b"HTTP/1.1 200 OK\nX-1: 1\r\nX-2: 2\r\n\r\n";
        assert_eq!(
            parse_response_secure(resp_combo, &mut Response::default(), &tight),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_response_secure_resume(
                resp_combo,
                &mut Response::default(),
                &mut ParseCursor::default(),
                &tight
            ),
            Err(SecureError::TooLarge)
        );
    }

    #[test]
    fn metadata_layout_cross_tier_and_response_secure_matrix() {
        let (rqh, rph) =
            (core::mem::offset_of!(Request, headers), core::mem::offset_of!(Response, headers));
        for off in [
            core::mem::offset_of!(Request, count),
            core::mem::offset_of!(Request, method),
            core::mem::offset_of!(Request, path),
            core::mem::offset_of!(Request, version),
        ] {
            assert!(off < 64 && off < rqh);
        }
        for off in [
            core::mem::offset_of!(Response, count),
            core::mem::offset_of!(Response, reason),
            core::mem::offset_of!(Response, code),
            core::mem::offset_of!(Response, version),
        ] {
            assert!(off < 64 && off < rph);
        }
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            (core::mem::size_of::<Request>(), core::mem::size_of::<Response>(), rqh, rph),
            (800, 792, 28, 20)
        );
        assert_eq!((RequestN::<0>::default().count, ResponseN::<0>::default().count), (0, 0));

        let long_val_req = padded(
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nX-Long: ",
            192,
            b'x',
            b"\r\nX-Next-Header-Name: val\twith\ttab\r\n\r\n",
        );
        let mut med_multi = b"PUT /items/42 HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        for i in 0..8 {
            med_multi.extend_from_slice(
                format!("X-Header-{i:02}: value-{i:02}-abcdefghijkl\r\n").as_bytes(),
            );
        }
        med_multi.extend_from_slice(b"\r\n");
        let bad_long_val =
            padded(b"DELETE /x HTTP/1.1\r\nHost: a\r\nX-Big: ", 80, b'a', b"\x7ftail\r\n\r\n");
        for buf in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"POST /a HTTP/1.1\r\nHost: x\r\n\r\n",
            b"PATCH /p HTTP/1.1\r\nHost: x\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
            b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
            b"CUSTOM /z HTTP/1.1\r\nHost: x\r\n\r\n",
            b"\r\nPOST /lead HTTP/1.1\r\nHost: x\r\n\r\n",
            &med_multi,
            &long_val_req,
            &bad_long_val,
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Trunc: abcdefghijklmnopqrstuvwxyz",
        ] {
            let _ = assert_all_req_tiers(buf, false);
        }

        let long_resp = padded(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Data: ",
            200,
            b'z',
            b"\r\n\r\n",
        );
        for buf in [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n",
            b"HTTP/1.0 204\r\n\r\n",
            b"HTTP/1.1 200\nContent-Length: 0\n\n",
            b"HTTP/1.1 20",
            b"HTTP/1.1 20X",
            b"HTTP/1.1X",
            b"HTTP/1.",
            &long_resp,
        ] {
            let _ = assert_all_resp_tiers(buf);
        }

        // validate_response_headers max_headers cap + PartialEq derives.
        let b65 = resp_with_headers(65);
        let (mut r128, mut r128b) = (ResponseN::<128>::default(), ResponseN::<128>::default());
        parse_response(&b65, &mut r128).unwrap();
        parse_response(&b65, &mut r128b).unwrap();
        assert_eq!(
            (
                r128.count,
                r128 == r128b,
                crate::ParserConfig::default() == crate::ParserConfig::default()
            ),
            (65, true, true)
        );
        assert!(validate_response_headers(
            &b65,
            &r128.headers,
            r128.count,
            &SecureConfig::new().with_max_headers(128),
            r128.version,
            Some(r128.code)
        )
        .is_ok());
        assert_eq!(
            validate_response_headers(
                &b65,
                &r128.headers,
                r128.count,
                &SecureConfig::new().with_max_headers(64),
                r128.version,
                Some(r128.code)
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            validate_response_headers(
                &b65,
                &r128.headers[..10],
                11,
                &SecureConfig::new().with_max_headers(128),
                r128.version,
                Some(r128.code)
            ),
            Err(SecureError::Parse(ParseError::Invalid))
        );

        // parse_response_secure parity and limits.
        let cfg = SecureConfig::default();
        for &buf in RESP_SECURE_VALID_CASES {
            let (mut rs, mut rd, mut rn) =
                (Response::default(), Response::default(), Response::default());
            let Ok(SecureResponseStatus::Complete(o)) = parse_response_secure(buf, &mut rs, &cfg)
            else {
                panic!()
            };
            assert_eq!(
                parse_response_secure_default(buf, &mut rd),
                Ok(SecureResponseStatus::Complete(o))
            );
            let n = parse_response(buf, &mut rn).unwrap();
            let ms = validate_response_headers(
                buf,
                &rn.headers,
                rn.count,
                &cfg,
                rn.version,
                Some(rn.code),
            )
            .unwrap();
            assert_eq!(
                ms,
                validate_preparsed_response_headers(
                    buf,
                    &rn.headers,
                    rn.count,
                    &cfg,
                    rn.version,
                    Some(rn.code)
                )
                .unwrap()
            );
            assert_eq!(
                (
                    o.consumed,
                    o.version,
                    o.code,
                    o.reason,
                    o.header_count,
                    o.content_length,
                    o.is_chunked,
                    o.upgrade,
                    o.h2c_upgrade
                ),
                (
                    n,
                    rn.version,
                    rn.code,
                    rn.reason,
                    rn.count,
                    ms.content_length,
                    ms.is_chunked,
                    ms.upgrade,
                    ms.h2c_upgrade
                )
            );
            assert!(rs == rd && rs == rn);
        }
        for &(buf, exp) in RESP_SECURE_FRAMING_ERR_CASES {
            let mut r = Response::default();
            parse_response_secure(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n", &mut r, &cfg)
                .unwrap();
            assert_eq!(parse_response_secure(buf, &mut r, &cfg), Err(exp));
            assert_response_reset(&r);
            let mut rn = Response::default();
            parse_response(buf, &mut rn).unwrap();
            assert_eq!(
                validate_response_headers(
                    buf,
                    &rn.headers,
                    rn.count,
                    &cfg,
                    rn.version,
                    Some(rn.code)
                ),
                Err(exp)
            );
        }
        let lenient = SecureConfig::new().with_strict_crlf(false);
        for &buf in RESP_SECURE_CRLF_ERR_CASES {
            let mut r = Response::default();
            assert_eq!(parse_response_secure(buf, &mut r, &cfg), Err(SecureError::BareLineEnding));
            assert_response_reset(&r);
            assert!(matches!(
                parse_response_secure(buf, &mut r, &lenient),
                Ok(SecureResponseStatus::Complete(_))
            ));
        }
        let mut r = Response::default();
        assert_eq!(
            parse_response_secure(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &cfg),
            Err(SecureError::TooManyLeadingEmptyLines)
        );
        let allow2 = SecureConfig::new().with_max_leading_empty_lines(2);
        assert!(matches!(
            parse_response_secure(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &allow2),
            Ok(SecureResponseStatus::Complete(_))
        ));
        assert_eq!(
            parse_response_secure(b"\r\n\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &allow2),
            Err(SecureError::BareLineEnding)
        );

        let sh = SecureConfig::new().with_max_head(64);
        assert_eq!(
            parse_response_secure(
                &padded(b"HTTP/1.1 200 OK\r\nX-Pad: ", 64, b'a', b"\r\n\r\n"),
                &mut r,
                &sh
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_response_secure(
                &padded(b"HTTP/1.1 200 OK\r\nX-Pad: ", 64, b'a', b""),
                &mut r,
                &sh
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_response_secure(b"HTTP/1.1 200 OK\r\nX-A: 1", &mut r, &sh),
            Ok(SecureResponseStatus::Partial)
        );
        let hp = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n";
        let Ok(SecureResponseStatus::Complete(o)) =
            parse_response_secure(&padded(hp, 100_000, b'z', b""), &mut r, &sh)
        else {
            panic!()
        };
        assert_eq!((o.consumed, o.content_length), (hp.len(), Some(100_000)));
        let h50 = resp_with_headers(50);
        assert_eq!(parse_response_secure(&h50, &mut r, &cfg), Err(SecureError::TooLarge));
        let mut r64 = ResponseN::<64>::default();
        assert!(matches!(
            parse_response_secure_default(&h50, &mut r64),
            Ok(SecureResponseStatus::Complete(_))
        ));
        assert_eq!(
            parse_response_secure(&h50, &mut r64, &SecureConfig::new().with_max_headers(10)),
            Err(SecureError::TooLarge)
        );
        assert_eq!(r64.count, 0);
        assert_eq!(
            validate_preparsed_response_headers(
                b"HTTP/1.1 200 OK\r\n\r\n",
                &r.headers[..2],
                3,
                &cfg,
                1,
                Some(200)
            ),
            Err(SecureError::Parse(ParseError::Invalid))
        );
    }

    #[test]
    fn cross_tier_fused_differential_and_iter_lookup() {
        let mut med_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_vec();
        for i in 0..10 {
            med_resp.extend_from_slice(
                format!("X-Header-{i:02}: value-{i:02}-abcdefghijkl\r\n").as_bytes(),
            );
        }
        med_resp.extend_from_slice(b"Content-Length: 12345\r\n\r\n");
        let long_resp = padded(
            b"HTTP/1.1 200 OK\r\nX-Data: ",
            200,
            b'k',
            b"\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let bare_resp =
            padded(b"HTTP/1.1 200 OK\r\nX-Long: ", 80, b'b', b"\nContent-Length: 5\r\n\r\n");
        let cl_te_resp = padded(
            b"HTTP/1.1 200 OK\r\nX-Pad: ",
            70,
            b'p',
            b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let cfg = SecureConfig::default();
        for &buf in &[
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-Trunc: abcdefghijklmnopqrstuvwxyz",
            &med_resp,
            &long_resp,
            &bare_resp,
            &cl_te_resp,
        ] {
            assert_all_resp_tiers_fused(buf, &cfg);
        }

        let med_req = b"GET /api/v1/items HTTP/1.1\r\nHost: example.com\r\nX-M: 12345\r\n\r\n";
        let mut long_req =
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 99\r\n".to_vec();
        for i in 0..8 {
            long_req
                .extend_from_slice(format!("X-H{i}: value-{i}-padding-0123456789\r\n").as_bytes());
        }
        long_req.extend_from_slice(b"\r\n");
        let bare_req = padded(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ",
            48,
            b'a',
            b"\nX-Next: ok\r\n\r\n",
        );
        let cl_te_req = padded(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ",
            48,
            b'b',
            b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        for strict_us in [false, true] {
            let c =
                SecureConfig::new().with_strict_crlf(true).with_strict_no_underscores(strict_us);
            for &buf in &[
                &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n",
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                b"GET / HTTP/1.1\r\nX-No-Host: 1\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nX_Bad: 1\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: a\r\nX-Ctrl: v\x01\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nX-Trunc: abcdefghijklmnopqrstuvwxyz",
                med_req, &long_req, &bare_req, &cl_te_req,
            ] { assert_all_req_tiers_fused(buf, &c); }
        }

        // headers_iter & get_header
        let req_buf = b"GET /test HTTP/1.1\r\nHost: a.example\r\nX-Dup: first\r\nContent-Type: text/plain\r\nx-dup: second\r\n\r\n";
        let mut req = Request::default();
        parse_request(req_buf, &mut req).unwrap();
        assert_eq!(
            (req.method_slice(req_buf), req.path_slice(req_buf)),
            (b"GET".as_slice(), b"/test".as_slice())
        );
        let mut it = req.headers_iter(req_buf);
        assert_eq!((it.len(), it.size_hint()), (4, (4, Some(4))));
        assert_eq!(it.next(), Some((b"Host".as_slice(), b"a.example".as_slice())));
        assert_eq!(it.next_back(), Some((b"x-dup".as_slice(), b"second".as_slice())));
        assert_eq!(it.next(), Some((b"X-Dup".as_slice(), b"first".as_slice())));
        assert_eq!(it.next_back(), Some((b"Content-Type".as_slice(), b"text/plain".as_slice())));
        assert_eq!((it.len(), it.next(), it.next_back()), (0, None, None));
        assert_eq!(
            (
                req.get_header(req_buf, b"host"),
                req.get_header(req_buf, b"HOST"),
                req.get_header(req_buf, b"X-DUP"),
                req.get_header(req_buf, b"content-type"),
                req.get_header(req_buf, b"Missing")
            ),
            (
                Some(b"a.example".as_slice()),
                Some(b"a.example".as_slice()),
                Some(b"first".as_slice()),
                Some(b"text/plain".as_slice()),
                None
            )
        );
        assert_eq!(
            (
                req.header_slice_checked(req_buf, 0),
                req.header_slice_checked(req_buf, 4),
                req.header_slice_checked(&req_buf[..10], 0)
            ),
            (Some((b"Host".as_slice(), b"a.example".as_slice())), None, None)
        );

        let resp_buf =
            b"HTTP/1.1 200 OK\r\nServer: mh\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\n\r\n";
        let mut resp = Response::default();
        parse_response(resp_buf, &mut resp).unwrap();
        assert_eq!(resp.reason_slice(resp_buf), b"OK");
        assert_eq!(
            resp.headers_iter(resp_buf).rev().collect::<Vec<_>>(),
            vec![
                (b"set-cookie".as_slice(), b"b=2".as_slice()),
                (b"Set-Cookie".as_slice(), b"a=1".as_slice()),
                (b"Server".as_slice(), b"mh".as_slice())
            ]
        );
        assert_eq!(
            (
                resp.get_header(resp_buf, b"SET-COOKIE"),
                resp.get_header(resp_buf, b"server"),
                resp.get_header(resp_buf, b"Date")
            ),
            (Some(b"a=1".as_slice()), Some(b"mh".as_slice()), None)
        );

        let mut er = Request::default();
        parse_request(b"GET / HTTP/1.1\r\n\r\n", &mut er).unwrap();
        assert_eq!(
            (
                er.headers_iter(b"GET / HTTP/1.1\r\n\r\n").len(),
                er.get_header(b"GET / HTTP/1.1\r\n\r\n", b"Host")
            ),
            (0, None)
        );

        let mut lbuf = b"GET / HTTP/1.1\r\n".to_vec();
        for len in 1..=32usize {
            lbuf.extend((0..len).map(|i| b'A' + (i % 26) as u8));
            lbuf.extend_from_slice(format!(": v{len}\r\n").as_bytes());
        }
        lbuf.extend_from_slice(b"X-0-!-'-_: nonalpha\r\n\r\n");
        let mut lreq = Request::default();
        parse_request(&lbuf, &mut lreq).unwrap();
        assert_eq!(lreq.get_header(&lbuf, b""), None);
        for len in 1..=32usize {
            let q: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            assert_eq!(lreq.get_header(&lbuf, &q), Some(format!("v{len}").as_bytes()));
        }
        assert_eq!(lreq.get_header(&lbuf, b"x-0-!-'-_"), Some(b"nonalpha".as_slice()));
        for bad_q in [&b"X-P-!-'-_"[..], b"X-0-A-'-_", b"X-0-!-`-_"] {
            assert_eq!(lreq.get_header(&lbuf, bad_q), None);
        }
    }

    #[test]
    fn slice_and_uninit_span_apis_full_matrix() {
        use core::mem::MaybeUninit;
        let (req_buf, resp_buf, hdr_buf) = (
            b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 4\r\nX-Tag: v1\r\n\r\nbody",
            b"Host: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
        );
        let cfg = SecureConfig::default();
        let (mut breq, mut bsreq, mut bresp, mut bsresp) =
            (Request::default(), Request::default(), Response::default(), Response::default());
        let (brn, bsrst, brpn, bsrpst) = (
            parse_request(req_buf, &mut breq).unwrap(),
            parse_request_secure(req_buf, &mut bsreq, &cfg).unwrap(),
            parse_response(resp_buf, &mut bresp).unwrap(),
            parse_response_secure(resp_buf, &mut bsresp, &cfg).unwrap(),
        );

        let (mut rh, mut rhdrs) = (RequestHead::default(), [Header::default(); 8]);
        assert_eq!(parse_request_with_headers(req_buf, &mut rh, &mut rhdrs), Ok(brn));
        assert_eq!(
            (
                rh.method_slice(req_buf),
                rh.path_slice(req_buf),
                rh.version,
                rh.count,
                &rhdrs[..rh.count]
            ),
            (b"GET".as_slice(), b"/items?a=1".as_slice(), 1, 3, breq.headers_slice())
        );
        let (mut uh, mut ubuf) =
            (RequestHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        assert_eq!(
            parse_request_with_uninit_headers(req_buf, &mut uh, &mut ubuf).unwrap(),
            (brn, breq.headers_slice())
        );
        assert_eq!(uh, rh);
        let (mut rsh, mut rshdrs, mut rcur) =
            (RequestHead::default(), [Header::default(); 8], ParseCursor::default());
        assert_eq!(
            trickle_bytes(req_buf, |s| {
                match parse_request_resume_with_headers(s, &mut rsh, &mut rshdrs, &mut rcur) {
                    Err(Error::Incomplete) if s.len() < req_buf.len() => None,
                    o => Some(o),
                }
            }),
            Ok(brn)
        );
        assert_eq!((rsh, &rshdrs[..rsh.count]), (rh, breq.headers_slice()));

        let (mut srh, mut srhdrs) = (RequestHead::default(), [Header::default(); 8]);
        assert_eq!(
            parse_request_secure_with_headers(req_buf, &mut srh, &mut srhdrs, &cfg),
            Ok(bsrst)
        );
        assert_eq!((srh, &srhdrs[..srh.count]), (rh, bsreq.headers_slice()));
        let (mut suh, mut subuf) =
            (RequestHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        assert_eq!(
            parse_request_secure_with_uninit_headers(req_buf, &mut suh, &mut subuf, &cfg).unwrap(),
            (bsrst, bsreq.headers_slice())
        );
        let (mut sp, mut spbuf) =
            (RequestHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        let (pst, psl) =
            parse_request_secure_with_uninit_headers(&req_buf[..20], &mut sp, &mut spbuf, &cfg)
                .unwrap();
        assert_eq!(
            (pst, psl.is_empty(), sp),
            (SecureStatus::Partial, true, RequestHead::default())
        );
        let (mut se, mut sebuf) =
            (RequestHead::default(), [const { MaybeUninit::<Header>::uninit() }; 2]);
        assert_eq!(
            parse_request_secure_with_uninit_headers(req_buf, &mut se, &mut sebuf, &cfg)
                .unwrap_err(),
            SecureError::TooLarge
        );
        assert_eq!(se, RequestHead::default());
        let (mut srh2, mut srhdrs2, mut scur) =
            (RequestHead::default(), [Header::default(); 8], ParseCursor::default());
        assert_eq!(
            trickle_bytes(req_buf, |s| {
                match parse_request_secure_resume_with_headers(
                    s,
                    &mut srh2,
                    &mut srhdrs2,
                    &mut scur,
                    &cfg,
                ) {
                    Ok(SecureStatus::Partial) if s.len() < req_buf.len() => None,
                    o => Some(o),
                }
            }),
            Ok(bsrst)
        );
        assert_eq!((srh2, &srhdrs2[..srh2.count]), (rh, bsreq.headers_slice()));

        let (mut rph, mut rphdrs) = (ResponseHead::default(), [Header::default(); 8]);
        assert_eq!(parse_response_with_headers(resp_buf, &mut rph, &mut rphdrs), Ok(brpn));
        assert_eq!(
            (rph.reason_slice(resp_buf), rph.version, rph.code, rph.count, &rphdrs[..rph.count]),
            (b"OK".as_slice(), 1, 200, 3, bresp.headers_slice())
        );
        let (mut uph, mut upbuf) =
            (ResponseHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        assert_eq!(
            parse_response_with_uninit_headers(resp_buf, &mut uph, &mut upbuf).unwrap(),
            (brpn, bresp.headers_slice())
        );
        let (mut rrph, mut rrphdrs, mut rrcur) =
            (ResponseHead::default(), [Header::default(); 8], ParseCursor::default());
        assert_eq!(
            trickle_bytes(resp_buf, |s| {
                match parse_response_resume_with_headers(s, &mut rrph, &mut rrphdrs, &mut rrcur) {
                    Err(Error::Incomplete) => None,
                    o => Some(o),
                }
            }),
            Ok(brpn)
        );
        assert_eq!((rrph, &rrphdrs[..rrph.count]), (rph, bresp.headers_slice()));
        let (mut srph, mut srphdrs) = (ResponseHead::default(), [Header::default(); 8]);
        assert_eq!(
            parse_response_secure_with_headers(resp_buf, &mut srph, &mut srphdrs, &cfg),
            Ok(bsrpst)
        );
        let (mut suph, mut supbuf) =
            (ResponseHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        assert_eq!(
            parse_response_secure_with_uninit_headers(resp_buf, &mut suph, &mut supbuf, &cfg)
                .unwrap(),
            (bsrpst, bsresp.headers_slice())
        );
        let (mut spp, mut sppbuf) =
            (ResponseHead::default(), [const { MaybeUninit::<Header>::uninit() }; 8]);
        let (spst, spsl) =
            parse_response_secure_with_uninit_headers(&resp_buf[..12], &mut spp, &mut sppbuf, &cfg)
                .unwrap();
        assert_eq!(
            (spst, spsl.is_empty(), spp),
            (SecureResponseStatus::Partial, true, ResponseHead::default())
        );
        let (mut srrph, mut srrphdrs, mut srrcur) =
            (ResponseHead::default(), [Header::default(); 8], ParseCursor::default());
        assert_eq!(
            trickle_bytes(resp_buf, |s| {
                match parse_response_secure_resume_with_headers(
                    s,
                    &mut srrph,
                    &mut srrphdrs,
                    &mut srrcur,
                    &cfg,
                ) {
                    Ok(SecureResponseStatus::Partial) => None,
                    o => Some(o),
                }
            }),
            Ok(bsrpst)
        );

        let mut uhdr = [const { MaybeUninit::<Header>::uninit() }; 8];
        let (hn, hsl) = parse_headers_uninit(hdr_buf, &mut uhdr).unwrap();
        assert_eq!(
            (
                hn,
                hsl.len(),
                hsl[0].name.as_slice(hdr_buf),
                hsl[0].value.as_slice(hdr_buf),
                hsl[2].name.as_slice(hdr_buf),
                hsl[2].value.as_slice(hdr_buf)
            ),
            (
                hdr_buf.len(),
                3,
                b"Host".as_slice(),
                b"api.example.com".as_slice(),
                b"X-Two".as_slice(),
                b"2".as_slice()
            )
        );

        let mut zh = RequestHead::default();
        assert_eq!(parse_request_with_headers(b"GET / HTTP/1.1\r\n\r\n", &mut zh, &mut []), Ok(18));
        assert_eq!(
            (zh.count, parse_request_with_headers(req_buf, &mut zh, &mut [])),
            (0, Err(Error::Invalid))
        );
        assert_eq!(parse_headers_uninit(b"\r\n", &mut []).map(|(n, s)| (n, s.len())), Ok((2, 0)));
        assert_eq!(parse_headers_uninit(hdr_buf, &mut []), Err(Error::Invalid));
        let tight = SecureConfig { max_headers: 2, ..Default::default() };
        assert_eq!(
            parse_request_secure_with_headers(
                req_buf,
                &mut RequestHead::default(),
                &mut [Header::default(); 8],
                &tight
            ),
            Err(SecureError::TooLarge)
        );
        assert_eq!(
            parse_response_secure_with_headers(
                resp_buf,
                &mut ResponseHead::default(),
                &mut [Header::default(); 8],
                &tight
            ),
            Err(SecureError::TooLarge)
        );
    }
}

#[cfg(test)]
mod diagnostics_and_encoding_tests {
    use super::diagnostic::{
        diagnose_request, diagnose_request_with_cap, diagnose_response, diagnose_response_with_cap,
        SyntaxDiagnostic, SyntaxErrorKind,
    };
    use super::test_support::{
        assert_all_req_tiers, assert_req_fused_matches_preparsed,
        assert_resp_fused_matches_preparsed, padded, req_with_headers,
    };
    use super::*;
    use marbhttp_header_secure::{
        ParseError as SecParseError, SecureConfig, SecureError, SecureStatus,
    };

    #[test]
    fn error_result_size_and_syntax_diagnostics() {
        assert_eq!(core::mem::size_of::<Result<usize, Error>>(), 16);
        for ok in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"\r\nGET / HTTP/1.0\nHost: a\n\n",
            b"",
            b"\r",
            b"GE",
            b"GET /foo",
            b"GET / HTTP/1.",
            b"GET / HTTP/1.1\r",
            b"GET / HTTP/1.1\r\nHost",
            b"GET / HTTP/1.1\r\nHost: ",
            b"GET / HTTP/1.1\r\nHost: a\r",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r",
        ] {
            assert_eq!(diagnose_request(ok), None);
        }
        for ok in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.0 204\n\n",
            b"",
            b"HTTP/1.1 20",
            b"HTTP/1.1 200 OK",
            b"HTTP/1.1 200 OK\r",
        ] {
            assert_eq!(diagnose_response(ok), None);
        }
        for &(buf, kind, offset) in &[
            (&b" / HTTP/1.1\r\n\r\n"[..], SyntaxErrorKind::Method, 0usize),
            (b"G\x00T / HTTP/1.1\r\n\r\n", SyntaxErrorKind::Method, 1),
            (b"\r\nG(T / HTTP/1.1\r\n\r\n", SyntaxErrorKind::Method, 3),
            (b"GET  HTTP/1.1\r\n\r\n", SyntaxErrorKind::Path, 4),
            (b"GET /a\x00b HTTP/1.1\r\n\r\n", SyntaxErrorKind::Path, 6),
            (b"GET /a\x7fb HTTP/1.1\r\n\r\n", SyntaxErrorKind::Path, 6),
            (b"GET /a\x80b HTTP/1.1\r\n\r\n", SyntaxErrorKind::Path, 6),
            (b"GET / HTXP/1.1\r\n\r\n", SyntaxErrorKind::Version, 8),
            (b"GET / HTTP/2.0\r\n\r\n", SyntaxErrorKind::Version, 11),
            (b"GET / HTTP/1.2\r\n\r\n", SyntaxErrorKind::Version, 13),
            (b"\rXGET / HTTP/1.1\r\n\r\n", SyntaxErrorKind::NewLine, 1),
            (b"GET / HTTP/1.1X\r\n\r\n", SyntaxErrorKind::NewLine, 14),
            (b"GET / HTTP/1.1\rX\r\n", SyntaxErrorKind::NewLine, 15),
            (b"GET / HTTP/1.1\r\n: val\r\n\r\n", SyntaxErrorKind::HeaderName, 16),
            (b"GET / HTTP/1.1\r\n X: val\r\n\r\n", SyntaxErrorKind::HeaderName, 16),
            (b"GET / HTTP/1.1\r\nX : val\r\n\r\n", SyntaxErrorKind::HeaderName, 17),
            (b"GET / HTTP/1.1\r\nX(a): val\r\n\r\n", SyntaxErrorKind::HeaderName, 17),
            (b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n", SyntaxErrorKind::HeaderValue, 20),
            (b"GET / HTTP/1.1\r\nX: a\x7fb\r\n\r\n", SyntaxErrorKind::HeaderValue, 20),
            (b"GET / HTTP/1.1\r\nX: a\rX\r\n", SyntaxErrorKind::NewLine, 21),
            (b"GET / HTTP/1.1\r\nX: a\r\n\rX", SyntaxErrorKind::NewLine, 23),
        ] {
            assert_eq!(parse_request(buf, &mut Request::default()), Err(Error::Invalid));
            let d = diagnose_request(buf).unwrap();
            assert_eq!(d, SyntaxDiagnostic { kind, offset });
            assert!(d.to_string().contains(&offset.to_string()));
        }
        for &(buf, kind, offset) in &[
            (&b"HTXP/1.1 200 OK\r\n\r\n"[..], SyntaxErrorKind::Version, 2usize),
            (b"HTTP/1.2 200 OK\r\n\r\n", SyntaxErrorKind::Version, 7),
            (b"HTTP/1.1X200 OK\r\n\r\n", SyntaxErrorKind::Status, 8),
            (b"HTTP/1.1 2a0 OK\r\n\r\n", SyntaxErrorKind::Status, 10),
            (b"HTTP/1.1 2000 OK\r\n\r\n", SyntaxErrorKind::Status, 12),
            (b"HTTP/1.1 200 O\x01K\r\n\r\n", SyntaxErrorKind::Reason, 14),
            (b"HTTP/1.1 200 O\x7fK\r\n\r\n", SyntaxErrorKind::Reason, 14),
            (b"HTTP/1.1 200 OK\rX\r\n", SyntaxErrorKind::NewLine, 16),
            (b"HTTP/1.1 200\rX\r\n", SyntaxErrorKind::NewLine, 13),
            (b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", SyntaxErrorKind::HeaderName, 20),
            (b"HTTP/1.1 200 OK\r\nX: v\x00\r\n\r\n", SyntaxErrorKind::HeaderValue, 21),
        ] {
            assert_eq!(parse_response(buf, &mut Response::default()), Err(Error::Invalid));
            assert_eq!(diagnose_response(buf), Some(SyntaxDiagnostic { kind, offset }));
        }
        assert_eq!(
            diagnose_request_with_cap(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::TooManyHeaders, offset: 22 })
        );
        assert_eq!(
            diagnose_request_with_cap(b"GET / HTTP/1.1\r\nA: 1\r\n B: 2\r\n\r\n", 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeaderName, offset: 22 })
        );
        assert_eq!(
            diagnose_response_with_cap(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n", 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::TooManyHeaders, offset: 23 })
        );
        assert_eq!(
            diagnose_request(&padded(
                b"GET / HTTP/1.1\r\nX: ",
                crate::simd::MAX_TOTAL + 16,
                b'a',
                b""
            )),
            Some(SyntaxDiagnostic {
                kind: SyntaxErrorKind::HeadTooLarge,
                offset: crate::simd::MAX_TOTAL
            })
        );
        assert_eq!(
            diagnose_response(&padded(
                b"HTTP/1.1 200 OK\r\nX: ",
                crate::simd::MAX_TOTAL + 16,
                b'a',
                b""
            )),
            Some(SyntaxDiagnostic {
                kind: SyntaxErrorKind::HeadTooLarge,
                offset: crate::simd::MAX_TOTAL
            })
        );
        assert_eq!(
            diagnose_request(&padded(
                b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                crate::simd::MAX_TOTAL + 64,
                b'z',
                b""
            )),
            None
        );
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn encode_decode_hdr_res_count_packing_and_sentinels() {
        use crate::simd::{decode_hdr_res, encode_hdr_res};
        assert_eq!(
            (
                encode_hdr_res(Err(Error::Incomplete)),
                encode_hdr_res(Err(Error::Invalid)),
                encode_hdr_res(Err(Error::TooManyHeaders))
            ),
            (u64::MAX, u64::MAX - 1, u64::MAX - 2)
        );
        let mut dummy = [Header::default(); 1];
        for (enc, want) in [
            (u64::MAX, Error::Incomplete),
            (u64::MAX - 1, Error::Invalid),
            (u64::MAX - 2, Error::TooManyHeaders),
        ] {
            assert_eq!(
                unsafe {
                    decode_hdr_res::<false>(enc, b"", 1, headers_as_uninit_mut(&mut dummy), None)
                },
                Err(want)
            );
        }
        for &end in &[0usize, 1, 64, 4096, crate::simd::MAX_TOTAL] {
            for &count in &[0usize, 1, 48, 0x1fff_ffff] {
                for all_crlf in [false, true] {
                    for has_us in [false, true] {
                        let enc = encode_hdr_res(Ok((end, count, all_crlf, has_us)));
                        assert!(enc < u64::MAX - 2);
                        assert_eq!(
                            (
                                (enc as u32) as usize,
                                ((enc >> 32) & 0x1fff_ffff) as usize,
                                ((enc >> 61) & 1) != 0,
                                (enc >> 62) != 0
                            ),
                            (end, count, has_us, all_crlf)
                        );
                        // Verify decode_hdr_res unpacks count directly without subtracting from hcap.
                        if count <= dummy.len() {
                            assert_eq!(
                                unsafe {
                                    decode_hdr_res::<false>(
                                        enc,
                                        b"",
                                        0,
                                        headers_as_uninit_mut(&mut dummy),
                                        None,
                                    )
                                },
                                Ok((end, count))
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn large_uninit_cap_does_not_expose_uninit_memory() {
        const CAP: usize = 0x2000_0000; // 536,870,912 > 29-bit mask (0x1fff_ffff)
        let mut storage: Vec<Header> = Vec::new();
        if storage.try_reserve_exact(CAP).is_err() {
            return;
        }
        let uninit = &mut storage.spare_capacity_mut()[..CAP];

        let (n, init) = parse_headers_uninit(b"\r\n", uninit).unwrap();
        assert_eq!((n, init.len()), (2, 0));

        let mut rh = RequestHead::default();
        let (n, init) =
            parse_request_with_uninit_headers(b"GET / HTTP/1.1\r\n\r\n", &mut rh, uninit).unwrap();
        assert_eq!((n, rh.count, init.len()), (18, 0, 0));

        let mut rph = ResponseHead::default();
        let (n, init) =
            parse_response_with_uninit_headers(b"HTTP/1.1 200 OK\r\n\r\n", &mut rph, uninit)
                .unwrap();
        assert_eq!((n, rph.count, init.len()), (19, 0, 0));
    }

    #[test]
    fn underscore_long_paths_control_lanes_and_dispatch_parity() {
        for strict_us in [true, false] {
            let cfg = SecureConfig::new().with_strict_no_underscores(strict_us);
            let val_us = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A:_underscore_val\r\nCookie: a_b=c_d; e_f=g_h\r\nUser-Agent: ua_1_2_3\r\n\r\n";
            let exp = assert_req_fused_matches_preparsed(val_us, &cfg, "val us");
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if has_sse42() {
                    let (mut so, mut sf) = (Request::default(), FramingState::new(&cfg));
                    assert_eq!(
                        unsafe {
                            test_support::call_tier_fused(
                                val_us,
                                &mut so,
                                &mut sf,
                                crate::simd::parse_request_sse42_fused,
                            )
                        }
                        .unwrap(),
                        val_us.len()
                    );
                    assert_eq!(
                        sf.finish(val_us, Some(so.method), Some(so.path), so.version, None),
                        exp
                    );
                }
                if has_avx2() {
                    let mut h = [Header::default(); 16];
                    let r = unsafe {
                        crate::simd::avx2_parse_headers_into::<true>(
                            val_us,
                            16,
                            headers_as_uninit_mut(&mut h),
                        )
                    };
                    assert!(r < u64::MAX - 2 && ((r >> 61) & 1) == 0);
                }
            }
            for pad_len in 0..=70usize {
                let req = padded(
                    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ",
                    pad_len,
                    b'p',
                    b"\r\nX_Custom: v\r\n\r\n",
                );
                let res = assert_req_fused_matches_preparsed(&req, &cfg, "pad us");
                if strict_us {
                    assert_eq!(res, Err(SecureError::UnderscoreInHeaderName));
                }
                assert_eq!(
                    parse_request_secure(
                        &padded(
                            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ",
                            pad_len,
                            b'q',
                            b"\r\nContent_Length: 5\r\n\r\n"
                        ),
                        &mut Request::default(),
                        &cfg
                    ),
                    Err(SecureError::UnderscoreInHeaderName)
                );
            }
            for us_pos in [0usize, 31, 32, 63, 64, 65] {
                let mut name = vec![b'a'; 72];
                name[us_pos] = b'_';
                let req =
                    [b"GET / HTTP/1.1\r\nHost: example.com\r\n".as_slice(), &name, b": ok\r\n\r\n"]
                        .concat();
                let _ = assert_req_fused_matches_preparsed(&req, &cfg, "long name us");
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                if has_avx2() {
                    let mut h = [Header::default(); 8];
                    let r = unsafe {
                        crate::simd::avx2_parse_headers_into::<true>(
                            &req,
                            16,
                            headers_as_uninit_mut(&mut h),
                        )
                    };
                    assert!(r < u64::MAX - 2 && ((r >> 61) & 1) == 1);
                }
            }
            let _ = assert_resp_fused_matches_preparsed(b"HTTP/1.1 200 OK\r\nServer: mh_1\r\nSet-Cookie: sid_1=abc_def\r\nContent-Length: 0\r\n\r\n", &cfg, "resp val us");
            let _ = assert_resp_fused_matches_preparsed(
                b"HTTP/1.1 200 OK\r\nX_Resp: 1\r\nContent-Length: 0\r\n\r\n",
                &cfg,
                "resp name us",
            );
        }

        // Long paths + truncation parity.
        for &plen in &[0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 80, 96] {
            let mut req = b"GET ".to_vec();
            if plen > 0 {
                req.push(b'/');
                req.resize(4 + plen, b'a');
            }
            let _ = assert_all_req_tiers(&[&req[..], b" HTTP/1.1\r\nHost: a.example\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n"].concat(), false);
            if plen >= 2 {
                req[4 + plen - 1] = 0x7f;
                let _ = assert_all_req_tiers(&req, false);
            }
        }
        for &pos in &[0usize, 7, 15, 16, 17, 63, 64, 79] {
            for &b in &[0x00u8, 0x1f, 0x7f, 0x80, 0xff] {
                let mut path = vec![b'a'; 80];
                path[0] = b'/';
                path[pos] = b;
                let _ = assert_all_req_tiers(
                    &[b"GET ".as_slice(), &path, b" HTTP/1.1\r\nHost: x\r\n\r\n"].concat(),
                    false,
                );
            }
        }
        for t in [
            &b"GET /valid-prefix-no-space"[..],
            b"GET /bad\x01prefix-no-space",
            b"GET /bad\x80prefix-no-space",
            b"GET /valid-prefix-16-bytes-and-bad\x01tail",
            b"GET /valid-prefix-16-bytes-and-bad\xfftail",
            b"GET /0123456789abcde",
            b"GET ",
        ] {
            let _ = assert_all_req_tiers(t, false);
        }

        // Control lanes, mixed CRLF, dispatch floor, TCHAR_A_NO_US, fused underscore boundaries.
        let cfg = SecureConfig::new().with_strict_crlf(true);
        for &b in &[
            &b"GET / HTTP/1.1\r\nX-Long-Name-With(Paren: val\r\nHost: a.com\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nX-Long-Name-With\x80High: val\r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-Long-Name-With(Paren-Truncated-No-Colon-At-All-Here",
            b"GET / HTTP/1.1\r\nX-Long-Name-With\xffHigh-Truncated-No-Colon-At-All-Here",
        ] {
            assert_eq!(assert_all_req_tiers(b, false).0, Err(Error::Invalid));
        }
        for lane in 0..16usize {
            let mut val = vec![b'v'; 32];
            val[lane] = 0x07;
            assert_eq!(
                parse_request(
                    &[
                        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: ".as_slice(),
                        &val,
                        b"\r\n\r\n"
                    ]
                    .concat(),
                    &mut Request::default()
                ),
                Err(Error::Invalid)
            );
        }
        assert_eq!(
            parse_request_secure(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nX-One: 1\nX-Two: 2\r\n\r\n",
                &mut Request::default(),
                &cfg
            ),
            Err(SecureError::BareLineEnding)
        );
        assert_eq!(
            parse_request_secure(
                b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Bad: \x01\r\n\r\n",
                &mut Request::default(),
                &cfg
            ),
            Err(SecureError::Parse(SecParseError::Invalid))
        );

        let req = b"GET /api/v1/items?limit=10 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\nConnection: keep-alive\r\nX-Request-Id: 1234567890abcdef1234567890abcdef\r\n\r\n";
        let _ = assert_all_req_tiers(req, false);
        assert_eq!(
            parse_headers(&req[37..], &mut [Header::default(); 8]).unwrap(),
            (req.len() - 37, 4)
        );
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if has_avx2() {
                assert_ne!(crate::simd::feature_bits() & crate::simd::FEAT_AVX2, 0);
            }
            for b in 0..=255u8 {
                let got = (crate::simd::TCHAR_A_NO_US[(b & 0xf) as usize]
                    & crate::simd::TCHAR_B[(b >> 4) as usize])
                    != 0;
                let exp = b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'`'
                            | b'|'
                            | b'~'
                    );
                assert_eq!(got, exp, "TCHAR_A_NO_US {b:#x}");
            }
        }
        let cfg_allow = SecureConfig::new().with_strict_no_underscores(false);
        for pad in [0usize, 16, 48, 80, 128] {
            let p = vec![b'a'; pad];
            for (ci, &(buf, allow_us)) in [
                (
                    &[b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ", &p[..], b"\r\nX_U: 1\r\n\r\n"]
                        .concat()[..],
                    false,
                ),
                (&[b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ", &p[..], b"\r\nX_U"].concat(), false),
                (
                    &[b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ", &p[..], b"\r\nX_U@: 1\r\n\r\n"]
                        .concat(),
                    false,
                ),
                (
                    &[b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ", &p[..], b"\nX_U: 1\r\n\r\n"].concat(),
                    true,
                ),
                (
                    &[b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ", &p[..], b"\r\nX_U: 1\n\r\n"].concat(),
                    true,
                ),
            ]
            .iter()
            .enumerate()
            {
                let c = if allow_us { &cfg_allow } else { &cfg };
                let r_disp =
                    parse_request_secure(buf, &mut Request::default(), c).map(|s| match s {
                        SecureStatus::Complete(o) => Some(o.consumed),
                        SecureStatus::Partial => None,
                    });
                let (mut h2, mut hdrs, mut st) = (
                    RequestHead::default(),
                    [Header::default(); MAX_HEADERS],
                    FramingState::new(c),
                );
                let r_scal = match unsafe {
                    scalar_parse_request_fused(
                        buf,
                        &mut h2,
                        headers_as_uninit_mut(&mut hdrs),
                        &mut st,
                    )
                } {
                    Ok(n) => st
                        .finish(buf, Some(h2.method), Some(h2.path), h2.version, None)
                        .map(|_| Some(n)),
                    Err(Error::Incomplete) => Ok(None),
                    Err(Error::Invalid) => Err(SecureError::Parse(SecParseError::Invalid)),
                    Err(Error::TooManyHeaders) => {
                        Err(SecureError::Parse(SecParseError::TooManyHeaders))
                    }
                };
                assert_eq!(r_disp, r_scal, "fused us pad={pad} ci={ci}");
            }
        }
        assert_eq!(
            parse_request_secure(
                &req_with_headers(
                    b"GET / HTTP/1.1\r\nHost: x\r\nX_U: 1\r\n",
                    MAX_HEADERS + 1,
                    b"\r\n"
                ),
                &mut Request::default(),
                &cfg_allow
            ),
            Err(SecureError::TooLarge)
        );
    }

    #[test]
    fn span_config_secure_response_leniency_and_connection_signals() {
        use super::test_support::trickle_bytes;
        let mut pcfg = crate::ParserConfig::default();
        pcfg.allow_spaces_after_header_name_in_responses(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_multiple_spaces_in_request_line_delimiters(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .allow_space_before_first_header_name(true)
            .ignore_invalid_headers_in_responses(true)
            .ignore_invalid_headers_in_requests(true);
        let fp = SpanConfig::from(&pcfg);
        assert!(
            fp.allow_spaces_after_header_name_in_responses
                && fp.allow_obsolete_multiline_headers_in_responses
                && fp.allow_multiple_spaces_in_request_line_delimiters
                && fp.allow_multiple_spaces_in_response_status_delimiters
                && fp.allow_space_before_first_header_name
                && fp.ignore_invalid_headers_in_responses
                && fp.ignore_invalid_headers_in_requests
                && !fp.allow_relaxed_header_values
        );
        for &(buf, scfg, cnt) in &[
            (
                b"GET   /a   HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
                SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true),
                1usize,
            ),
            (
                b"GET / HTTP/1.1\r\n  Host: x\r\nA: 1\r\n\r\n",
                SpanConfig::new().with_allow_space_before_first_header_name(true),
                2,
            ),
            (
                b"GET / HTTP/1.1\r\nBad Line\r\nHost: x\r\n\r\n",
                SpanConfig::new().with_ignore_invalid_headers_in_requests(true),
                1,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: x\r\nX-C: a\x01\x7fb\r\n\r\n",
                SpanConfig::new().with_allow_relaxed_header_values(true),
                2,
            ),
        ] {
            let (mut r1, mut r2, mut cur) =
                (Request::default(), Request::default(), ParseCursor::default());
            assert_eq!(
                (
                    parse_request(buf, &mut Request::default()),
                    parse_request_with_config(buf, &mut r1, &scfg),
                    r1.count,
                    diagnostic::diagnose_request_with_config(buf, MAX_HEADERS, &scfg)
                ),
                (Err(Error::Invalid), Ok(buf.len()), cnt, None)
            );
            let n = trickle_bytes(buf, |p| {
                match parse_request_resume_with_config(p, &mut r2, &mut cur, &scfg) {
                    Err(Error::Incomplete) => None,
                    r => Some(r),
                }
            })
            .unwrap();
            assert_eq!((n, r2.count, cur), (buf.len(), cnt, ParseCursor::default()));
        }
        assert_eq!(
            parse_request_with_config(
                b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
                &mut Request::default(),
                &SpanConfig::new().with_allow_relaxed_header_values(true)
            ),
            Err(Error::Invalid)
        );
        for &(buf, scfg, cnt) in &[
            (
                b"HTTP/1.1   200   OK\r\nA: 1\r\n\r\n".as_slice(),
                SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true),
                1usize,
            ),
            (
                b"HTTP/1.1 200 OK\r\nX-A : 1\r\nX-B\t: 2\r\n\r\n",
                SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true),
                2,
            ),
            (
                b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\tc\r\n\r\n",
                SpanConfig::new().with_allow_obsolete_multiline_headers_in_responses(true),
                1,
            ),
            (
                b"HTTP/1.1 200 OK\r\nBad Line\r\nX-Ok: 1\r\n\r\n",
                SpanConfig::new().with_ignore_invalid_headers_in_responses(true),
                1,
            ),
            (
                b"HTTP/1.1 200 OK\r\nX-C: a\x02\x7fb\r\n\r\n",
                SpanConfig::new().with_allow_relaxed_header_values(true),
                1,
            ),
        ] {
            let (mut r1, mut r2, mut cur) =
                (Response::default(), Response::default(), ParseCursor::default());
            assert_eq!(
                (
                    parse_response(buf, &mut Response::default()),
                    parse_response_with_config(buf, &mut r1, &scfg),
                    r1.count,
                    diagnostic::diagnose_response_with_config(buf, MAX_HEADERS, &scfg)
                ),
                (Err(Error::Invalid), Ok(buf.len()), cnt, None)
            );
            let n = trickle_bytes(buf, |p| {
                match parse_response_resume_with_config(p, &mut r2, &mut cur, &scfg) {
                    Err(Error::Incomplete) => None,
                    r => Some(r),
                }
            })
            .unwrap();
            assert_eq!((n, r2.count, cur), (buf.len(), cnt, ParseCursor::default()));
        }
        let (hbuf, hcfg) = (
            b"X-A : 1\r\nX-B: a\x01b\r\n\r\n",
            SpanConfig::new()
                .with_allow_spaces_after_header_name_in_responses(true)
                .with_allow_relaxed_header_values(true),
        );
        let (mut hs1, mut hs2, mut cur) =
            ([Header::default(); 4], [Header::default(); 4], ParseCursor::default());
        assert_eq!(parse_headers_with_config(hbuf, &mut hs1, &hcfg), Ok((hbuf.len(), 2)));
        assert_eq!(
            (
                trickle_bytes(hbuf, |p| {
                    match parse_headers_resume_with_config(p, &mut hs2, &mut cur, &hcfg) {
                        Err(Error::Incomplete) => None,
                        r => Some(r),
                    }
                })
                .unwrap(),
                cur
            ),
            ((hbuf.len(), 2), ParseCursor::default())
        );
        let sc = SecureConfig::new()
            .with_allow_spaces_after_response_header_name(true)
            .with_allow_multiple_spaces_in_response_status(true)
            .with_allow_relaxed_response_header_values(true);
        let ok_len = b"HTTP/1.1  200  OK\r\nContent-Length : 5\r\nX-Ctrl: a\x01\x7fb\r\nConnection: keep-alive\r\n\r\n";
        let SecureResponseStatus::Complete(o) =
            parse_response_secure(ok_len, &mut Response::default(), &sc).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (o.code, o.content_length, o.should_keep_alive(), o.connection.has_keep_alive()),
            (200, Some(5), true, true)
        );
        let (mut out2, mut cur) = (Response::default(), ParseCursor::default());
        assert_eq!(
            o,
            trickle_bytes(ok_len, |p| {
                match parse_response_secure_resume(p, &mut out2, &mut cur, &sc) {
                    Ok(SecureResponseStatus::Partial) => None,
                    Ok(SecureResponseStatus::Complete(v)) => Some(Ok(v)),
                    Err(e) => Some(Err(e)),
                }
            })
            .unwrap()
        );
        for &(bad, err) in &[
            (
                b"HTTP/1.1 200 OK\r\nContent-Length : 1\r\nContent-Length : 2\r\n\r\n".as_slice(),
                SecureError::DuplicateContentLength,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length : 1\r\nTransfer-Encoding : chunked\r\n\r\n",
                SecureError::ContentLengthAndTransferEncoding,
            ),
            (
                b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\r\n",
                SecureError::Parse(SecParseError::Invalid),
            ),
        ] {
            assert_eq!(parse_response_secure(bad, &mut Response::default(), &sc), Err(err));
        }
        let SecureStatus::Complete(ro) = parse_request_secure(b"GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", &mut Request::default(), &SecureConfig::default()).unwrap() else { panic!() };
        assert!(
            ro.should_keep_alive()
                && ro.is_protocol_upgrade()
                && ro.connection.has_keep_alive()
                && ro.connection.has_upgrade()
        );
        let SecureResponseStatus::Complete(rso) = parse_response_secure(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &mut Response::default(), &SecureConfig::default()).unwrap() else { panic!() };
        assert!(
            rso.should_keep_alive() && rso.is_protocol_upgrade() && rso.connection.has_upgrade()
        );
    }
}
