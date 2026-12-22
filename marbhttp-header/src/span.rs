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
fn header_slice_checked_at<'a>(headers: &[Header], count: usize, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> {
    let h = headers.get(..count)?.get(i)?;
    Some((h.name.get(buf)?, h.value.get(buf)?))
}
#[inline]
fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for h in headers {
        if h.name.as_slice(buf).eq_ignore_ascii_case(name) {
            return Some(h.value.as_slice(buf));
        }
    }
    None
}
impl<const N: usize> Default for RequestN<N> { fn default() -> Self { RequestN { method: Span::default(), path: Span::default(), version: 0, headers: [Header::default(); N], count: 0 } } }
impl<const N: usize> RequestN<N> {
    /// The parsed headers as a slice.
    pub fn headers_slice(&self) -> &[Header] { &self.headers[..self.count] }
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
    pub fn method_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.method.as_slice(buf) }
    /// The request-target bytes in `buf`, the buffer that was parsed.
    pub fn path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.path.as_slice(buf) }
    /// The name and value bytes of header `i` in `buf`, the buffer
    /// that was parsed. Panics on a wrong buffer or an out-of-range
    /// index; use `header_slice_checked` for untrusted spans.
    pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) { header_slice_at(&self.headers, buf, i) }
    // Checked accessor: spans carry no lifetime, so the unchecked
    // form panics on a wrong buffer; this returns None for
    // i >= count, a span past buf.len(), or an off+len overflow.
    pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> { header_slice_checked_at(&self.headers, self.count, buf, i) }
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
    pub fn headers_slice(&self) -> &[Header] { &self.headers[..self.count] }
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
    pub fn reason_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.reason.as_slice(buf) }
    /// The name and value bytes of header `i` in `buf`, the buffer
    /// that was parsed. Panics on a wrong buffer or an out-of-range
    /// index; use `header_slice_checked` for untrusted spans.
    pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) { header_slice_at(&self.headers, buf, i) }
    /// Checked accessor returning `None` for `i >= count`, a span
    /// past `buf.len()`, or an `off + len` overflow.
    pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> { header_slice_checked_at(&self.headers, self.count, buf, i) }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Parse errors. `TooManyHeaders` is parser-internal, not a
/// fourth public verdict: `parse_request` / `parse_response` map it
/// to `Invalid`, and `parse_request_secure` maps it to `TooLarge`
/// only when the parser itself reaches a 49th header line.
pub enum Error { Incomplete, Invalid, TooManyHeaders }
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
/// status code). Fresh is the default value. The caller keeps the same out
/// across calls and only extends the buffer; on Ok or any Err the cursor
/// resets to default.
/// Parser-produced cursors only: a forged cursor is memory-safe (all reads
/// are bounds-checked, count and phase invariants are validated) and
/// mismatched cursor states return `Error::Invalid`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParseCursor { pub offset: u32, pub count: u32, pub scan: u32, pub aux: u32, pub phase: u8 }

pub(crate) use crate::simd::{dispatch_parse, dispatch_parse_headers, dispatch_parse_response};
#[cfg(test)]
pub(crate) use crate::simd::{has_avx512, has_avx2, has_sse42};
pub use marbhttp_header_secure::{
    ParseError, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome,
    SecureResponseStatus, SecureStatus,
};
pub(crate) use marbhttp_header_secure::FramingState;

pub(crate) fn reset_request<const N: usize>(out: &mut RequestN<N>) { out.method = Span::default(); out.path = Span::default(); out.version = 0; out.count = 0; }
pub(crate) fn reset_response<const N: usize>(out: &mut ResponseN<N>) { out.version = 0; out.code = 0; out.reason = Span::default(); out.count = 0; }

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
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match parse(head, out) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => { reset(out); Err(Error::Invalid) }
        Err(e) => { reset(out); Err(e) }
        Ok(n) => Ok(n),
    }
}

/// Parses a complete request head into `out`, returning the consumed
/// head length. Syntax only: any token method, ASCII-only path,
/// tchar names, no framing checks (see `parse_request_secure`).
/// On any error `out` is reset (`count == 0`). `Incomplete` when
/// the buffer ends mid-head; `Invalid` on malformed input or on a
/// head that does not complete within 1 MiB (a larger buffer with
/// a small head still parses).
#[inline]
pub fn parse_request<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    // Syntax API keeps two verdicts: a header past the cap is Invalid.
    // Only secure mode surfaces the cap as TooLarge.
    match parse_request_internal(buf, out) { Err(Error::TooManyHeaders) => Err(Error::Invalid), r => r }
}
#[inline]
pub(crate) fn parse_request_internal<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    parse_capped(buf, out, dispatch_parse, reset_request)
}

/// parse_request_internal with secure framing fused into the
/// parse pass: identical syntax verdicts, and `accum` records
/// the first framing error plus per-line CRLF flags as the
/// headers are produced. The caller (span::secure) applies
/// the framing verdicts after the parse, in validator order.
#[inline]
pub(crate) fn parse_request_internal_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    parse_capped(buf, out, |h, o| crate::simd::dispatch_parse_fused(h, o, accum), reset_request)
}

/// Resumable form of `parse_request` for a growing buffer: the caller
/// keeps the same `out` across calls and only extends the buffer.
/// `Incomplete` leaves the validated prefix in `out` and the cursor
/// inside the in-progress line at the proven frontier, so completed
/// lines and the proven part of the current line are never
/// rescanned. On any `Err`, `out` and the cursor reset; on `Ok`, the
/// cursor resets to default. SWAR only, by design.
pub fn parse_request_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    match parse_request_internal_resume(buf, out, cursor) { Err(Error::TooManyHeaders) => Err(Error::Invalid), r => r }
}
pub(crate) fn parse_request_internal_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match scalar_parse_request_resume(head, out, cursor) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => { reset_request(out); *cursor = ParseCursor::default(); Err(Error::Invalid) }
        Err(Error::Incomplete) => Err(Error::Incomplete),
        Err(e) => { reset_request(out); *cursor = ParseCursor::default(); Err(e) }
        Ok(n) => { *cursor = ParseCursor::default(); Ok(n) }
    }
}

/// Parses a complete HTTP/1.x response head into `out`, returning the
/// consumed head length. Reuses the SIMD/SWAR header scanner for full
/// performance on HTTP responses.
/// On any error `out` is reset (`count == 0`). `Incomplete` when
/// the buffer ends mid-head; `Invalid` on malformed input or on a
/// head that does not complete within 1 MiB (a larger buffer with
/// a small head still parses).
#[inline]
pub fn parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    match parse_response_internal(buf, out) {
        Err(Error::TooManyHeaders) => Err(Error::Invalid),
        r => r,
    }
}
#[inline]
pub(crate) fn parse_response_internal<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    parse_capped(buf, out, dispatch_parse_response, reset_response)
}

/// `parse_response_internal` with secure framing fused into the
/// parse pass: identical syntax verdicts, and `accum` records
/// the first framing error plus per-line CRLF flags as the
/// headers are produced. The caller (`span::secure`) applies
/// the framing verdicts after the parse.
#[inline]
pub(crate) fn parse_response_internal_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    parse_capped(buf, out, |h, o| crate::simd::dispatch_parse_response_fused(h, o, accum), reset_response)
}

/// Resumable form of `parse_response` for a growing buffer: the caller
/// keeps the same `out` across calls and only extends the buffer.
/// `Incomplete` leaves the validated prefix in `out` and the cursor
/// inside the in-progress line at the proven frontier, so completed
/// lines and the proven part of the current line (including long reason
/// phrases) are never rescanned. On any non-`Incomplete` `Err`, `out`
/// and the cursor reset; on `Ok`, the cursor resets to default. SWAR only,
/// by design.
pub fn parse_response_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    match parse_response_internal_resume(buf, out, cursor) {
        Err(Error::TooManyHeaders) => Err(Error::Invalid),
        r => r,
    }
}
pub(crate) fn parse_response_internal_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match scalar_parse_response_resume(head, out, cursor) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => { reset_response(out); *cursor = ParseCursor::default(); Err(Error::Invalid) }
        Err(Error::Incomplete) => Err(Error::Incomplete),
        Err(e) => { reset_response(out); *cursor = ParseCursor::default(); Err(e) }
        Ok(n) => { *cursor = ParseCursor::default(); Ok(n) }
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
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match dispatch_parse_headers(head, out) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => Err(Error::Invalid),
        Err(Error::TooManyHeaders) => Err(Error::Invalid),
        r => r,
    }
}

/// Resumable form of `parse_headers` for a growing buffer: the caller keeps
/// the same `out` slice and `cursor` across calls and only extends `buf`.
/// `Incomplete` preserves completed headers in `out[..cursor.count]` and
/// checkpoints the proven frontier in `cursor`. On `Ok` or any
/// non-`Incomplete` `Err`, `cursor` resets to default.
pub fn parse_headers_resume(buf: &[u8], out: &mut [Header], cursor: &mut ParseCursor) -> Result<(usize, usize), Error> {
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    let pos = cursor.offset as usize;
    let count = cursor.count as usize;
    match crate::simd::swar::swar_parse_headers_resume(head, pos, out, cursor, count) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => {
            *cursor = ParseCursor::default();
            Err(Error::Invalid)
        }
        Err(Error::Incomplete) => Err(Error::Incomplete),
        Err(Error::TooManyHeaders) => {
            *cursor = ParseCursor::default();
            Err(Error::Invalid)
        }
        Err(e) => {
            *cursor = ParseCursor::default();
            Err(e)
        }
        Ok(r) => {
            *cursor = ParseCursor::default();
            Ok(r)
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
pub(crate) fn scalar_parse_request<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> { scalar_parse_request_accum::<N, false>(buf, out, None) }
#[cfg(not(any(
    target_arch = "aarch64",
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(target_feature = "sse4.2", target_feature = "avx2")
    )
)))]
pub(crate) fn scalar_parse_request_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> { scalar_parse_request_accum::<N, true>(buf, out, Some(accum)) }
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
#[inline(always)]
fn scalar_parse_request_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let r = (|| {
        let (method_span, path_span, version_val, pos) = parse_request_line(buf, 0)?;
        let (end, count) = crate::simd::swar::swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)?;
        out.method = method_span;
        out.path = path_span;
        out.version = version_val;
        out.count = count;
        Ok(end)
    })();
    if r.is_err() { reset_request(out); }
    r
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
pub(crate) fn scalar_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    scalar_parse_response_accum::<N, false>(buf, out, None)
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
pub(crate) fn scalar_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    scalar_parse_response_accum::<N, true>(buf, out, Some(accum))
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
#[inline(always)]
fn scalar_parse_response_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let r = (|| {
        let (version_val, code, reason_span, pos) = parse_response_line(buf, 0)?;
        let (end, count) = crate::simd::swar::swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)?;
        out.version = version_val;
        out.code = code;
        out.reason = reason_span;
        out.count = count;
        Ok(end)
    })();
    if r.is_err() { reset_response(out); }
    r
}
pub(crate) fn scalar_parse_request_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    // Size policy and reset-on-error live in
    // parse_request_internal_resume, the single caller, so
    // this core checks only resume state: a count past the
    // cap is Invalid, and the wrapper resets out + cursor.
    if cursor.count as usize > out.headers.len() || cursor.phase > 3 { return Err(Error::Invalid); }
    if cursor.phase == 3 {
        // Request line in progress: finish its path stage
        // from the proven frontier, then the header lines.
        let (method_span, path_span, version_val, pos) = request_line_path_resume(buf, cursor)?;
        out.method = method_span;
        out.path = path_span;
        out.version = version_val;
        out.count = 0;
        *cursor = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, phase: 0 };
        return match crate::simd::swar::swar_parse_headers_resume(buf, pos, &mut out.headers, cursor, 0) {
            Ok((end, count)) => { out.count = count; Ok(end) }
            Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
            Err(e) => Err(e),
        };
    }
    if cursor.offset == 0 {
        if cursor.phase != 0 || cursor.count != 0 || cursor.scan != 0 || cursor.aux != 0 {
            return Err(Error::Invalid);
        }
        reset_request(out);
        let (method_span, pstart) = request_line_prefix(buf, 0)?;
        // Checkpoint at the path stage: the path is the one
        // request-line part that can be long, so it gets the
        // frontier; the empty lines and the method token
        // before it are re-derived per call (both are short,
        // and secure mode caps the empty lines anyway).
        *cursor = ParseCursor { offset: pstart as u32, count: 0, scan: pstart as u32, aux: method_span.off, phase: 3 };
        let (method_span, path_span, version_val, pos) = request_line_path_resume(buf, cursor)?;
        out.method = method_span;
        out.path = path_span;
        out.version = version_val;
        out.count = 0;
        *cursor = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, phase: 0 };
        return match crate::simd::swar::swar_parse_headers_resume(buf, pos, &mut out.headers, cursor, 0) {
            Ok((end, count)) => { out.count = count; Ok(end) }
            Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
            Err(e) => Err(e),
        };
    }
    match crate::simd::swar::swar_parse_headers_resume(buf, cursor.offset as usize, &mut out.headers, cursor, cursor.count as usize) {
        Ok((end, count)) => { out.count = count; Ok(end) }
        Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
        Err(e) => Err(e),
    }
}
pub(crate) fn scalar_parse_response_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    if cursor.count as usize > out.headers.len() || cursor.phase == 3 || cursor.phase > 4 {
        return Err(Error::Invalid);
    }
    if cursor.phase == 4 {
        let (version_val, code, reason_span, pos) = response_line_reason_resume(buf, cursor)?;
        out.version = version_val;
        out.code = code;
        out.reason = reason_span;
        out.count = 0;
        *cursor = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, phase: 0 };
        return match crate::simd::swar::swar_parse_headers_resume(buf, pos, &mut out.headers, cursor, 0) {
            Ok((end, count)) => { out.count = count; Ok(end) }
            Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
            Err(e) => Err(e),
        };
    }
    if cursor.offset == 0 {
        if cursor.phase != 0 || cursor.count != 0 || cursor.scan != 0 || cursor.aux != 0 {
            return Err(Error::Invalid);
        }
        reset_response(out);
        let (version_val, code, reason_span, pos) = match response_line_prefix(buf, 0)? {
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
        };
        out.version = version_val;
        out.code = code;
        out.reason = reason_span;
        out.count = 0;
        *cursor = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, phase: 0 };
        return match crate::simd::swar::swar_parse_headers_resume(buf, pos, &mut out.headers, cursor, 0) {
            Ok((end, count)) => { out.count = count; Ok(end) }
            Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
            Err(e) => Err(e),
        };
    }
    match crate::simd::swar::swar_parse_headers_resume(buf, cursor.offset as usize, &mut out.headers, cursor, cursor.count as usize) {
        Ok((end, count)) => { out.count = count; Ok(end) }
        Err(Error::Incomplete) => { out.count = cursor.count as usize; Err(Error::Incomplete) }
        Err(e) => Err(e),
    }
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
        DELE4 if rem >= 7 && buf[pos + 4] == b'T' && buf[pos + 5] == b'E' && buf[pos + 6] == b' ' => Some((6, 7)),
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
fn skip_leading_empty_lines(buf: &[u8], mut pos: usize) -> Result<usize, Error> {
    let total = buf.len();
    if pos >= total {
        return Err(Error::Incomplete);
    }
    // Fast path: 99.99% of requests/responses start directly with method or HTTP/.
    let first = unsafe { *buf.get_unchecked(pos) };
    if first != b'\r' && first != b'\n' {
        return Ok(pos);
    }
    loop {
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
            pos += 2;
        } else if b == b'\n' {
            pos += 1;
        } else {
            return Ok(pos);
        }
    }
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
pub(crate) fn request_line_path_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<(Span, Span, u8, usize), Error> {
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
    ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x)
        | x
        | x.wrapping_add(0x0101_0101_0101_0101u64))
        & 0x8080_8080_8080_8080u64
}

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
        let nl = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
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

/// Parses the response status line up to the reason phrase (or through the
/// line terminator if no reason-phrase space is present or on the
/// `HTTP/1.1 200 OK\r\n` fast path). Shared by `parse_response_line` and
/// `scalar_parse_response_resume`.
#[inline(always)]
pub(crate) fn response_line_prefix(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
    const H11_200_OK_CR: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");

    let total = buf.len();
    if total.saturating_sub(pos) >= 17 {
        // SAFETY: pos..pos+17 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        let w16 = unsafe { core::ptr::read_unaligned(p as *const u128) }.to_le();
        if w16 == H11_200_OK_CR && unsafe { *p.add(16) } == b'\n' {
            return Ok(ResponseLinePrefix::Done(
                1,
                200,
                Span { off: (pos + 13) as u32, len: 2 },
                pos + 17,
            ));
        }
    }

    let mut pos = skip_leading_empty_lines(buf, pos)?;
    let (version, code, b) = if total - pos >= 13 {
        let version = parse_http_version_ge8(buf, pos)?;
        // SAFETY: pos..pos+13 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        if unsafe { *p.add(8) } != b' ' {
            return Err(Error::Invalid);
        }
        let code = match unsafe { parse_status_code_3(*p.add(9), *p.add(10), *p.add(11)) } {
            Some(c) => c,
            None => return Err(Error::Invalid),
        };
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
            let code = match parse_status_code_3(buf[pos], buf[pos + 1], buf[pos + 2]) {
                Some(c) => c,
                None => return Err(Error::Invalid),
            };
            pos += 3;
            code
        } else {
            for &byte in &buf[pos..] {
                if !byte.is_ascii_digit() {
                    return Err(Error::Invalid);
                }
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
        let reason = Span { off: pos as u32, len: 0 };
        Ok(ResponseLinePrefix::Done(version, code, reason, pos + 2))
    } else if b == b'\n' {
        let reason = Span { off: pos as u32, len: 0 };
        Ok(ResponseLinePrefix::Done(version, code, reason, pos + 1))
    } else {
        Err(Error::Invalid)
    }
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
    let (eol_pos, is_cr) = match crate::simd::swar::swar_value_scan(buf, scan) {
        crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
        crate::simd::swar::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::simd::swar::SwarValueScan::Eof => {
            cursor.scan = total as u32;
            return Err(Error::Incomplete);
        }
    };
    let next_pos = if is_cr {
        if eol_pos + 1 >= total {
            cursor.scan = eol_pos as u32;
            return Err(Error::Incomplete);
        }
        if buf[eol_pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        eol_pos + 2
    } else {
        eol_pos + 1
    };
    let reason = Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 };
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
    let total = buf.len();
    let (eol_pos, is_cr) = match crate::simd::swar::swar_value_scan(buf, reason_start) {
        crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
        crate::simd::swar::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::simd::swar::SwarValueScan::Eof => return Err(Error::Incomplete),
    };
    let next_pos = if is_cr {
        if eol_pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[eol_pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        eol_pos + 2
    } else {
        eol_pos + 1
    };
    let reason = Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 };
    Ok((version, code, reason, next_pos))
}

// --- Secure entry points ---

fn map_parse_err(e: Error) -> marbhttp_header_secure::ParseError { match e { Error::Incomplete => marbhttp_header_secure::ParseError::Incomplete, Error::Invalid => marbhttp_header_secure::ParseError::Invalid, Error::TooManyHeaders => marbhttp_header_secure::ParseError::TooManyHeaders } }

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
fn prepare_secure_prefix<'a>(buf: &'a [u8], config: &SecureConfig) -> Result<(&'a [u8], usize), SecureError> {
    if count_leading_empty_lines(buf, config.max_leading_empty_lines) > config.max_leading_empty_lines {
        return Err(SecureError::TooManyLeadingEmptyLines);
    }
    let max_head = config.max_head.min(crate::simd::MAX_TOTAL);
    let prefix_len = if buf.len() > max_head { (max_head + 1).min(crate::simd::MAX_TOTAL) } else { buf.len() };
    Ok((&buf[..prefix_len], max_head))
}

#[cold]
fn map_secure_err<S>(err: Error, buf_len: usize, max_head: usize, partial: S) -> Result<S, SecureError> {
    match err {
        Error::Incomplete => {
            if buf_len > max_head { return Err(SecureError::TooLarge); }
            Ok(partial)
        }
        Error::TooManyHeaders => Err(SecureError::TooLarge),
        e => Err(SecureError::Parse(map_parse_err(e))),
    }
}
/// Primary span API for untrusted input: span parse + framing
/// validation, in one call, returning metadata so the caller never
/// re-parses Content-Length or re-searches headers. The limit is
/// on the header consumed length n, NOT on buf.len(): a POST with
/// a 2MB body in the same buffer passes if its headers are 500
/// bytes, because only the header prefix (up to max_head+1 bytes)
/// is parsed. If the buffer is larger than max_head and the
/// headers are not complete within max_head+1 bytes, the result
/// is TooLarge, not Partial: waiting for more bytes cannot make
/// a header that already exceeds the limit fit.
/// Incomplete re-parse from byte 0 is inherent to a stateless
/// parser: a caller that re-parses on every Partial must pair
/// this with a timeout and a max buffer, or a slowloris can make
/// it scan O(n^2) bytes. The 64 KiB default bounds that worst
/// case to about 2GB of scanning, versus about 500GB at 1 MiB;
/// it does not solve it alone. See SECURITY.md.
/// parse_request_resume and parse_request_secure_resume keep a
/// ParseCursor across Partial results, so completed lines are
/// never rescanned and the in-progress line is scanned once
/// across calls (the cursor checkpoints inside the current
/// name, value, and request-line path). For complete buffers,
/// parse_request and parse_request_secure stay the entry points.
/// Primary span API for untrusted input (wrapper): on any
/// Err, `out` is reset to default, so a caller reusing `out`
/// never sees a previous success through it nor a
/// rejected current parse. Ok(Partial) is not an error and keeps
/// parse_request's own entry-reset state. The work lives in
/// parse_request_secure_inner below; this wrapper is the
/// only reset point, so no early return inside can forget it.
pub fn parse_request_secure<const N: usize>(buf: &[u8], out: &mut RequestN<N>, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let r = parse_request_secure_inner(buf, out, None, config);
    if r.is_err() { reset_request(out); }
    r
}
// Shared Complete path for the secure entry points: head-limit
// guard, strict-CRLF span checks, framing validation, and
// SecureOutcome construction. One definition, so the resumable
// entry cannot drift from the single-shot entry.
//
// When `framing` is `Some` (single-shot fused entry), the parse
// fed every header to `framing` as it was produced and recorded
// each header line's terminator kind, so header terminators need
// no walk here (syntax guarantees the bytes between a trimmed
// value end and its terminator are only the OWS the parser
// trimmed, so "the terminator was CR" and "CRLF follows the
// trimmed value" are the same fact), and validation runs in the
// validator's own order: method gate, header-count cap, then
// `framing.finish`. When `framing` is `None` (resumable entry),
// header terminators are checked via spans and framing is
// validated via `validate_request_headers`.
#[inline(always)]
fn secure_complete<const N: usize>(buf: &[u8], out: &RequestN<N>, n: usize, config: &SecureConfig, max_head: usize, framing: Option<&FramingState>) -> Result<SecureStatus, SecureError> {
    if n > max_head { return Err(SecureError::TooLarge); }
    // Strict CRLF is checked via spans, not a byte scan.
    // Syntax already rejects bare CR inside names, values
    // and paths, so the only bare line endings syntax can
    // accept are line terminators themselves: leading
    // empty lines,
    // the request-line terminator, each header terminator,
    // and the blank line. Checking those, via spans, is
    // O(headers), not O(n). Invariant: if syntax ever
    // allows bare CR inside a value, this check must be
    // revisited, because it would no longer be complete.
    if config.strict_crlf {
        let moff = out.method.off as usize;
        if moff > 0 { check_leading_crlf(buf, moff)?; }
        // Request-line terminator: method + SP + path +
        // SP + version(8 bytes) = terminator start.
        let req_end = moff + out.method.len as usize + 1 + out.path.len as usize + 1 + 8;
        if req_end + 1 >= n || buf[req_end] != b'\r' || buf[req_end + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
        // Each header terminator: recorded during the parse on
        // the fused path, or walked from the trimmed value end
        // past trailing OWS (usually 0 bytes) on the resumable path.
        match framing {
            Some(f) => {
                if !f.crlf_ok() { return Err(SecureError::BareLineEnding); }
            }
            None => {
                for h in &out.headers[..out.count] {
                    let mut j = h.value.off as usize + h.value.len as usize;
                    while j < n && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
                    if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
                }
            }
        }
        // Blank line: last two header bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' { return Err(SecureError::BareLineEnding); }
    }
    let meta = match framing {
        Some(f) => {
            marbhttp_header_secure::validate_method(buf, out.method, config)?;
            if out.count > config.max_headers { return Err(SecureError::TooLarge); }
            f.finish(buf, Some(out.method), Some(out.path), out.version, None)?
        }
        None => marbhttp_header_secure::validate_preparsed_request_headers(buf, &out.headers[..out.count], config, Some(out.path), out.version, Some(out.method))?,
    };
    Ok(SecureStatus::Complete(SecureOutcome { consumed: n, method: out.method, path: out.path, version: out.version, header_count: out.count, content_length: meta.content_length, is_chunked: meta.is_chunked, host: meta.host, upgrade: meta.upgrade, h2c_upgrade: meta.h2c_upgrade }))
}
#[inline(always)]
fn parse_request_secure_inner<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: Option<&mut ParseCursor>, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
    let err = match cursor {
        None => {
            let mut framing = FramingState::new(config);
            match parse_request_internal_fused(prefix, out, &mut framing) {
                Ok(n) => return secure_complete(buf, out, n, config, max_head, Some(&framing)),
                Err(e) => e,
            }
        }
        Some(cursor) => match parse_request_internal_resume(prefix, out, cursor) {
            Ok(n) => return secure_complete(buf, out, n, config, max_head, None),
            Err(e) => e,
        },
    };
    map_secure_err(err, buf.len(), max_head, SecureStatus::Partial)
}
/// Convenience wrapper with the secure defaults, for callers
/// that do not need to tune the config. The header limit
/// scales with the request's capacity: a RequestN<128>
/// allows 128 here, while the default Request still
/// allows 48, so existing callers see no change.
pub fn parse_request_secure_default<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<SecureStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_request_secure(buf, out, &cfg)
}
/// Resumable form of `parse_request_secure`: same contract as
/// `parse_request_resume`, plus framing validation on `Complete`.
/// `Partial` leaves `out` and the cursor intact for the next call;
/// any `Err` resets both.
pub fn parse_request_secure_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let r = parse_request_secure_inner(buf, out, Some(cursor), config);
    if r.is_err() { reset_request(out); *cursor = ParseCursor::default(); }
    r
}
/// Resumable form of `parse_request_secure_default`: same contract as
/// `parse_request_secure_resume` with the default config scaled to `N`.
pub fn parse_request_secure_default_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<SecureStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_request_secure_resume(buf, out, cursor, &cfg)
}
/// Primary span API for untrusted HTTP/1.x response heads: span parse +
/// response framing validation in a single pass, returning metadata so the
/// caller never re-parses Content-Length or re-searches headers.
///
/// Enforces `config.max_head` (on the consumed head length, not `buf.len()`),
/// `config.max_headers` (plus `ResponseN<N>` capacity overflow mapped to
/// `SecureError::TooLarge`), `config.max_leading_empty_lines`, and
/// `config.strict_crlf` on leading empty lines, the status line, header lines,
/// and the terminating blank line. On any `Err`, `out` is reset to default.
///
/// Enforces RFC 9112 §6.3 `1xx`, `204`, and `304` body-disallowed checks
/// (rejecting `Content-Length` or `Transfer-Encoding` with
/// `SecureError::UnexpectedBody`), and rejects `Transfer-Encoding` on
/// HTTP/1.0 responses. Responses to `HEAD` requests and `2xx` responses to
/// `CONNECT` requests also carry no message body per RFC 9112 §6.3, which
/// cannot be inferred from the response head alone and remains the caller's
/// responsibility.
pub fn parse_response_secure<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let r = parse_response_secure_inner(buf, out, None, config);
    if r.is_err() { reset_response(out); }
    r
}
#[inline(always)]
fn secure_complete_response<const N: usize>(buf: &[u8], out: &ResponseN<N>, n: usize, config: &SecureConfig, max_head: usize, framing: Option<&FramingState>) -> Result<SecureResponseStatus, SecureError> {
    if n > max_head { return Err(SecureError::TooLarge); }
    if out.count > config.max_headers { return Err(SecureError::TooLarge); }
    if config.strict_crlf {
        if buf[0] == b'\r' || buf[0] == b'\n' {
            check_leading_crlf(buf, n)?;
        }
        // Status-line terminator: `parse_response_line` always places
        // `reason.off + reason.len` at the exact byte index of the `\r` or `\n`
        // ending the status line (whether a reason phrase or space is present).
        let status_eol = out.reason.off as usize + out.reason.len as usize;
        if status_eol + 1 >= n || buf[status_eol] != b'\r' || buf[status_eol + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        // Header lines: recorded during the fused parse pass, or walked from
        // the trimmed value end past trailing OWS on the resumable path.
        match framing {
            Some(f) => {
                if !f.crlf_ok() { return Err(SecureError::BareLineEnding); }
            }
            None => {
                for h in &out.headers[..out.count] {
                    let mut j = h.value.off as usize + h.value.len as usize;
                    while j < n && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
                    if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' {
                        return Err(SecureError::BareLineEnding);
                    }
                }
            }
        }
        // Blank line: last two consumed head bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
    }
    let meta = match framing {
        Some(f) => f.finish(buf, None, None, out.version, Some(out.code))?,
        None => marbhttp_header_secure::validate_preparsed_response_headers(
            buf,
            &out.headers[..out.count],
            config,
            out.version,
            Some(out.code),
        )?,
    };
    Ok(SecureResponseStatus::Complete(SecureResponseOutcome {
        consumed: n,
        version: out.version,
        code: out.code,
        reason: out.reason,
        header_count: out.count,
        content_length: meta.content_length,
        is_chunked: meta.is_chunked,
        upgrade: meta.upgrade,
        h2c_upgrade: meta.h2c_upgrade,
    }))
}
#[inline(always)]
fn parse_response_secure_inner<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: Option<&mut ParseCursor>, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
    let err = match cursor {
        None => {
            let mut framing = FramingState::new_response(config);
            match parse_response_internal_fused(prefix, out, &mut framing) {
                Ok(n) => return secure_complete_response(buf, out, n, config, max_head, Some(&framing)),
                Err(e) => e,
            }
        }
        Some(cursor) => match parse_response_internal_resume(prefix, out, cursor) {
            Ok(n) => return secure_complete_response(buf, out, n, config, max_head, None),
            Err(e) => e,
        },
    };
    map_secure_err(err, buf.len(), max_head, SecureResponseStatus::Partial)
}
/// Convenience wrapper with the secure defaults for HTTP/1.x response heads.
/// The header limit scales with the response's capacity: `ResponseN<128>`
/// allows 128 headers, while the default `Response` allows 48.
pub fn parse_response_secure_default<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<SecureResponseStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_response_secure(buf, out, &cfg)
}
/// Resumable form of `parse_response_secure`: same contract as
/// `parse_response_resume`, plus response framing validation on `Complete`.
/// `Partial` leaves `out` and the cursor intact for the next call; any `Err`
/// resets both.
pub fn parse_response_secure_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let r = parse_response_secure_inner(buf, out, Some(cursor), config);
    if r.is_err() {
        reset_response(out);
        *cursor = ParseCursor::default();
    }
    r
}
/// Resumable form of `parse_response_secure_default`: same contract as
/// `parse_response_secure_resume` with the default config scaled to `N`.
pub fn parse_response_secure_default_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor) -> Result<SecureResponseStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_response_secure_resume(buf, out, cursor, &cfg)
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
pub fn validate_response_headers(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() { return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)); }
    marbhttp_header_secure::validate_response_headers(buf, &headers[..count], config, version, status)
}
/// Response validator facade over `marbhttp_header_secure::validate_preparsed_response_headers`:
/// skips redundant OWS trimming, value control-byte, tchar, and CRLF re-checks
/// while enforcing all response framing rules. Callers MUST only pass spans
/// produced directly by `marbhttp-header`'s syntax parser in the same call;
/// prefer [`validate_response_headers`] for any caller-supplied or untrusted spans.
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() { return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)); }
    marbhttp_header_secure::validate_preparsed_response_headers(buf, &headers[..count], config, version, status)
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
        Valid,
        Incomplete,
        Invalid(SyntaxDiagnostic),
    }

    #[inline]
    fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome {
        DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset })
    }

    fn diag_leading_empty_lines(buf: &[u8]) -> Result<usize, DiagOutcome> {
        let total = buf.len();
        let mut pos = 0usize;
        loop {
            if pos >= total {
                return Err(DiagOutcome::Incomplete);
            }
            let b = buf[pos];
            if b == b'\r' {
                if pos + 1 >= total {
                    return Err(DiagOutcome::Incomplete);
                }
                if buf[pos + 1] != b'\n' {
                    return Err(err(SyntaxErrorKind::NewLine, pos + 1));
                }
                pos += 2;
            } else if b == b'\n' {
                pos += 1;
            } else {
                return Ok(pos);
            }
        }
    }

    fn diag_version(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
        const PREFIX: &[u8; 7] = b"HTTP/1.";
        let total = buf.len();
        for (i, &expected) in PREFIX.iter().enumerate() {
            if pos + i >= total {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos + i] != expected {
                return Err(err(SyntaxErrorKind::Version, pos + i));
            }
        }
        if pos + 7 >= total {
            return Err(DiagOutcome::Incomplete);
        }
        let minor = buf[pos + 7];
        if minor != b'0' && minor != b'1' {
            return Err(err(SyntaxErrorKind::Version, pos + 7));
        }
        Ok(pos + 8)
    }

    fn diag_newline(buf: &[u8], pos: usize) -> Result<usize, DiagOutcome> {
        let total = buf.len();
        if pos >= total {
            return Err(DiagOutcome::Incomplete);
        }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= total {
                return Err(DiagOutcome::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(err(SyntaxErrorKind::NewLine, pos + 1));
            }
            Ok(pos + 2)
        } else if b == b'\n' {
            Ok(pos + 1)
        } else {
            Err(err(SyntaxErrorKind::NewLine, pos))
        }
    }

    fn diag_headers(buf: &[u8], mut pos: usize, max_headers: usize) -> DiagOutcome {
        let total = buf.len();
        let mut count = 0usize;
        loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let b0 = buf[pos];
            if b0 == b'\r' {
                if pos + 1 >= total {
                    return DiagOutcome::Incomplete;
                }
                if buf[pos + 1] != b'\n' {
                    return err(SyntaxErrorKind::NewLine, pos + 1);
                }
                return DiagOutcome::Valid;
            }
            if b0 == b'\n' {
                return DiagOutcome::Valid;
            }
            if b0 <= 32 {
                return err(SyntaxErrorKind::HeaderName, pos);
            }
            if count >= max_headers {
                return err(SyntaxErrorKind::TooManyHeaders, pos);
            }
            let nstart = pos;
            let colon_pos = loop {
                if pos >= total {
                    return DiagOutcome::Incomplete;
                }
                let b = buf[pos];
                if crate::TOKEN_MAP[b as usize] {
                    pos += 1;
                    continue;
                }
                if b == b':' {
                    if pos == nstart {
                        return err(SyntaxErrorKind::HeaderName, nstart);
                    }
                    break pos;
                }
                return err(SyntaxErrorKind::HeaderName, pos);
            };
            pos = colon_pos + 1;
            while pos < total && (buf[pos] == b' ' || buf[pos] == b'\t') {
                pos += 1;
            }
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            loop {
                if pos >= total {
                    return DiagOutcome::Incomplete;
                }
                let b = buf[pos];
                if b == b'\r' {
                    if pos + 1 >= total {
                        return DiagOutcome::Incomplete;
                    }
                    if buf[pos + 1] != b'\n' {
                        return err(SyntaxErrorKind::NewLine, pos + 1);
                    }
                    pos += 2;
                    break;
                }
                if b == b'\n' {
                    pos += 1;
                    break;
                }
                if !(b == 9 || b > 31) || b == 127 {
                    return err(SyntaxErrorKind::HeaderValue, pos);
                }
                pos += 1;
            }
            count += 1;
        }
    }

    fn diag_request_core(buf: &[u8], max_headers: usize) -> DiagOutcome {
        let total = buf.len();
        let mut pos = match diag_leading_empty_lines(buf) {
            Ok(p) => p,
            Err(out) => return out,
        };

        // Method: 1+ tchar bytes ended by SP.
        let mstart = pos;
        loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let b = buf[pos];
            if b == b' ' {
                if pos == mstart {
                    return err(SyntaxErrorKind::Method, mstart);
                }
                pos += 1;
                break;
            }
            if !crate::TOKEN_MAP[b as usize] {
                return err(SyntaxErrorKind::Method, pos);
            }
            pos += 1;
        }

        // Path: 1+ bytes in 33..=126 ended by SP.
        let pstart = pos;
        loop {
            if pos >= total {
                return DiagOutcome::Incomplete;
            }
            let b = buf[pos];
            if b == b' ' {
                if pos == pstart {
                    return err(SyntaxErrorKind::Path, pstart);
                }
                pos += 1;
                break;
            }
            if !(33..=126).contains(&b) {
                return err(SyntaxErrorKind::Path, pos);
            }
            pos += 1;
        }

        // Version + CRLF/LF.
        pos = match diag_version(buf, pos) {
            Ok(p) => p,
            Err(out) => return out,
        };
        pos = match diag_newline(buf, pos) {
            Ok(p) => p,
            Err(out) => return out,
        };

        diag_headers(buf, pos, max_headers)
    }

    fn diag_response_core(buf: &[u8], max_headers: usize) -> DiagOutcome {
        let total = buf.len();
        let mut pos = match diag_leading_empty_lines(buf) {
            Ok(p) => p,
            Err(out) => return out,
        };

        // Version.
        pos = match diag_version(buf, pos) {
            Ok(p) => p,
            Err(out) => return out,
        };

        // SP before status code.
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        if buf[pos] != b' ' {
            return err(SyntaxErrorKind::Status, pos);
        }
        pos += 1;

        // 3 ASCII digits for status code.
        for i in 0..3 {
            if pos + i >= total {
                return DiagOutcome::Incomplete;
            }
            if !buf[pos + i].is_ascii_digit() {
                return err(SyntaxErrorKind::Status, pos + i);
            }
        }
        pos += 3;

        // Optional SP + reason phrase, then CRLF/LF.
        if pos >= total {
            return DiagOutcome::Incomplete;
        }
        let b = buf[pos];
        if b == b' ' {
            pos += 1;
            loop {
                if pos >= total {
                    return DiagOutcome::Incomplete;
                }
                let rb = buf[pos];
                if rb == b'\r' {
                    if pos + 1 >= total {
                        return DiagOutcome::Incomplete;
                    }
                    if buf[pos + 1] != b'\n' {
                        return err(SyntaxErrorKind::NewLine, pos + 1);
                    }
                    pos += 2;
                    break;
                }
                if rb == b'\n' {
                    pos += 1;
                    break;
                }
                if !(rb == 9 || rb > 31) || rb == 127 {
                    return err(SyntaxErrorKind::Reason, pos);
                }
                pos += 1;
            }
        } else if b == b'\r' {
            if pos + 1 >= total {
                return DiagOutcome::Incomplete;
            }
            if buf[pos + 1] != b'\n' {
                return err(SyntaxErrorKind::NewLine, pos + 1);
            }
            pos += 2;
        } else if b == b'\n' {
            pos += 1;
        } else {
            return err(SyntaxErrorKind::Status, pos);
        }

        diag_headers(buf, pos, max_headers)
    }

    #[inline]
    fn finalize_diag(buf_len: usize, outcome: DiagOutcome) -> Option<SyntaxDiagnostic> {
        match outcome {
            DiagOutcome::Valid => None,
            DiagOutcome::Incomplete => {
                if buf_len > crate::simd::MAX_TOTAL {
                    Some(SyntaxDiagnostic {
                        kind: SyntaxErrorKind::HeadTooLarge,
                        offset: crate::simd::MAX_TOTAL,
                    })
                } else {
                    None
                }
            }
            DiagOutcome::Invalid(d) => Some(d),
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
        let head = if buf.len() > crate::simd::MAX_TOTAL {
            &buf[..crate::simd::MAX_TOTAL]
        } else {
            buf
        };
        finalize_diag(buf.len(), diag_request_core(head, max_headers))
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
        let head = if buf.len() > crate::simd::MAX_TOTAL {
            &buf[..crate::simd::MAX_TOTAL]
        } else {
            buf
        };
        finalize_diag(buf.len(), diag_response_core(head, max_headers))
    }
}

#[cfg(test)]
mod test_support {
    use super::*;
    pub(super) fn sec(buf: &[u8]) -> Result<SecureStatus, SecureError> { let mut out = Request::default(); parse_request_secure(buf, &mut out, &SecureConfig::default()) }
    pub(super) fn sec_err(buf: &[u8]) -> SecureError { sec(buf).unwrap_err() }
    pub(super) fn lcg(st: &mut u64) -> u64 { *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *st >> 33 }
    pub(super) fn norm_err(r: Result<usize, Error>) -> Result<usize, Error> { match r { Err(Error::TooManyHeaders) => Err(Error::Invalid), x => x } }
    pub(super) fn req_with_headers(prefix: &[u8], extra: usize, tail: &[u8]) -> Vec<u8> {
        let mut b = prefix.to_vec();
        for i in 0..extra { b.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); }
        b.extend_from_slice(tail);
        b
    }
    pub(super) fn resp_with_headers(n: usize) -> Vec<u8> {
        let mut b = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..n { b.extend_from_slice(format!("X-Resp-{i:02}: val-{i:02}\r\n").as_bytes()); }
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
    pub(super) fn assert_all_req_tiers(buf: &[u8], raw_cap: bool) -> (Result<usize, Error>, Request) {
        let fix = |r| if raw_cap { r } else { norm_err(r) };
        let mut s = Request::default();
        let sr = fix(scalar_parse_request(buf, &mut s));
        if !raw_cap {
            let mut d = Request::default();
            let dr = parse_request(buf, &mut d);
            assert_eq!(dr, sr, "dispatch vs swar req len={}", buf.len());
            if sr.is_ok() { assert_eq!(d, s); } else { assert_eq!(d.count, 0); }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if has_sse42() {
                let mut o = Request::default();
                let r = fix(unsafe { crate::simd::x86::parse_request_sse42(buf, &mut o) });
                assert_eq!(r, sr, "sse42 vs swar req len={}", buf.len());
                if sr.is_ok() { assert_eq!(o, s); } else { assert_eq!(o.count, 0); }
            }
            if has_avx2() {
                let mut o = Request::default();
                let r = fix(unsafe { crate::simd::x86::parse_request_avx2(buf, &mut o) });
                assert_eq!(r, sr, "avx2 vs swar req len={}", buf.len());
                if sr.is_ok() { assert_eq!(o, s); } else { assert_eq!(o.count, 0); }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if has_avx512() {
            let mut o = Request::default();
            let r = fix(if buf.len() >= 32 && buf.len() < 64 {
                unsafe { crate::simd::x86::parse_request_tight_small(buf, &mut o) }
            } else {
                unsafe { crate::simd::x86::parse_request_tight(buf, &mut o) }
            });
            assert_eq!(r, sr, "avx512 vs swar req len={}", buf.len());
            if sr.is_ok() { assert_eq!(o, s); } else { assert_eq!(o.count, 0); }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut o = Request::default();
            let r = fix(unsafe { crate::simd::swar::parse_request_neon(buf, &mut o) });
            assert_eq!(r, sr, "neon vs swar req len={}", buf.len());
            if sr.is_ok() { assert_eq!(o, s); } else { assert_eq!(o.count, 0); }
        }
        (sr, s)
    }
    pub(super) fn assert_all_resp_tiers(buf: &[u8]) -> (Result<usize, Error>, Response) {
        let mut s = Response::default();
        let sr = scalar_parse_response(buf, &mut s);
        let mut d = Response::default();
        let dr = parse_response(buf, &mut d);
        assert_eq!(dr, sr, "dispatch vs swar resp len={}", buf.len());
        if sr.is_ok() { assert_eq!(d, s); }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if has_sse42() {
                let mut o = Response::default();
                let r = unsafe { crate::simd::x86::parse_response_sse42(buf, &mut o) };
                assert_eq!(r, sr, "sse42 vs swar resp len={}", buf.len());
                if sr.is_ok() { assert_eq!(o, s); }
            }
            if has_avx2() {
                let mut o = Response::default();
                let r = unsafe { crate::simd::x86::parse_response_avx2(buf, &mut o) };
                assert_eq!(r, sr, "avx2 vs swar resp len={}", buf.len());
                if sr.is_ok() { assert_eq!(o, s); }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if has_avx512() {
            let mut o = Response::default();
            let r = if buf.len() >= 32 && buf.len() < 64 {
                unsafe { crate::simd::x86::parse_response_tight_small(buf, &mut o) }
            } else {
                unsafe { crate::simd::x86::parse_response_tight(buf, &mut o) }
            };
            assert_eq!(r, sr, "avx512 vs swar resp len={}", buf.len());
            if sr.is_ok() { assert_eq!(o, s); }
        }
        (sr, s)
    }
    pub(super) fn assert_all_resp_tiers_fused(buf: &[u8], cfg: &SecureConfig) {
        let mut s_out = Response::default();
        let mut s_fs = FramingState::new_response(cfg);
        let s_res = scalar_parse_response_fused(buf, &mut s_out, &mut s_fs);
        let s_fin = s_res.map(|n| (n, s_fs.crlf_ok(), s_fs.finish(buf, None, None, s_out.version, Some(s_out.code))));
        let check = |label: &str, r: Result<usize, Error>, o: Response, fs: FramingState| {
            let fin = r.map(|n| (n, fs.crlf_ok(), fs.finish(buf, None, None, o.version, Some(o.code))));
            assert_eq!(fin, s_fin, "{label} vs scalar fused on len={}", buf.len());
            assert_eq!(o, s_out);
        };
        let (mut d_out, mut d_fs) = (Response::default(), FramingState::new_response(cfg));
        let d_res = parse_response_internal_fused(buf, &mut d_out, &mut d_fs);
        check("dispatch", d_res, d_out, d_fs);
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if has_sse42() {
                let (mut o, mut fs) = (Response::default(), FramingState::new_response(cfg));
                let r = unsafe { crate::simd::x86::parse_response_sse42_fused(buf, &mut o, &mut fs) };
                check("sse42", r, o, fs);
            }
            if has_avx2() {
                let (mut o, mut fs) = (Response::default(), FramingState::new_response(cfg));
                let r = unsafe { crate::simd::x86::parse_response_avx2_fused(buf, &mut o, &mut fs) };
                check("avx2", r, o, fs);
            }
        }
        #[cfg(target_arch = "x86_64")]
        if has_avx512() {
            let (mut o, mut fs) = (Response::default(), FramingState::new_response(cfg));
            let r = if buf.len() >= 32 && buf.len() < 64 {
                unsafe { crate::simd::x86::parse_response_tight_small_fused(buf, &mut o, &mut fs) }
            } else {
                unsafe { crate::simd::x86::parse_response_tight_fused(buf, &mut o, &mut fs) }
            };
            check("avx512", r, o, fs);
        }
    }
}

#[cfg(test)]
mod span_secure_tests {
    use super::*;
    use super::test_support::{lcg, sec, sec_err};
    fn req(buf: &[u8]) -> Request { let mut out = Request::default(); parse_request(buf, &mut out).unwrap(); out }
    #[test]
    fn tight_matches_scalar_on_method_path_headers() {
        let cases: &[&[u8]] = &[
            b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n",
            b"POST /x HTTP/1.0\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
            b"DELETE /y HTTP/1.1\r\nHost: a\r\nX:  v   \r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
        ];
        for c in cases {
            let mut t = Request::default(); let tn = parse_request(c, &mut t).unwrap();
            let mut s = Request::default(); let sn = scalar_parse_request(c, &mut s).unwrap();
            assert_eq!(tn, sn, "consumed {:?}", c);
            assert_eq!(t.method, s.method); assert_eq!(t.path, s.path); assert_eq!(t.version, s.version); assert_eq!(t.count, s.count);
            for i in 0..t.count { assert_eq!(t.headers[i], s.headers[i], "header {} in {:?}", i, c); }
        }
    }
    #[test]
    fn path_valid_swar_matches_scalar_oracle() {
        fn oracle(span: &[u8]) -> bool { for &b in span { if !(33..=126).contains(&b) { return false; } } true }
        for b in 0..=255u8 { assert_eq!(path_valid(&[b; 8]), oracle(&[b; 8]), "chunk byte {:#x}", b); assert_eq!(path_valid(&[b; 9]), oracle(&[b; 9]), "chunk+tail byte {:#x}", b); }
        for pos in 0..16 { for bad in [0u8, 9, 31, 32, 127, 128, 200, 255] { let mut s = [b'a'; 16]; s[pos] = bad; assert_eq!(path_valid(&s), oracle(&s), "pos {} bad {:#x}", pos, bad); } }
        assert!(!path_valid("/café".as_bytes()));
        assert!(!path_valid(b"/\xc3\xa9"));
        assert!(!path_valid(b"/\xff"));
        assert!(!path_valid(b"/\xc3"));
        let mut st = 0xabcdefu64;
        for _ in 0..2000 { let len = (lcg(&mut st) % 41) as usize; let mut s = Vec::new(); for _ in 0..len { s.push((lcg(&mut st) % 256) as u8); } assert_eq!(path_valid(&s), oracle(&s), "random {:?}", s); }
        for _ in 0..500 { let len = (lcg(&mut st) % 33) as usize; let mut s = Vec::new(); for _ in 0..len { s.push(33 + (lcg(&mut st) % 94) as u8); } assert!(path_valid(&s), "good-only {:?}", s); }
    }
    #[test]
    fn truncated_version_bad_prefix_is_invalid() {
        use crate::span::{parse_request, Request};
        let mut out = Request::default();
        assert_eq!(parse_request(b"GET / HTXX", &mut out).unwrap_err(), Error::Invalid);
        assert_eq!(parse_request(b"GET / HTTP/1.", &mut out).unwrap_err(), Error::Incomplete);
        assert!(matches!(crate::span::version_and_crlf(b"GET / HTXX", 6), Err(Error::Invalid)));
        assert!(matches!(crate::span::version_and_crlf(b"GET / HTTP/1.", 6), Err(Error::Incomplete)));
        assert!(matches!(crate::span::version_and_crlf(b"GET / H", 6), Err(Error::Incomplete)));
        assert!(matches!(crate::span::version_and_crlf(b"GET / X", 6), Err(Error::Invalid)));
        assert!(matches!(crate::span::version_and_crlf(b"GET / HTTP/2", 6), Err(Error::Invalid)));
        assert!(matches!(crate::span::version_and_crlf(b"GET / ", 6), Err(Error::Incomplete)));
    }
    #[test]
    fn normal_accepts_token_methods_secure_rejects_unknown() {
        // Token methods are valid syntax (strict rule) but
        // unknown to secure mode: Normal Ok, Secure
        // UnknownMethod, on both the tight and scalar paths.
        for m in [&b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"CONNXXX / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"OPTIxxx / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"TRACx / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"PATCx / HTTP/1.1\r\nHost: a\r\n\r\n"[..]] {
            let mut out = Request::default();
            assert!(parse_request(m, &mut out).is_ok(), "{:?}", m);
            assert!(scalar_parse_request(m, &mut out).is_ok());
            assert_eq!(sec_err(m), SecureError::UnknownMethod, "{:?}", m);
        }
        // Fast-path fallbacks: a known prefix with a bad tail
        // or a wrong space is NOT a known method, so the token
        // scan decides it and accepts it as a token method.
        for m in [&b"POSTAL / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"DELETEX / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GETX / HTTP/1.1\r\nHost: a\r\n\r\n"[..]] {
            let mut out = Request::default();
            assert!(parse_request(m, &mut out).is_ok(), "{:?}", m);
            assert!(scalar_parse_request(m, &mut out).is_ok());
            assert_eq!(sec_err(m), SecureError::UnknownMethod, "{:?}", m);
        }
        // Truncated known prefixes are Incomplete, never a
        // fast-path accept and never Invalid: the token scan
        // decides truncation, on both paths.
        for m in [&b"DELE"[..], &b"POST"[..], &b"GET"[..], &b"CONNEC"[..]] {
            let mut out = Request::default();
            assert_eq!(parse_request(m, &mut out), Err(Error::Incomplete), "{:?}", m);
            assert_eq!(scalar_parse_request(m, &mut out), Err(Error::Incomplete));
        }
        for p in [&b"GET /a\r\nX: HTTP/1.1\r\n\r\n"[..], &b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n"[..]] {
            let mut out = Request::default();
            assert!(matches!(parse_request(p, &mut out), Err(Error::Invalid)), "{:?}", p);
        }
    }
    #[test]
    fn tight_rejects_trailing_colonless_avx() {
        // Trailing colon-less line, padded to >=64 bytes so
        // the AVX path runs (not the <64 scalar fallback).
        // AVX and scalar must both return Invalid: colon
        // search finds no colon before end of buffer, and
        // the name loop hits CR <= 32.
        let buf = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nbadline\r\n\r\n";
        assert!(buf.len() >= 64, "len {}", buf.len());
        let mut out = Request::default();
        assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid));
        assert_eq!(scalar_parse_request(buf, &mut out), Err(Error::Invalid));
        // Truncated name with no colon and no line end stays
        // Incomplete, not Invalid, in both paths.
        let trunc = b"GET / HTTP/1.1\r\nHost: a.example\r\nBad";
        let mut out2 = Request::default();
        assert_eq!(parse_request(trunc, &mut out2), Err(Error::Incomplete));
    }
    #[test]
    fn tight_rejects_colonless_and_space_before_colon_and_trims() {
        let mut out = Request::default();
        // Colon-less line must not merge into the next header.
        let bad = b"GET / HTTP/1.1\r\nHost: a.example\r\nbadline\r\nX: y\r\n\r\n";
        // This buffer is >=64 bytes, so it exercises the AVX path.
        assert!(matches!(parse_request(bad, &mut out), Err(Error::Invalid)));
        let sp = b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length : 5\r\n\r\n";
        assert!(matches!(parse_request(sp, &mut out), Err(Error::Invalid)));
        let t = req(b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n");
        let (n, v) = t.header_slice(b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n", 1);
        assert_eq!(n, b"X"); assert_eq!(v, b"v");
    }
    #[test]
    fn secure_valid_and_metadata() {
        match sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello") {
            Ok(SecureStatus::Complete(o)) => { assert_eq!(o.consumed, 54); assert_eq!(o.content_length, Some(5)); assert!(!o.is_chunked); assert_eq!(o.header_count, 2); assert_eq!(o.method.len, 3); assert_eq!(o.path.len, 1); assert_eq!(o.version, 1); assert!(o.host.is_some()); }
            other => panic!("{:?}", other),
        }
        match sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n") {
            Ok(SecureStatus::Complete(o)) => { assert!(o.is_chunked); assert_eq!(o.content_length, None); }
            other => panic!("{:?}", other),
        }
    }
    #[test]
    fn secure_framing_rejections() {
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"), SecureError::DuplicateContentLength);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"), SecureError::DuplicateTransferEncoding);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"), SecureError::ContentLengthAndTransferEncoding);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"), SecureError::DuplicateHost);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nX: y\r\n\r\n"), SecureError::MissingHost);
        // HTTP/1.0 does not require Host.
        assert!(matches!(sec(b"GET / HTTP/1.0\r\nX: y\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        for v in [&b"+5"[..], &b"5 5"[..], &b"5,5"[..], &b""[..], &b"99999999999999999999999999"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: ".to_vec(); buf.extend_from_slice(v); buf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(sec_err(&buf), SecureError::MalformedContentLength, "{:?}", v);
        }
    }
    #[test]
    fn secure_te_exact_chunked_and_http10() {
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n"), SecureError::MalformedTransferEncoding);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n"), SecureError::MalformedTransferEncoding);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: ___\r\n\r\n"), SecureError::MalformedTransferEncoding);
        assert_eq!(sec_err(b"GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"), SecureError::MalformedTransferEncoding);
        // List ending in chunked passes only with explicit config.
        let mut out = Request::default(); let cfg = SecureConfig { allow_te_list: true, ..Default::default() };
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"), SecureError::MalformedTransferEncoding);
    }
    #[test]
    fn secure_underscore_any_name_and_host_validation() {
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nX_Forwarded_For: 1.2.3.4\r\n\r\n"), SecureError::UnderscoreInHeaderName);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nContent_Length: 5\r\n\r\n"), SecureError::UnderscoreInHeaderName);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nHo_st: x\r\n\r\n"), SecureError::UnderscoreInHeaderName);
        for h in [&b"evil.com@legit.com"[..], &b"legit.com/admin?x=1#"[..], &b"legit.com:80:8080"[..], &b"legit.com:abc"[..], &b"[::1"[..], &b""[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(sec_err(&buf), SecureError::MalformedHost, "{:?}", h);
        }
        // Empty port is no port (RFC 3986 port is *DIGIT).
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: legit.com:\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: example.com:80\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: example.com.\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: .example.com\r\n\r\n"), SecureError::MalformedHost);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: example..com\r\n\r\n"), SecureError::MalformedHost);
    }
    #[test]
    fn secure_absolute_form_and_large_body_and_max_head() {
        assert!(matches!(sec(b"GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n"), SecureError::HostAuthorityMismatch);
        assert!(matches!(sec(b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        // 2MB body in the same buffer, headers 500 bytes: passes,
        // consumed is header length, not buf.len().
        let mut buf = b"POST /upload HTTP/1.1\r\nHost: a.example\r\nContent-Length: 2000000\r\n\r\n".to_vec();
        let header_len = buf.len(); buf.resize(header_len + 2_000_000, b'a');
        match sec(&buf) { Ok(SecureStatus::Complete(o)) => { assert_eq!(o.consumed, header_len); assert_eq!(o.content_length, Some(2_000_000)); } other => panic!("{:?}", other) }
        // Headers larger than max_head: TooLarge, not Partial.
        let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec(); big.resize(70_000, b'a');
        assert_eq!(sec_err(&big), SecureError::TooLarge);
        // Partial within limit stays Partial.
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: a"), Ok(SecureStatus::Partial)));
        // Config tuning: 16 KiB edge config rejects a 20 KiB header.
        let mut out = Request::default(); let cfg = SecureConfig { max_head: 16_384, ..Default::default() };
        let mut buf2 = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec(); buf2.resize(20_000, b'a'); buf2.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_request_secure(&buf2, &mut out, &cfg).unwrap_err(), SecureError::TooLarge);
    }
    #[test]
    fn secure_response_validator_does_not_require_host() {
        let buf = b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n";
        let mut out = Request::default(); parse_request(buf, &mut out).unwrap();
        let cfg = SecureConfig::default();
        assert!(validate_response_headers(buf, &out.headers, out.count, &cfg, 1, Some(200)).is_ok());
        // Response validator rejects duplicate CL.
        let buf2 = b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n";
        let mut out2 = Request::default(); parse_request(buf2, &mut out2).unwrap();
        assert_eq!(validate_response_headers(buf2, &out2.headers, out2.count, &cfg, 1, Some(200)).unwrap_err(), SecureError::DuplicateContentLength);
    }
    #[test]
    fn secure_request_target_forms() {
        // Valid: origin, absolute, asterisk (OPTIONS), authority (CONNECT).
        assert!(matches!(sec(b"GET /path?q=1 HTTP/1.1\r\nHost: a\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        // Rejected: '*' with GET, authority with GET, protocol-relative, single-slash absolute, scheme without //, path with slash but no leading slash, fragment, CONNECT with origin/absolute, absolute userinfo in HTTP/1.0 without Host.
        assert_eq!(sec_err(b"GET * HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET //evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET http:/evil.com HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET http:evil.com HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"CONNECT /path HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"CONNECT http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert_eq!(sec_err(b"GET http://user@evil.com/ HTTP/1.0\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert!(matches!(sec(b"GET http://a.example/ HTTP/1.0\r\n\r\n"), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn secure_header_names_tchar_minus_underscore() {
        // Non-tchar names fail at syntax parse (Normal is
        // tchar), so the secure API returns a parse error for
        // them; the secure validator's own tchar check covers
        // caller-supplied header lists (secure-crate tests).
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length;foo: 5\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding(x): chunked\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\r\nHost/x: a\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
        // High-byte name: build with a 0x80 byte in the name.
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX\x80: v\r\n\r\n".to_vec();
        assert_eq!(sec_err(&buf), SecureError::Parse(ParseError::Invalid));
        // With strict_no_underscores=false, '_' as tchar is allowed for a custom header, but a normalised security header is still rejected.
        let mut out = Request::default(); let cfg = SecureConfig { strict_no_underscores: false, ..Default::default() };
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX_Foo: v\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
        assert_eq!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nContent_Length: 5\r\n\r\n", &mut out, &cfg).unwrap_err(), SecureError::UnderscoreInHeaderName);
    }
    #[test]
    fn secure_strict_crlf_default_and_optout() {
        assert_eq!(sec_err(b"GET / HTTP/1.1\nHost: a\n\n"), SecureError::BareLineEnding);
        assert_eq!(sec_err(b"GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n"), SecureError::BareLineEnding);
        let mut out = Request::default(); let cfg = SecureConfig { strict_crlf: false, ..Default::default() };
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\nHost: a\n\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn secure_response_version_and_status_and_connect_body() {
        let cfg = SecureConfig::default();
        // HTTP/1.0 response with TE chunked: rejected.
        let buf_te = b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut out = Request::default(); parse_request(buf_te, &mut out).unwrap();
        assert_eq!(validate_response_headers(buf_te, &out.headers, out.count, &cfg, 0, Some(200)).unwrap_err(), SecureError::MalformedTransferEncoding);
        assert!(validate_response_headers(buf_te, &out.headers, out.count, &cfg, 1, Some(200)).is_ok());
        // 204 and 100 with CL: rejected when status known, allowed when status unknown (documented caller responsibility).
        let buf_cl = b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n";
        let mut out2 = Request::default(); parse_request(buf_cl, &mut out2).unwrap();
        assert_eq!(validate_response_headers(buf_cl, &out2.headers, out2.count, &cfg, 1, Some(204)).unwrap_err(), SecureError::UnexpectedBody);
        assert_eq!(validate_response_headers(buf_cl, &out2.headers, out2.count, &cfg, 1, Some(100)).unwrap_err(), SecureError::UnexpectedBody);
        assert!(validate_response_headers(buf_cl, &out2.headers, out2.count, &cfg, 1, None).is_ok());
        // CONNECT with CL/TE: rejected in secure request mode.
        assert_eq!(sec_err(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n"), SecureError::UnexpectedBody);
        assert_eq!(sec_err(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n"), SecureError::UnexpectedBody);
    }
    #[test]
    fn secure_underscore_strip_and_response_guards() {
        // 1. Underscore strip model, strict=false: insertion
        // variants that '_' -> '-' misses must still be rejected.
        let mut out = Request::default(); let cfg = SecureConfig { strict_no_underscores: false, ..Default::default() };
        for name in [b"H_ost".as_slice(), b"_Host".as_slice(), b"Host_".as_slice(), b"Ho_st".as_slice(), b"Content_Length".as_slice()] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); buf.extend_from_slice(name); buf.extend_from_slice(b": v\r\n\r\n");
            assert_eq!(parse_request_secure(&buf, &mut out, &cfg).unwrap_err(), SecureError::UnderscoreInHeaderName, "{:?}", name);
        }
        // Custom '_' name still passes when strict=false.
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX_Foo: v\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
        // 2. Response version range: version 2 with TE must not pass.
        let buf_te = b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut out2 = Request::default(); parse_request(buf_te, &mut out2).unwrap();
        let cfgd = SecureConfig::default();
        assert!(validate_response_headers(buf_te, &out2.headers, out2.count, &cfgd, 2, Some(200)).is_err());
        assert!(validate_response_headers(buf_te, &out2.headers, out2.count, &cfgd, 1, Some(200)).is_ok());
        // 304 with CL/TE must fail like 204/1xx.
        assert_eq!(validate_response_headers(buf_te, &out2.headers, out2.count, &cfgd, 1, Some(304)).unwrap_err(), SecureError::UnexpectedBody);
        let buf_cl2 = b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n";
        let mut out_cl = Request::default(); parse_request(buf_cl2, &mut out_cl).unwrap();
        assert_eq!(validate_response_headers(buf_cl2, &out_cl.headers, out_cl.count, &cfgd, 1, Some(304)).unwrap_err(), SecureError::UnexpectedBody);
        // Secure entry rejects forged spans: an empty header name
        // or a control byte in a value surfaces as Parse(Invalid).
        assert_eq!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n", &mut out2, &cfgd).unwrap_err(), SecureError::Parse(ParseError::Invalid));
        assert_eq!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x01b\r\n\r\n", &mut out2, &cfgd).unwrap_err(), SecureError::Parse(ParseError::Invalid));
    }
    #[test]
    fn secure_te_list_duplicate_chunked_rejected() {
        let mut out = Request::default(); let cfg = SecureConfig { allow_te_list: true, ..Default::default() };
        assert_eq!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", &mut out, &cfg).unwrap_err(), SecureError::MalformedTransferEncoding);
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn secure_non_ascii_paths() {
        // Both layers are ASCII-only: a raw byte >= 0x80
        // in the target fails Normal syntax first, so Secure
        // reports Parse(Invalid) before its own target check
        // ever runs. Non-ASCII travels percent-encoded, the
        // wire form browsers send, and that completes.
        // MalformedRequestTarget survives only for forged
        // caller spans, pinned in the secure crate's own test.
        assert_eq!(sec_err("GET /الرئيسية/ HTTP/1.1\r\nHost: a.example\r\n\r\n".as_bytes()), SecureError::Parse(ParseError::Invalid));
        assert_eq!(sec_err("GET /中文/ HTTP/1.1\r\nHost: a.example\r\n\r\n".as_bytes()), SecureError::Parse(ParseError::Invalid));
        assert!(matches!(sec(b"GET /%D8%A7%D9%84%D8%B1%D8%A6%D9%8A%D8%B3%D9%8A%D8%A9/ HTTP/1.1\r\nHost: a.example\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"GET /\xff HTTP/1.1\r\nHost: a.example\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
        assert_eq!(sec_err(b"GET /\xc3\x28 HTTP/1.1\r\nHost: a.example\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
        let mut out = Request::default();
        assert_eq!(parse_request("GET /الرئيسية/ HTTP/1.1\r\nHost: a.example\r\n\r\n".as_bytes(), &mut out), Err(Error::Invalid));
    }
}

#[cfg(test)]
mod secure_and_tier_tests {
    use super::*;
    use super::test_support::{sec, sec_err};
    fn both(buf: &[u8]) -> (Result<usize, Error>, Result<usize, Error>) { let mut a = Request::default(); let ra = parse_request(buf, &mut a); let mut b = Request::default(); let rb = scalar_parse_request(buf, &mut b); (ra, rb) }
    fn verdicts_match(buf: &[u8]) { let (a, b) = both(buf); assert_eq!(a, b, "AVX vs scalar verdict for {:?}", buf); }
    #[test]
    fn connect_requires_port_and_host_equality() {
        // Mismatch: routing desync, must fail, not route to the vault.
        assert_eq!(sec_err(b"CONNECT internal-vault.corp:443 HTTP/1.1\r\nHost: public-allowed.com:443\r\n\r\n"), SecureError::HostAuthorityMismatch);
        // No port: a bare host is not an authority-form target.
        assert_eq!(sec_err(b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"), SecureError::MalformedRequestTarget);
        // Match: passes.
        assert!(matches!(sec(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        // Case-insensitive literal equality: the port must still match exactly (CONNECT keeps the literal policy).
        assert!(matches!(sec(b"CONNECT Example.COM:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n"), SecureError::HostAuthorityMismatch);
        // Bracket form without a port fails; with a matching port passes.
        assert_eq!(sec_err(b"CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n"), SecureError::MalformedRequestTarget);
        assert!(matches!(sec(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n"), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn host_rejects_brackets_in_reg_name_and_bad_ipv6() {
        for h in [&b"evil[0].example.com"[..], &b"ex]ample.com"[..], &b"[:::::::]"[..], &b"[::1%eth0]"[..], &b"[1:2:3:4:5:6:7:8:9]"[..], &b"[12345::1]"[..], &b"[:::]"[..], &b"[1::2::3]"[..], &b"[1:2:3:4:5:6:7:8:]"[..], &b"[:1]"[..], &b"a%zz.example"[..], &b"a%b.example"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(sec_err(&buf), SecureError::MalformedHost, "{:?}", h);
        }
        for h in [&b"[::]"[..], &b"[2001:db8::1]"[..], &b"[1:2:3:4:5:6:7:8]"[..], &b"[::ffff:192.0.2.1]"[..], &b"[1:2:3:4:5:6:192.0.2.1]"[..], &b"a%20b.example"[..], &b"example.com"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert!(matches!(sec(&buf), Ok(SecureStatus::Complete(_))), "{:?}", h);
        }
    }
    #[test]
    fn truncation_desync_avx_equals_scalar() {
        // Bad path byte, no space before EOF: must be Invalid on every tier, not Incomplete. Includes a SWAR-chunk case (bad byte inside an 8-byte chunk the SWAR search skips).
        for buf in [&b"GET /a\x00b"[..], &b"GET /a\x7fb"[..], &b"GET /0123456789\x00abc"[..]] { verdicts_match(buf); let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "{:?}", buf); }
        // Bad name / bad value, truncated, AVX-sized (>=64) buffers.
        let bad_name = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX\x00";
        assert!(bad_name.len() >= 64); verdicts_match(bad_name);
        let bad_value = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX: v\x00";
        assert!(bad_value.len() >= 64); verdicts_match(bad_value);
        // Completed bad header, then truncation: the bad header must not be masked by the later Incomplete.
        verdicts_match(b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\nX: y");
        // Clean truncations stay Incomplete in both paths.
        for buf in [&b"GET / HTTP/1.1\r\nHost: a.example\r\nBad"[..], &b"GET /coo"[..], &b"GET / HTTP/1.1\r\nHost: a.example\r\nX: v"[..]] { verdicts_match(buf); let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Incomplete), "{:?}", buf); }
    }
    #[test]
    fn empty_name_differential_at_all_sizes() {
        let small = b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n";
        assert!(small.len() < 64, "len {}", small.len());
        let mut mid = b"GET / HTTP/1.1\r\nHost: ".to_vec(); mid.extend_from_slice(&[b'a'; 33]); mid.extend_from_slice(b"\r\n: x\r\n\r\n");
        assert_eq!(mid.len(), 64, "len {}", mid.len());
        let big = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\n: x\r\n\r\n";
        assert!(big.len() > 64, "len {}", big.len());
        for buf in [&small[..], &mid[..], &big[..]] { verdicts_match(buf); let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "len {}", buf.len()); }
    }
    #[test]
    fn leading_empty_lines_secure_limit() {
        assert!(matches!(sec(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert!(matches!(sec(b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), Ok(SecureStatus::Complete(_))));
        assert_eq!(sec_err(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::TooManyLeadingEmptyLines);
        assert_eq!(sec_err(b"\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::TooManyLeadingEmptyLines);
        // Custom config: 4 pass, 5 fail.
        let mut out = Request::default(); let cfg = SecureConfig { max_leading_empty_lines: 4, ..Default::default() };
        assert!(matches!(parse_request_secure(b"\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_))));
        assert_eq!(parse_request_secure(b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg).unwrap_err(), SecureError::TooManyLeadingEmptyLines);
        // Syntax-only keeps unlimited skipping.
        let mut out2 = Request::default(); assert!(parse_request(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out2).is_ok()); assert_eq!(out2.count, 1);
    }
    #[test]
    fn stale_output_cleared_on_error() {
        let mut out = Request::default();
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n", &mut out).is_ok()); assert_eq!(out.count, 2);
        assert_eq!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\n\r\n", &mut out), Err(Error::Invalid));
        assert_eq!(out.count, 0); assert_eq!(out.method.len, 0); assert_eq!(out.path.len, 0); assert_eq!(out.version, 0);
        // Scalar path, same contract.
        assert!(scalar_parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out).is_ok()); assert_eq!(out.count, 1);
        assert_eq!(scalar_parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nBad\x00: v\r\n\r\n", &mut out), Err(Error::Invalid));
        assert_eq!(out.count, 0); assert_eq!(out.method.len, 0); assert_eq!(out.path.len, 0);
    }
    #[test]
    fn header_slice_checked_bounds() {
        let buf = b"GET / HTTP/1.1\r\nHost: a.example\r\nX: y\r\n\r\n";
        let mut out = Request::default(); parse_request(buf, &mut out).unwrap();
        assert_eq!(out.header_slice_checked(buf, 0), Some((b"Host".as_slice(), b"a.example".as_slice())));
        assert_eq!(out.header_slice_checked(buf, 1), Some((b"X".as_slice(), b"y".as_slice())));
        assert_eq!(out.header_slice_checked(buf, 2), None);
        // Forged span past the buffer, and off+len overflow: None, not a panic.
        let mut forged = out.clone(); forged.headers[0] = Header { name: Span { off: 1000, len: 4 }, value: Span { off: 0, len: 1 } };
        assert_eq!(forged.header_slice_checked(buf, 0), None);
        let mut forged2 = out.clone(); forged2.headers[0] = Header { name: Span { off: u32::MAX, len: 10 }, value: Span { off: 0, len: 1 } };
        assert_eq!(forged2.header_slice_checked(buf, 0), None);
        // Unchecked version is unchanged for the same buffer (compatibility).
        assert_eq!(out.header_slice(buf, 0), (b"Host".as_slice(), b"a.example".as_slice()));
    }
    #[test]
    fn header_cap_49_maps_to_too_large_in_secure() {
        let mut buf48 = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..47 { buf48.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf48.extend_from_slice(b"\r\n");
        assert!(matches!(sec(&buf48), Ok(SecureStatus::Complete(_))), "48 headers must pass");
        let mut buf49 = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..48 { buf49.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf49.extend_from_slice(b"\r\n");
        let mut out = Request::default(); assert_eq!(parse_request(&buf49, &mut out), Err(Error::Invalid), "syntax has no TooLarge");
        assert_eq!(sec_err(&buf49), SecureError::TooLarge);
        let cfg = SecureConfig { max_headers: 100, ..Default::default() };
        assert_eq!(parse_request_secure(&buf49, &mut out, &cfg).unwrap_err(), SecureError::TooLarge, "cap is the array, not the config");
    }
    #[test]
    fn bad_header_before_49th_never_maps_to_too_large() {
        // A bad header on line 3 followed by 70 headers. The
        // parser fails at line 3, before it ever reaches the
        // 49th line, so secure must say Parse(Invalid) at every
        // length, never TooLarge (the status, 400 vs 431, and
        // metrics must not change with TCP segmentation).
        let mut full = b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n".to_vec();
        for i in 0..70 { full.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); }
        full.extend_from_slice(b"\r\n");
        assert_eq!(sec_err(&full), SecureError::Parse(ParseError::Invalid), "full bad+70 must be Invalid, not TooLarge");
        assert_eq!(sec_err(&full[..38]), SecureError::Parse(ParseError::Invalid), "38-byte prefix must be the same Invalid");
        // Verdict stability over every prefix: once the failure
        // is reached it must stay Parse(Invalid); it must never
        // flip to TooLarge, and never return to Partial after
        // failing. Partial -> final is allowed; Invalid ->
        // TooLarge is not.
        let mut failed = false;
        for len in 0..=full.len() {
            let r = sec(&full[..len]);
            match r {
                Ok(SecureStatus::Partial) => assert!(!failed, "prefix {} returned Partial after Invalid", len),
                Err(SecureError::Parse(ParseError::Invalid)) => failed = true,
                Err(SecureError::TooLarge) => panic!("prefix {} mapped a bad header to TooLarge", len),
                other => panic!("prefix {} unexpected {:?}", len, other),
            }
        }
        assert!(failed, "full buffer must fail");
        // Both parser paths agree: AVX (via parse_request) and
        // scalar (direct) give Invalid, not a cap signal, on
        // the full buffer, because line 3 fails first.
        let mut out = Request::default(); assert_eq!(parse_request(&full, &mut out), Err(Error::Invalid));
        assert_eq!(scalar_parse_request(&full, &mut out), Err(Error::Invalid));
    }
    #[test]
    fn cap_signal_comes_from_parser_not_recount() {
        // 49 valid headers: syntax Invalid (mapped from the
        // internal cap signal), secure TooLarge, on both paths.
        let mut buf49 = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..48 { buf49.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf49.extend_from_slice(b"\r\n");
        let mut out = Request::default(); assert_eq!(parse_request(&buf49, &mut out), Err(Error::Invalid));
        assert_eq!(scalar_parse_request(&buf49, &mut out), Err(Error::TooManyHeaders), "internal signal must survive scalar path");
        assert_eq!(sec_err(&buf49), SecureError::TooLarge);
        // A 49th line that is itself truncated still hits the
        // cap at line start: Partial -> TooLarge is allowed
        // (the cap is reached when the line starts, not when
        // it completes); what is forbidden is Invalid ->
        // TooLarge, which the test above covers.
        let mut trunc49 = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..47 { trunc49.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } trunc49.extend_from_slice(b"X47: v");
        assert_eq!(sec_err(&trunc49), SecureError::TooLarge);
        // 48 valid headers still Complete in secure.
        let mut buf48 = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..47 { buf48.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf48.extend_from_slice(b"\r\n");
        assert!(matches!(sec(&buf48), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn cap_49th_malformed_first_byte_is_invalid_on_all_tiers() {
        // A 49th line whose first byte is a space (obs-fold),
        // TAB, or control is Invalid on every tier (secure
        // Parse(Invalid)), not TooManyHeaders. A valid 49th
        // line still gives TooManyHeaders/TooLarge (covered
        // by cap_signal_comes_from_parser_not_recount).
        for first in [b" Fold: v\r\n".as_slice(), b"\tFold: v\r\n".as_slice(), b"\x00bad: v\r\n".as_slice()] {
            let mut tail = first.to_vec(); tail.extend_from_slice(b"\r\n");
            let buf = test_support::req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, &tail);
            assert_eq!(test_support::assert_all_req_tiers(&buf, true).0, Err(Error::Invalid), "all tiers raw on {:?}", first);
            assert_eq!(sec_err(&buf), SecureError::Parse(ParseError::Invalid), "secure on {:?}", first);
        }
    }
    #[test]
    fn swar_matches_tight_on_chunk_boundaries() {
        // SWAR processes 8 bytes per chunk, so the cases that
        // can diverge are exactly at chunk boundaries: a colon
        // or a bad byte at lane 0 or 7, a name/value whose
        // length is 7, 8, 9, 15, 16, 17, and a bad byte in the
        // chunk after the colon (value area, must not affect
        // the name verdict). Compare AVX (parse_request) vs
        // SWAR (scalar_parse_request) on all of them, plus
        // every single-byte mutation of a base request with
        // the bad-byte alphabet.
        for nlen in 1..=20usize {
            for vlen in [0usize, 1, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33] {
                let mut buf = b"GET / HTTP/1.1\r\n".to_vec();
                buf.extend_from_slice(&vec![b'X'; nlen]); buf.extend_from_slice(b": ");
                buf.extend_from_slice(&vec![b'v'; vlen]); buf.extend_from_slice(b"\r\n\r\n");
                verdicts_match(&buf);
            }
        }
        let base = b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n".to_vec();
        for bad in [0u8, 9, 10, 13, 31, 32, 127, 128] {
            for i in 0..base.len() {
                let mut m = base.clone(); m[i] = bad; verdicts_match(&m);
            }
        }
        // Bad byte in the SWAR chunk after the colon (value
        // area) must be a value verdict, not a name verdict,
        // and a bad byte after the value EOL must not be
        // scanned as part of this header at all.
        verdicts_match(b"GET / HTTP/1.1\r\nHost: a\r\nX1234567: v\x00\r\n\r\n");
        verdicts_match(b"GET / HTTP/1.1\r\nHost: a\r\nX12345678: v\r\nBad Name: x\r\n\r\n");
    }
    #[test]
    fn swar_tab_in_interior_chunk_matches_tight_full_output() {
        // TAB in a value chunk with no CR/LF (TAB is allowed
        // in values): the SWAR scan must not return Eol at the
        // chunk end. This test compares FULL outputs, not just
        // verdicts (a verdict-only test passes when both paths
        // return Ok with different counts and spans). Cases:
        // TAB in the first chunk, TAB in a later u64 chunk,
        // TAB after 128 bytes (u128 loop), TAB in the tail,
        // and a TAB-only value chunk.
        let cases: Vec<Vec<u8>> = vec![
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567\t89\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567890123456\t7890\r\n\r\n".to_vec(),
            { let mut v = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec(); v.extend_from_slice(&[b'a'; 130]); v.extend_from_slice(b"\tb\r\n\r\n"); v },
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1234567890123\t\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: \t\r\n\r\n".to_vec(),
        ];
        for buf in &cases {
            let mut a = Request::default(); let ra = parse_request(buf, &mut a);
            let mut b = Request::default(); let rb = scalar_parse_request(buf, &mut b);
            assert_eq!(ra, rb, "verdict differs on {:?}", buf);
            assert_eq!(a.count, b.count, "count differs on {:?}", buf);
            assert_eq!(a.method, b.method); assert_eq!(a.path, b.path); assert_eq!(a.version, b.version);
            for i in 0..a.count { assert_eq!(a.headers[i], b.headers[i], "header {} differs on {:?}", i, buf); }
            // The value must be the full value, not truncated
            // at the TAB chunk: for interior TABs (a TAB
            // followed by a non-OWS byte), the stored span
            // must still contain the TAB. Trailing TABs are
            // legitimately trimmed by design (both paths do
            // it), so they are parity-checked above only.
            if ra.is_ok() {
                let raw = &buf[b.headers[b.count - 1].value.off as usize..];
                let raw_end = raw.iter().position(|&c| c == b'\r').unwrap_or(raw.len());
                let raw_val = &raw[..raw_end];
                let has_interior_tab = raw_val.windows(2).any(|w| w[0] == b'\t' && w[1] != b' ' && w[1] != b'\t') || (raw_val.len() > 1 && raw_val[0] == b'\t');
                if has_interior_tab { let v = &buf[b.headers[b.count - 1].value.off as usize..(b.headers[b.count - 1].value.off + b.headers[b.count - 1].value.len) as usize]; assert!(v.contains(&b'\t'), "value lost its interior TAB on {:?}", buf); }
            }
        }
    }
    #[test]
    fn all_tiers_agree_on_same_corpus() {
        let corpus: &[&[u8]] = &[
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCookie: name=wookie\r\n\r\n",
            b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: v\x00\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX-no-colon\r\n\r\n",
            b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: v",
            b"GET / HTTP/1.1\r\nHost: a\r\n",
            b"GET /coo",
        ];
        for buf in corpus { let _ = test_support::assert_all_req_tiers(buf, false); }
        let buf49 = test_support::req_with_headers(b"GET / HTTP/1.1\r\nHost: a\r\n", 48, b"\r\n");
        assert_eq!(test_support::assert_all_req_tiers(&buf49, true).0, Err(Error::TooManyHeaders));
    }
    #[test]
    fn tchar_range_matches_table_all_bytes() { for b in 0..=255u8 { assert_eq!(crate::is_tchar_range(b), crate::TOKEN_MAP[b as usize], "byte {b}"); } }
    #[test]
    fn single_byte_names_agree_on_all_tiers() {
        for b in 0..=255u8 {
            let mut buf = b"GET / HTTP/1.1\r\n".to_vec();
            buf.push(b);
            buf.extend_from_slice(&test_support::padded(b": v", 60, b'a', b"\r\n\r\n"));
            let (r, out) = test_support::assert_all_req_tiers(&buf, false);
            if b == b'\n' { assert!(r.is_ok() && out.count == 0); } else { assert_eq!(r.is_ok(), crate::is_tchar_range(b), "byte {b}"); }
        }
    }
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn neon_tier_agrees_with_swar() {
        // Runs only on aarch64: NEON vs SWAR on a
        // small corpus. On x86 this test is compiled out;
        // NEON status on x86 is compile-verified only (see
        // SECURITY.md), never claimed as run-verified.
        let corpus: Vec<Vec<u8>> = vec![
            b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n".to_vec(),
            b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: v\x00\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nX: v".to_vec(),
        ];
        for buf in &corpus {
            let mut a = Request::default(); let ra = scalar_parse_request(buf, &mut a);
            let mut b = Request::default(); let rb = unsafe { crate::simd::swar::parse_request_neon(buf, &mut b) };
            assert_eq!(ra, rb, "NEON vs SWAR on {:?}", buf);
            if ra.is_ok() { assert_eq!(a.count, b.count); for i in 0..a.count { assert_eq!(a.headers[i], b.headers[i]); } }
        }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn path_bench_env_gated() {
        // Forcing dispatch for bench: bench bins cannot call
        // pub(crate) tier functions, so this test is the
        // forcing mechanism. It does nothing unless
        // MARB_PATH_BENCH is set, so `cargo test` stays
        // quick by default. Run with:
        // MARB_PATH_BENCH=1 cargo test --release --lib
        // path_bench_env_gated -- --nocapture
        if std::env::var("MARB_PATH_BENCH").is_err() { return; }
        use std::time::Instant;
        fn exact_req(total: usize, nheaders: usize) -> Vec<u8> {
            let mut v = b"GET /cookies HTTP/1.1\r\nHost: a.example\r\n".to_vec();
            for i in 0..nheaders.saturating_sub(1) { v.extend_from_slice(format!("X-H{:02}: v\r\n", i).as_bytes()); }
            let overhead = 8 + 2 + 2;
            let pad = total.saturating_sub(v.len() + overhead);
            v.extend_from_slice(b"X-Last: ");
            v.extend_from_slice(&vec![b'a'; pad]);
            v.extend_from_slice(b"\r\n\r\n");
            assert_eq!(v.len(), total);
            v
        }
        let buf430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
        let r684 = exact_req(684, 16);
        let r3976 = exact_req(3976, 10);
        for (name, buf, iters) in [("430", buf430, 1_000_000usize), ("684", &r684[..], 1_000_000), ("3976", &r3976[..], 200_000)] {
            let mut tiers: Vec<(&str, u8)> = vec![("dispatched", 0), ("swar", 1)];
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if has_avx2() { tiers.push(("avx2", 2)); }
                if has_sse42() { tiers.push(("sse42", 3)); }
            }
            for (tname, t) in tiers {
                let mut out = Request::default();
                for _ in 0..10_000 {
                    let _ = match t { 0 => parse_request(buf, &mut out), 1 => scalar_parse_request(buf, &mut out), 2 => unsafe { crate::simd::x86::parse_request_avx2(buf, &mut out) }, 3 => unsafe { crate::simd::x86::parse_request_sse42(buf, &mut out) }, _ => unreachable!() };
                }
                let mut sum = 0usize; let s = Instant::now();
                for _ in 0..iters {
                    let n = match t { 0 => parse_request(buf, &mut out), 1 => scalar_parse_request(buf, &mut out), 2 => unsafe { crate::simd::x86::parse_request_avx2(buf, &mut out) }, 3 => unsafe { crate::simd::x86::parse_request_sse42(buf, &mut out) }, _ => unreachable!() };
                    sum += match n { Ok(n) => n + out.count, _ => 0 };
                }
                eprintln!("PATHBENCH {} {} {:.1}ns sum={}", name, tname, s.elapsed().as_secs_f64() / iters as f64 * 1e9, sum);
            }
        }
    }
    #[test]
    fn secure_framing_cases_through_secure_api() {
        // Framing cases asserted directly through Secure.
        // Non-tchar names fail at syntax parse, so the secure
        // API returns a parse error for those rows.
        let cfg = SecureConfig::default();
        let cases: &[(&[u8], Option<SecureError>)] = &[
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", Some(SecureError::DuplicateContentLength)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", Some(SecureError::DuplicateTransferEncoding)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", Some(SecureError::ContentLengthAndTransferEncoding)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", Some(SecureError::DuplicateHost)),
            (b"GET / HTTP/1.1\r\nX: y\r\n\r\n", Some(SecureError::MissingHost)),
            (b"GET / HTTP/1.1\r\nHost: evil.com@legit.com\r\n\r\n", Some(SecureError::MalformedHost)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n", Some(SecureError::MalformedContentLength)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", Some(SecureError::MalformedTransferEncoding)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX_Forwarded_For: 1.2.3.4\r\n\r\n", Some(SecureError::UnderscoreInHeaderName)),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length;foo: 5\r\n\r\n", Some(SecureError::Parse(ParseError::Invalid))),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding(x): chunked\r\n\r\n", Some(SecureError::Parse(ParseError::Invalid))),
            (b"GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n", Some(SecureError::HostAuthorityMismatch)),
            (b"CONNECT internal-vault.corp:443 HTTP/1.1\r\nHost: public-allowed.com:443\r\n\r\n", Some(SecureError::HostAuthorityMismatch)),
        ];
        for (buf, expected) in cases {
            let mut out = Request::default();
            match (parse_request_secure(buf, &mut out, &cfg), expected) {
                (Ok(SecureStatus::Complete(o)), None) => { assert_eq!(o.content_length, Some(5)); assert!(!o.is_chunked); assert!(o.host.is_some()); }
                (Err(e), Some(want)) => assert_eq!(e, *want, "{:?}", buf),
                (r, want) => panic!("unexpected Secure result for {:?}: {:?} vs {:?}", buf, r, want),
            }
        }
    }
    #[test]
    fn secure_out_reset_on_error() {
        // parse_request_secure resets out on any Err, so both
        // cases read count == 0.
        let cfg = SecureConfig::default();
        let mut out = Request::default();
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_)))); assert_eq!(out.count, 2);
        assert_eq!(parse_request_secure(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg).unwrap_err(), SecureError::TooManyLeadingEmptyLines);
        assert_eq!(out.count, 0); assert_eq!(out.method.len, 0); assert_eq!(out.path.len, 0);
        assert!(matches!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n", &mut out, &cfg), Ok(SecureStatus::Complete(_)))); assert_eq!(out.count, 2);
        assert_eq!(parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", &mut out, &cfg).unwrap_err(), SecureError::DuplicateContentLength);
        assert_eq!(out.count, 0); assert_eq!(out.method.len, 0);
    }
    #[test]
    fn truncated_high_byte_path_is_invalid() {
        // Normal is ASCII-only: a high byte is invalid
        // wherever it appears, truncated or complete, because
        // no continuation byte can make it valid. Only a clean
        // ASCII prefix is Incomplete.
        for buf in [&b"GET /caf\xc3"[..], &b"GET /\xe2\x82"[..]] { verdicts_match(buf); let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "{:?}", buf); }
        let mut out = Request::default(); assert_eq!(parse_request(b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n", &mut out), Err(Error::Invalid), "complete path, c3 followed by space, is invalid");
        assert_eq!(sec_err(b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n"), SecureError::Parse(ParseError::Invalid));
    }
    #[test]
    fn header_cap_with_leading_lines() {
        // 49th-line counter must skip leading empty lines
        // first, or it miscounts by one when they are present.
        let mut buf49 = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..48 { buf49.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf49.extend_from_slice(b"\r\n");
        assert_eq!(sec_err(&buf49), SecureError::TooLarge);
        let mut buf48 = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..47 { buf48.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } buf48.extend_from_slice(b"\r\n");
        assert!(matches!(sec(&buf48), Ok(SecureStatus::Complete(_))));
    }
    #[test]
    fn ipv6_triple_colon_rejected() {
        // A ':' right after "::" is a triple colon, rejected
        // by the previous-token guard. Note the edge:
        // "[1::2:3:4:5:6:7:8]" has 8 explicit groups, so
        // "::" would stand for 0 groups and is INVALID
        // (RFC 4291: "::" replaces one or more groups);
        // "[1::2:3:4:5:6:7]" (7 explicit) is valid.
        for h in [&b"[:::1]"[..], &b"[1:::2]"[..], &b"[1:2:::3]"[..], &b"[:::192.0.2.1]"[..], &b"[1:::192.0.2.1]"[..], &b"[:::ffff:1.2.3.4]"[..], &b"[1:::]"[..], &b"[:::]"[..], &b"[1::2:3:4:5:6:7:8]"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(sec_err(&buf), SecureError::MalformedHost, "{:?}", h);
        }
        for h in [&b"[1::2:3:4:5:6:7]"[..], &b"[::1:2:3:4:5:6:7]"[..], &b"[1::2]"[..], &b"[::1]"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert!(matches!(sec(&buf), Ok(SecureStatus::Complete(_))), "{:?}", h);
        }
    }
    #[test]
    fn ipv6_stray_colon_rejected() {
        // A stray single ':' beside "::" is rejected,
        // while valid forms pass
        // (including IPv4 directly after "::", the case a
        // naive strip-last-colon rewrite would break).
        for h in [&b"[::1:]"[..], &b"[1::2:]"[..], &b"[:1::]"[..], &b"[1:2:3:4:5:6:7:]"[..], &b"[1:2:3:4:5:6:7]"[..], &b"[1::2::3]"[..], &b"[1:2:3:4:5:6:7:8:9]"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(sec_err(&buf), SecureError::MalformedHost, "{:?}", h);
        }
        for h in [&b"[::]"[..], &b"[::1]"[..], &b"[1::]"[..], &b"[1:2:3:4:5:6:7::]"[..], &b"[1:2:3:4:5:6:7:8]"[..], &b"[::ffff:192.0.2.1]"[..], &b"[1::192.0.2.1]"[..], &b"[1:2:3:4:5:6:192.0.2.1]"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec(); buf.extend_from_slice(h); buf.extend_from_slice(b"\r\n\r\n");
            assert!(matches!(sec(&buf), Ok(SecureStatus::Complete(_))), "{:?}", h);
        }
    }
    #[test]
    fn high_byte_and_separator_names_rejected_by_normal_and_secure() {
        // Normal is tchar now: high-byte names and separator
        // names fail at syntax parse, so the secure API
        // returns a parse error for both.
        for buf in [&b"GET / HTTP/1.1\r\nHost: a\r\nX\x80: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\r\nX;foo: v\r\n\r\n"[..]] {
            let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "{:?}", buf);
            assert_eq!(sec_err(buf), SecureError::Parse(ParseError::Invalid), "{:?}", buf);
        }
    }
    #[test]
    fn path_ascii_only() {
        // Normal is ASCII-only, deliberately split from
        // strict: strict keeps its URI map plus valid UTF-8;
        // Normal follows RFC 9112 §3.2 /
        // RFC 3986 pchar. A high byte is Invalid in Normal
        // whether the sequence is valid UTF-8 or not, and
        // Secure reports it at syntax, before its own target
        // check.
        for buf in [&b"GET /\xff HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\x80b HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /\xc3 HTTP/1.1\r\nHost: a\r\n\r\n"[..]] { verdicts_match(buf); let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "{:?}", buf); assert_eq!(sec_err(buf), SecureError::Parse(ParseError::Invalid), "{:?}", buf); }
        let ok = b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n";
        verdicts_match(ok);
        let mut out = Request::default(); assert_eq!(parse_request(ok, &mut out), Err(Error::Invalid));
        assert_eq!(sec_err(ok), SecureError::Parse(ParseError::Invalid));
    }
    #[test]
    fn normal_mode_checklist() {
        // NORMAL = span::parse_request, syntax-only full parse
        // at the strict level. Each row must hold in Normal.
        // The known-method whitelist is secure-only now, so
        // token methods parse in Normal and fail in Secure.
        for buf in [&b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"CONNXXX / HTTP/1.1\r\nHost: a\r\n\r\n"[..]] { let mut out = Request::default(); assert!(parse_request(buf, &mut out).is_ok(), "token method {:?}", buf); assert_eq!(sec_err(buf), SecureError::UnknownMethod, "method {:?}", buf); }
        for buf in [&b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\x7fb HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\r\nX: HTTP/1.1\r\n\r\n"[..]] { let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "path {:?}", buf); }
        for buf in [&b"GET / HTTP/1.1\r\nHo st: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHo\x00st: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHo\x7fst: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHo;st: v\r\n\r\n"[..]] { let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "name {:?}", buf); }
        for buf in [&b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\x7fb\r\n\r\n"[..]] { let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "value {:?}", buf); }
        // TAB in a value is allowed (strict and Normal agree); a control other than TAB is not.
        let mut out = Request::default(); assert!(parse_request(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n", &mut out).is_ok());
        for buf in [&b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\r\n\tFold: v\r\n\r\n"[..]] { let mut out = Request::default(); assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "obs-fold {:?}", buf); }
        let mut out = Request::default(); assert_eq!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n", &mut out), Err(Error::Invalid), "empty name");
        // AVX == scalar verdicts across the whole checklist, including truncations.
        for buf in [&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"DELEXY / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHo st: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\r\n Fold: v\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n"[..], &b"GET /a\x00b"[..], &b"GET / HTTP/1.1\r\nHost: a.example\r\nBad"[..]] { verdicts_match(buf); }
        // Normal does NOT do framing: duplicate CL parses fine
        // here (Secure rejects it). If Normal started rejecting
        // framing, it would be Secure, and slow like Secure.
        let mut out = Request::default(); assert!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", &mut out).is_ok());
    }
}

#[cfg(test)]
mod span_generic_cap_tests {
    use super::*;
    fn req_with(k: usize) -> Vec<u8> { let mut b = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); for i in 0..k.saturating_sub(1) { b.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } b.extend_from_slice(b"\r\n"); b }
    #[test]
    fn generic_128_parses_100() { let mut out = RequestN::<128>::default(); let buf = req_with(100); assert_eq!(parse_request(&buf, &mut out).unwrap(), buf.len()); assert_eq!(out.count, 100); assert_eq!(out.headers_slice().len(), 100); assert_eq!(out.header_slice(&buf, 99), (b"X98".as_slice(), b"v".as_slice())); }
    #[test]
    fn generic_128_rejects_129_normal() { let mut out = RequestN::<128>::default(); assert_eq!(parse_request(&req_with(129), &mut out), Err(Error::Invalid)); }
    #[test]
    fn generic_256_parses_200() { let mut out = RequestN::<256>::default(); let buf = req_with(200); parse_request(&buf, &mut out).unwrap(); assert_eq!(out.count, 200); }
    #[test]
    fn generic_0_empty_ok_one_rejected() { let mut out = RequestN::<0>::default(); let empty = b"GET / HTTP/1.1\r\n\r\n"; parse_request(empty, &mut out).unwrap(); assert_eq!(out.count, 0); let mut out2 = RequestN::<0>::default(); assert_eq!(parse_request(&req_with(1), &mut out2), Err(Error::Invalid)); }
    #[test]
    fn default_still_48_normal() { let mut out = Request::default(); parse_request(&req_with(48), &mut out).unwrap(); assert_eq!(out.count, 48); let mut out2 = Request::default(); assert_eq!(parse_request(&req_with(49), &mut out2), Err(Error::Invalid)); }
    #[test]
    fn secure_default_scales_with_n() { let mut out = RequestN::<128>::default(); let s = parse_request_secure_default(&req_with(100), &mut out).unwrap(); assert!(matches!(s, SecureStatus::Complete(ref o) if o.header_count == 100)); }
    #[test]
    fn secure_default_128_rejects_129() { let mut out = RequestN::<128>::default(); assert_eq!(parse_request_secure_default(&req_with(129), &mut out).unwrap_err(), SecureError::TooLarge); }
    #[test]
    fn secure_explicit_config_lower_wins() { let mut out = RequestN::<128>::default(); let cfg = SecureConfig { max_headers: 48, ..Default::default() }; assert_eq!(parse_request_secure(&req_with(100), &mut out, &cfg).unwrap_err(), SecureError::TooLarge); }
    #[test]
    fn secure_explicit_config_above_capacity_clamps() { let mut out = RequestN::<128>::default(); let cfg = SecureConfig { max_headers: 200, ..Default::default() }; assert_eq!(parse_request_secure(&req_with(129), &mut out, &cfg).unwrap_err(), SecureError::TooLarge); }
}

#[cfg(test)]
mod span_boundary_tests {
    use super::*;
    #[test]
    fn prefixes_are_incomplete_not_invalid() {
        let full = b"GET /some/path?x=1 HTTP/1.1\r\nHost: example.com\r\nX-Custom: some-value-here\r\nAccept: */*\r\n\r\n".to_vec();
        for l in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129] {
            if l >= full.len() { continue; }
            let p = &full[..l];
            let mut out = Request::default();
            assert_eq!(parse_request(p, &mut out), Err(Error::Incomplete), "normal prefix {l}");
            let mut s = Request::default();
            assert!(matches!(parse_request_secure_default(p, &mut s), Ok(SecureStatus::Partial)), "secure prefix {l}");
            let mut w = Request::default();
            assert_eq!(scalar_parse_request(p, &mut w), Err(Error::Incomplete), "scalar prefix {l}");
        }
        let mut out = Request::default();
        assert_eq!(parse_request(&full, &mut out).unwrap(), full.len());
        assert_eq!(out.count, 3);
        let mut s = Request::default();
        assert!(matches!(parse_request_secure_default(&full, &mut s), Ok(SecureStatus::Complete(ref o)) if o.header_count == 3));
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use super::test_support::lcg;
    fn scratch(buf: &[u8]) -> (Result<usize, Error>, Request) { let mut out = Request::default(); let r = parse_request(buf, &mut out); (r, out) }
    fn same_request(a: &Request, b: &Request) { assert_eq!(a.method, b.method); assert_eq!(a.path, b.path); assert_eq!(a.version, b.version); assert_eq!(a.count, b.count); for i in 0..a.count { assert_eq!(a.headers[i], b.headers[i], "header {}", i); } }
    fn feed_all(buf: &[u8], step: usize) -> (Result<usize, Error>, Request, ParseCursor) {
        let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut r: Result<usize, Error> = Err(Error::Incomplete); let mut n = 0usize;
        while n < buf.len() { n = (n + step).min(buf.len()); r = parse_request_resume(&buf[..n], &mut out, &mut cur); if n < buf.len() { assert_eq!(r, Err(Error::Incomplete), "prefix {} of {}", n, buf.len()); } }
        (r, out, cur)
    }
    fn hdr40() -> Vec<u8> { let mut b = b"GET /index HTTP/1.1\r\nHost: example.com\r\n".to_vec(); for _ in 0..38 { b.extend_from_slice(b"X-H: v\r\n"); } b.extend_from_slice(b"Cookie: a=b\r\n\r\n"); b }
    fn big_like() -> Vec<u8> { let mut b = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n".to_vec(); b.extend_from_slice(b"X-Long: "); b.extend_from_slice(&[b'a'; 1500]); b.extend_from_slice(b"\r\nX-Long2: "); b.extend_from_slice(&[b'b'; 1200]); b.extend_from_slice(b"\r\n\r\n"); b }
    #[test]
    fn resume_byte_by_byte_matches_scratch() {
        let cases: Vec<Vec<u8>> = vec![b"GET /a HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n".to_vec(), hdr40(), big_like()];
        for full in cases {
            let (r, out, cur) = feed_all(&full, 1);
            let (sr, sout) = scratch(&full);
            assert_eq!(r, sr, "final result for {} bytes", full.len());
            assert_eq!(r.unwrap(), full.len());
            same_request(&out, &sout);
            assert_eq!(cur, ParseCursor::default());
        }
    }
    #[test]
    fn resume_random_chunks_match_scratch() {
        for (full, seed) in [(hdr40(), 0x1234u64), (big_like(), 0xabcdefu64)] {
            let mut st = seed; let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize; let mut r: Result<usize, Error> = Err(Error::Incomplete);
            while n < full.len() { let step = 1 + (lcg(&mut st) % 317) as usize; n = (n + step).min(full.len()); r = parse_request_resume(&full[..n], &mut out, &mut cur); if n < full.len() { assert_eq!(r, Err(Error::Incomplete)); } }
            let (sr, sout) = scratch(&full);
            assert_eq!(r, sr); same_request(&out, &sout); assert_eq!(cur, ParseCursor::default());
        }
    }
    #[test]
    fn resume_long_value_line_checkpoints() {
        // One header line with a 40 KB value, trickled byte by
        // byte: the cursor must sit in the value phase with
        // the frontier at the fed prefix, so the value is
        // scanned once across all calls, not once per call.
        let mut full = b"GET /a HTTP/1.1\r\nHost: a\r\nX-Big: ".to_vec();
        full.extend_from_slice(&[b'v'; 40_000]);
        full.extend_from_slice(b"\r\n\r\n");
        let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize;
        while n < full.len() {
            n += 1;
            let r = parse_request_resume(&full[..n], &mut out, &mut cur);
            if n < full.len() { assert_eq!(r, Err(Error::Incomplete)); }
            if n == 20_000 { assert_eq!(cur.phase, 2); assert!(cur.scan as usize >= n - 16, "frontier {} at {}", cur.scan, n); }
        }
        let (sr, sout) = scratch(&full);
        assert_eq!(r_final(&full), sr);
        same_request(&out, &sout);
    }
    fn r_final(full: &[u8]) -> Result<usize, Error> { let mut o = Request::default(); parse_request_resume(full, &mut o, &mut ParseCursor::default()) }
    #[test]
    fn resume_long_name_and_path_checkpoint() {
        // A 5 KB header name trickled: name phase frontier.
        let mut full = b"GET /a HTTP/1.1\r\nHost: a\r\n".to_vec();
        full.extend_from_slice(&[b'N'; 5_000]);
        full.extend_from_slice(b": v\r\n\r\n");
        let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize;
        while n < full.len() {
            n += 1;
            let r = parse_request_resume(&full[..n], &mut out, &mut cur);
            if n < full.len() { assert_eq!(r, Err(Error::Incomplete)); }
            if n == 2_600 { assert_eq!(cur.phase, 1); assert!(cur.scan as usize >= n - 16, "frontier {} at {}", cur.scan, n); }
        }
        same_request(&out, &scratch(&full).1);
        // A 20 KB path trickled: request-line path phase.
        let mut full = b"GET /".to_vec();
        full.extend_from_slice(&[b'p'; 20_000]);
        full.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize;
        while n < full.len() {
            n += 1;
            let r = parse_request_resume(&full[..n], &mut out, &mut cur);
            if n < full.len() { assert_eq!(r, Err(Error::Incomplete)); }
            if n == 10_000 { assert_eq!(cur.phase, 3); assert!(cur.scan as usize >= n - 16, "frontier {} at {}", cur.scan, n); }
        }
        same_request(&out, &scratch(&full).1);
    }
    #[test]
    fn resume_cap_case_matches_scratch() {
        let mut full = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        for _ in 0..48 { full.extend_from_slice(b"X: v\r\n"); }
        full.extend_from_slice(b"\r\n");
        let (sr, _) = scratch(&full);
        assert_eq!(sr, Err(Error::Invalid));
        let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize;
        loop {
            n = (n + 13).min(full.len());
            let r = parse_request_resume(&full[..n], &mut out, &mut cur);
            match r {
                Err(Error::Incomplete) => { assert!(n < full.len()); }
                Err(Error::Invalid) => { assert_eq!(out.count, 0); assert_eq!(cur, ParseCursor::default()); break; }
                _ => panic!("cap case gave {:?}", r),
            }
            if n >= full.len() { panic!("cap case never failed"); }
        }
    }
    #[test]
    fn resume_invalid_resets_state() {
        let prefix = b"GET /a HTTP/1.1\r\nHost: a\r\n";
        let mut out = Request::default(); let mut cur = ParseCursor::default();
        assert_eq!(parse_request_resume(prefix, &mut out, &mut cur), Err(Error::Incomplete));
        assert_eq!(out.count, 1);
        assert_ne!(cur, ParseCursor::default());
        let bad = b"GET /a HTTP/1.1\r\nHost: a\r\nBad Header: v\r\n\r\n";
        assert_eq!(parse_request_resume(bad, &mut out, &mut cur), Err(Error::Invalid));
        assert_eq!(out.count, 0);
        assert_eq!(cur, ParseCursor::default());
        assert_eq!(out.method, Span::default());
        let good = b"GET /b HTTP/1.1\r\nHost: b\r\n\r\n";
        let mut cur2 = ParseCursor::default();
        assert_eq!(parse_request_resume(good, &mut out, &mut cur2).unwrap(), good.len());
        assert_eq!(out.count, 1);
    }
    #[test]
    fn resume_after_success_is_fresh() {
        let full = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut out = Request::default(); let mut cur = ParseCursor::default();
        assert_eq!(parse_request_resume(full, &mut out, &mut cur).unwrap(), full.len());
        assert_eq!(cur, ParseCursor::default());
        assert_eq!(parse_request_resume(full, &mut out, &mut cur).unwrap(), full.len());
        assert_eq!(out.count, 1);
    }
    #[test]
    fn secure_resume_matches_single_shot() {
        fn sec_single(buf: &[u8]) -> Result<SecureStatus, SecureError> { let mut out = Request::default(); parse_request_secure(buf, &mut out, &SecureConfig::default()) }
        let cases: Vec<Vec<u8>> = vec![b"GET /index HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(), b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\n".to_vec(), hdr40()];
        for full in cases {
            let mut out = Request::default(); let mut cur = ParseCursor::default(); let mut n = 0usize; let mut r: Result<SecureStatus, SecureError> = Ok(SecureStatus::Partial);
            while n < full.len() { n = (n + 64).min(full.len()); r = parse_request_secure_resume(&full[..n], &mut out, &mut cur, &SecureConfig::default()); if n < full.len() { assert_eq!(r, Ok(SecureStatus::Partial), "prefix {}", n); } }
            assert_eq!(r, sec_single(&full));
            assert_eq!(cur, ParseCursor::default());
        }
    }
    #[test]
    fn secure_resume_toolarge_matches_single_shot() {
        let full = b"GET /index HTTP/1.1\r\nHost: example.com\r\nX: y\r\n\r\n";
        let cfg = SecureConfig { max_head: 32, ..Default::default() };
        let single = { let mut o = Request::default(); parse_request_secure(full, &mut o, &cfg).unwrap_err() };
        assert_eq!(single, SecureError::TooLarge);
        let mut out = Request::default(); let mut cur = ParseCursor::default();
        let r = parse_request_secure_resume(full, &mut out, &mut cur, &cfg);
        assert_eq!(r.unwrap_err(), single);
        assert_eq!(out.count, 0);
        assert_eq!(cur, ParseCursor::default());
    }
}

#[cfg(test)]
mod truncated_input_tests {
    use super::*;
    #[test]
    fn truncated_partial_names_agree() {
        let pad = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        for (tail, want) in [(b"X(".as_slice(), Err(Error::Invalid)), (b"X\xff".as_slice(), Err(Error::Invalid)), (b"X;Y".as_slice(), Err(Error::Invalid)), (b"X@Y".as_slice(), Err(Error::Invalid)), (b"X{Y".as_slice(), Err(Error::Invalid)), (b"X".as_slice(), Err(Error::Incomplete)), (b"X: v\x01".as_slice(), Err(Error::Invalid)), (b"X: v".as_slice(), Err(Error::Incomplete))] {
            let mut buf = pad.to_vec(); buf.extend_from_slice(tail);
            let (r, out) = test_support::assert_all_req_tiers(&buf, false);
            assert_eq!((r, out.count), (want, 0), "tail {:?}", tail);
        }
    }
    #[test]
    fn all_truncations_agree() {
        let full = test_support::padded(b"GET / HTTP/1.1\r\nHost: ", 40, b'a', b"\r\nX(Y: v\r\nZ: w\x01\r\n\r\n");
        for len in 0..=full.len() { let _ = test_support::assert_all_req_tiers(&full[..len], false); }
        let mut out = Request::default();
        assert_eq!(parse_request(&full, &mut out), Err(Error::Invalid));
    }
    #[test]
    fn oversize_buffer_head_parses() {
        // The cap bounds the HEAD, not the buffer: a big
        // buffer with a small head parses, on every tier.
        let mut big = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        big.resize(2_000_000, b'a');
        let mut out = Request::default();
        assert_eq!(parse_request(&big, &mut out), Ok(27));
        assert_eq!(out.count, 1);
        let mut noblank = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        noblank.resize(2_000_000, b'a');
        let mut out = Request::default();
        assert_eq!(parse_request(&noblank, &mut out), Err(Error::Invalid));
        let mut exact = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        exact.resize(crate::simd::MAX_TOTAL, b'a');
        let mut out = Request::default();
        assert_eq!(parse_request(&exact, &mut out), Ok(27));
    }
}

#[cfg(test)]
mod byte_pair_parity_tests {
    use super::*;
    fn agree(buf: &[u8]) -> bool { let _ = test_support::assert_all_req_tiers(buf, false); true }
    fn agree_span(buf: &[u8]) -> bool {
        let (mut a, mut b) = (Request::default(), Request::default());
        let (ra, rb) = (test_support::norm_err(scalar_parse_request(buf, &mut a)), parse_request(buf, &mut b));
        ra == rb && (ra.is_err() || (a.count == b.count && a.headers_slice() == b.headers_slice()))
    }
    // Every (x, y) byte pair at every chunk offset in a header
    // value. SWAR masks are per-lane, so a two-byte interaction
    // (borrow between lanes) is the smallest unit that can make
    // tiers diverge; pairs are the exhaustive unit for it.
    #[test]
    fn all_byte_pairs_agree_in_value() {
        let pre = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nX-Test: ";
        let post = b"\r\n\r\n";
        let mut div = 0u32; let mut samples: Vec<(u8, u8, usize)> = Vec::new();
        for off in 0..8usize { for x in 0..=255u8 { for y in 0..=255u8 {
            let mut val = vec![b'a'; 24]; val[off] = x; val[off + 1] = y;
            let mut buf = pre.to_vec(); buf.extend_from_slice(&val); buf.extend_from_slice(post);
            if !agree_span(&buf) { div += 1; if samples.len() < 8 { samples.push((x, y, off)); } }
        } } }
        assert_eq!(div, 0, "value pair divergences, first samples: {:?}", samples);
    }
    #[test]
    fn all_byte_pairs_agree_in_name() {
        let pre = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n";
        let post = b": v\r\n\r\n";
        let mut div = 0u32; let mut samples: Vec<(u8, u8, usize)> = Vec::new();
        for off in 0..8usize { for x in 0..=255u8 { for y in 0..=255u8 {
            let mut nm = vec![b'a'; 16]; nm[off] = x; nm[off + 1] = y;
            let mut buf = pre.to_vec(); buf.extend_from_slice(&nm); buf.extend_from_slice(post);
            if !agree_span(&buf) { div += 1; if samples.len() < 8 { samples.push((x, y, off)); } }
        } } }
        assert_eq!(div, 0, "name pair divergences, first samples: {:?}", samples);
    }
    #[test]
    fn all_byte_pairs_agree_in_path() {
        let mut div = 0u32; let mut samples: Vec<(u8, u8, usize)> = Vec::new();
        for off in 0..8usize { for x in 0..=255u8 { for y in 0..=255u8 {
            let mut path = vec![b'a'; 24]; path[off] = x; path[off + 1] = y;
            let mut buf = b"GET /".to_vec(); buf.extend_from_slice(&path); buf.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n");
            if !agree_span(&buf) { div += 1; if samples.len() < 8 { samples.push((x, y, off)); } }
        } } }
        assert_eq!(div, 0, "path pair divergences, first samples: {:?}", samples);
    }
    // A control byte right after a TAB inside a value is Invalid
    // on every path: the TAB mask must not clear it. Covers the
    // u64 chunks, the u128 zone (pair after 128 clean bytes, at
    // every lane offset), resume, and secure.
    #[test]
    fn tab_then_control_byte_rejected_on_every_path() {
        for c in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t".to_vec(); buf.push(c); buf.extend_from_slice(b"b\r\n\r\n");
            assert!(agree(&buf), "tiers diverge on TAB+{:#04x}", c);
            let mut o = Request::default();
            assert_eq!(test_support::norm_err(parse_request(&buf, &mut o)), Err(Error::Invalid), "TAB+{:#04x} must be Invalid", c);
            let mut o = Request::default(); let mut cur = ParseCursor::default();
            assert_eq!(test_support::norm_err(parse_request_resume(&buf, &mut o, &mut cur)), Err(Error::Invalid), "resume TAB+{:#04x} must be Invalid", c);
        }
        for off in 0..16usize {
            let mut val = vec![b'a'; 200]; val[136 + off] = 9; val[136 + off + 1] = 0x08;
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec(); buf.extend_from_slice(&val); buf.extend_from_slice(b"\r\n\r\n");
            assert!(agree(&buf), "tiers diverge on u128-zone TAB+0x08 at offset {}", off);
            let mut o = Request::default();
            assert_eq!(test_support::norm_err(parse_request(&buf, &mut o)), Err(Error::Invalid), "u128-zone TAB+0x08 at offset {} must be Invalid", off);
        }
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t\x08b\r\n\r\n";
        let mut o = Request::default();
        assert!(parse_request_secure_default(buf, &mut o).is_err(), "secure must reject TAB+0x08");
    }
}

#[cfg(test)]
mod span_response_tests {
    use super::*;

    fn diff_with_strict(buf: &[u8]) {
        let mut span_out = Response::default();
        let span_res = parse_response(buf, &mut span_out);
        let mut scalar_out = Response::default();
        let scalar_res = scalar_parse_response(buf, &mut scalar_out);
        assert_eq!(span_res, scalar_res, "SIMD vs scalar verdict mismatch for {:?}", buf);
        if let Ok(sn) = span_res {
            assert_eq!(span_out.version, scalar_out.version);
            assert_eq!(span_out.code, scalar_out.code);
            assert_eq!(span_out.reason, scalar_out.reason);
            assert_eq!(span_out.count, scalar_out.count);
            for i in 0..span_out.count {
                assert_eq!(span_out.headers[i], scalar_out.headers[i]);
            }
            let _ = sn;
        }

        let mut strict_hdrs = [crate::EMPTY_HEADER; MAX_HEADERS];
        let mut strict_resp = crate::Response::new(&mut strict_hdrs);
        let strict_res = strict_resp.parse(buf);
        match (span_res, strict_res) {
            (Ok(sn), Ok(crate::Status::Complete(rn))) => {
                assert_eq!(sn, rn, "consumed length mismatch for {:?}", buf);
                assert_eq!(Some(span_out.version), strict_resp.version, "version mismatch for {:?}", buf);
                assert_eq!(Some(span_out.code), strict_resp.code, "code mismatch for {:?}", buf);
                let reason_bytes = span_out.reason_slice(buf);
                if reason_bytes.iter().all(|&b| b < 0x80) {
                    assert_eq!(reason_bytes, strict_resp.reason.unwrap().as_bytes(), "reason mismatch for {:?}", buf);
                }
                assert_eq!(span_out.count, strict_resp.headers.len(), "header count mismatch for {:?}", buf);
                for (i, hdr) in strict_resp.headers.iter().enumerate().take(span_out.count) {
                    let (n, v) = span_out.header_slice(buf, i);
                    assert_eq!(n, hdr.name.as_bytes(), "header {} name mismatch", i);
                    assert_eq!(v, hdr.value, "header {} value mismatch", i);
                }
            }
            (Err(Error::Incomplete), Ok(crate::Status::Partial)) => {}
            (Err(Error::Invalid), Err(_)) => {}
            (a, b) => panic!("differential mismatch for {:?}: span={:?} strict={:?}", buf, a, b),
        }
    }

    #[test]
    fn response_basic_and_accessors() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        let mut out = Response::default();
        let n = parse_response(buf, &mut out).unwrap();
        assert_eq!(n, buf.len() - 5);
        assert_eq!(out.version, 1);
        assert_eq!(out.code, 200);
        assert_eq!(out.reason_slice(buf), b"OK");
        assert_eq!(out.count, 2);
        assert_eq!(out.headers_slice().len(), 2);
        assert_eq!(out.header_slice(buf, 0), (b"Content-Type".as_slice(), b"text/plain".as_slice()));
        assert_eq!(out.header_slice(buf, 1), (b"Content-Length".as_slice(), b"5".as_slice()));
        assert_eq!(out.header_slice_checked(buf, 0), Some((b"Content-Type".as_slice(), b"text/plain".as_slice())));
        assert_eq!(out.header_slice_checked(buf, 2), None);
        let mut forged = out.clone();
        forged.headers[0] = Header { name: Span { off: u32::MAX, len: 4 }, value: Span { off: 0, len: 1 } };
        assert_eq!(forged.header_slice_checked(buf, 0), None);
    }

    #[test]
    fn response_differential_against_strict_valid_and_edge_cases() {
        let cases: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.0 404 Not Found\r\nServer: test\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 07:00:00 GMT\r\n\r\n",
            b"HTTP/1.1 200 \r\nHost: a\r\n\r\n",
            b"HTTP/1.1 200\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 200\nHost: a\n\n",
            b"HTTP/1.1 200 OK\nX-A: 1\nX-B:  2 \t \n\n",
            b"\r\nHTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\n\r\n",
            b"\n\nHTTP/1.1 503 Service Unavailable\r\nRetry-After: 120\r\n\r\n",
            b"HTTP/1.1 200 A very long reason phrase that crosses 32 and 64 byte SIMD block boundaries easily!!\r\nX-Long: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n",
            b"HTTP/1.1 200 OK\twith\ttab\r\nX-Val: a\tb\r\n\r\n",
            b"HTTP/1.1 200 \xe3\x81\xb2\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 000 Custom\r\n\r\n",
            b"HTTP/1.1 999 MaxCode\r\n\r\n",
        ];
        for c in cases {
            diff_with_strict(c);
            // Also verify every truncated prefix agrees on Incomplete vs Invalid.
            for cut in 0..c.len() {
                diff_with_strict(&c[..cut]);
            }
        }
    }

    #[test]
    fn response_differential_invalid_inputs() {
        let invalids: &[&[u8]] = &[
            b"HTTP/2.0 200 OK\r\n\r\n",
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
        ];
        for c in invalids {
            diff_with_strict(c);
        }
    }

    #[test]
    fn response_multi_header_simd_and_cap() {
        let mut buf = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..48 {
            buf.extend_from_slice(format!("X-Resp-{:02}: val-{:02}-0123456789abcdef\r\n", i, i).as_bytes());
        }
        buf.extend_from_slice(b"\r\n");
        diff_with_strict(&buf);

        // 49 headers exceeds default cap of 48 -> Invalid.
        let buf49 = test_support::resp_with_headers(49);
        let mut out = Response::default();
        assert_eq!(parse_response(&buf49, &mut out), Err(Error::Invalid));
        assert_eq!(out.count, 0);
        assert_eq!(out.code, 0);

        // Larger capacity ResponseN<64> parses all 49 headers.
        let mut out64 = ResponseN::<64>::default();
        let n = parse_response(&buf49, &mut out64).unwrap();
        assert_eq!(n, buf49.len());
        assert_eq!(out64.count, 49);
        assert_eq!(out64.code, 200);
    }

    #[test]
    fn response_tiers_agree_directly() {
        let mut big = b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Type: application/json; charset=utf-8\r\n".to_vec();
        for i in 0..12 { big.extend_from_slice(format!("Set-Cookie: c{i}={}\r\n", "0123456789abcdef".repeat(4)).as_bytes()); }
        big.extend_from_slice(b"\r\n");
        assert!(test_support::assert_all_resp_tiers(&big).0.is_ok());
    }

    #[test]
    fn span_error_display_and_error_trait() {
        fn assert_error<E: core::error::Error>(e: E, expected: &str) {
            assert_eq!(format!("{}", e), expected);
        }
        assert_error(Error::Incomplete, "incomplete HTTP message");
        assert_error(Error::Invalid, "invalid HTTP syntax");
        assert_error(Error::TooManyHeaders, "too many HTTP headers");
    }

    #[test]
    fn secure_fused_and_resumable_enforce_max_name_and_max_value_parity() {
        let assert_parity_err = |buf: &[u8], cfg: &SecureConfig, expected: SecureError, label: &str| {
            let mut out_fused = Request::default();
            let r_fused = parse_request_secure(buf, &mut out_fused, cfg);
            assert_eq!(r_fused, Err(expected), "fused: {label}");

            let mut out_res = Request::default();
            let mut cur = ParseCursor::default();
            let r_res = parse_request_secure_resume(buf, &mut out_res, &mut cur, cfg);
            assert_eq!(r_res, Err(expected), "resume: {label}");

            // Also verify direct validate_request_headers parity when syntax parse succeeds
            // and the request fits within max_head (note: secure_complete/secure_complete_fused
            // check all header EOLs for strict_crlf before per-header limits, whereas standalone
            // validate_request_headers checks EOLs per-header in header order).
            let mut raw = Request::default();
            if expected != SecureError::BareLineEnding {
                if let Ok(n) = parse_request(buf, &mut raw) {
                    if n <= cfg.max_head {
                        let r_val = marbhttp_header_secure::validate_request_headers_strict(
                            buf,
                            &raw.headers[..raw.count],
                            cfg,
                            Some(raw.path),
                            raw.version,
                            Some(raw.method),
                        );
                        assert_eq!(r_val.unwrap_err(), expected, "validate_request_headers_strict: {label}");
                    }
                }
            }
        };

        let assert_parity_ok = |buf: &[u8], cfg: &SecureConfig, label: &str| {
            let mut out_fused = Request::default();
            let r_fused = parse_request_secure(buf, &mut out_fused, cfg);
            let mut out_res = Request::default();
            let mut cur = ParseCursor::default();
            let r_res = parse_request_secure_resume(buf, &mut out_res, &mut cur, cfg);
            assert!(matches!(r_fused, Ok(SecureStatus::Complete(_))), "fused ok: {label}");
            assert_eq!(r_fused, r_res, "fused vs resume ok parity: {label}");
        };

        // 1. Default max_name = 256: exact 256 passes, 257 and 300 fail with TooLarge on all entry points.
        let default_cfg = SecureConfig::default();
        let mut req_name_256 = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
        req_name_256.extend(core::iter::repeat_n(b'A', 256));
        req_name_256.extend_from_slice(b": v\r\n\r\n");
        assert_parity_ok(&req_name_256, &default_cfg, "default max_name exact 256");
        assert!(matches!(parse_request_secure_default(&req_name_256, &mut Request::default()), Ok(SecureStatus::Complete(_))));
        assert!(matches!(
            parse_request_secure_default_resume(&req_name_256, &mut Request::default(), &mut ParseCursor::default()),
            Ok(SecureStatus::Complete(_))
        ));

        for len in [257usize, 300] {
            let mut req_name = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            req_name.extend(core::iter::repeat_n(b'A', len));
            req_name.extend_from_slice(b": v\r\n\r\n");
            assert_parity_err(&req_name, &default_cfg, SecureError::TooLarge, "default max_name exceeded");
            assert_eq!(parse_request_secure_default(&req_name, &mut Request::default()), Err(SecureError::TooLarge));
            assert_eq!(
                parse_request_secure_default_resume(&req_name, &mut Request::default(), &mut ParseCursor::default()),
                Err(SecureError::TooLarge)
            );
        }

        // 2. Custom max_value = 128: exact 128 passes, 129 and 512 fail with TooLarge.
        let cfg_val = SecureConfig { max_value: 128, ..Default::default() };
        let mut req_val_128 = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        req_val_128.extend(core::iter::repeat_n(b'v', 128));
        req_val_128.extend_from_slice(b"\r\n\r\n");
        assert_parity_ok(&req_val_128, &cfg_val, "custom max_value exact 128");

        for len in [129usize, 512] {
            let mut req_val = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
            req_val.extend(core::iter::repeat_n(b'v', len));
            req_val.extend_from_slice(b"\r\n\r\n");
            assert_parity_err(&req_val, &cfg_val, SecureError::TooLarge, "custom max_value exceeded");
        }

        // 3. Default max_value = 65_536 when max_head > 65_536: 65_536 passes, 65_537 and 70_000 fail with TooLarge.
        let cfg_big_head = SecureConfig { max_head: 131_072, ..Default::default() };
        let mut req_val_64k = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        req_val_64k.extend(core::iter::repeat_n(b'v', 65_536));
        req_val_64k.extend_from_slice(b"\r\n\r\n");
        assert_parity_ok(&req_val_64k, &cfg_big_head, "default max_value exact 65536");

        for len in [65_537usize, 70_000] {
            let mut req_val = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
            req_val.extend(core::iter::repeat_n(b'v', len));
            req_val.extend_from_slice(b"\r\n\r\n");
            assert_parity_err(&req_val, &cfg_big_head, SecureError::TooLarge, "default max_value exceeded");
        }

        // 4. Precedence: invalid Host before oversized header -> MalformedHost.
        let mut bad_host_big_name = b"GET / HTTP/1.1\r\nHost: bad..host\r\n".to_vec();
        bad_host_big_name.extend(core::iter::repeat_n(b'A', 300));
        bad_host_big_name.extend_from_slice(b": v\r\n\r\n");
        assert_parity_err(&bad_host_big_name, &default_cfg, SecureError::MalformedHost, "invalid Host before oversized name");

        let mut bad_host_big_val = b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Big: ".to_vec();
        bad_host_big_val.extend(core::iter::repeat_n(b'v', 512));
        bad_host_big_val.extend_from_slice(b"\r\n\r\n");
        assert_parity_err(&bad_host_big_val, &cfg_val, SecureError::MalformedHost, "invalid Host before oversized value");

        // 5. Precedence: bare LF with strict_crlf = true beats TooLarge.
        let mut bare_lf_and_big = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        bare_lf_and_big.extend(core::iter::repeat_n(b'v', 200));
        bare_lf_and_big.extend_from_slice(b"\r\nX-Bare: 1\n\r\n");
        assert_parity_err(&bare_lf_and_big, &cfg_val, SecureError::BareLineEnding, "strict_crlf before TooLarge");

        // 6. Precedence: unknown method beats TooLarge.
        let mut bad_method_and_big = b"FOOBAR / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        bad_method_and_big.extend(core::iter::repeat_n(b'v', 200));
        bad_method_and_big.extend_from_slice(b"\r\n\r\n");
        assert_parity_err(&bad_method_and_big, &cfg_val, SecureError::UnknownMethod, "unknown method before TooLarge");

        // 7. Precedence: max_headers exceeded with oversized header still returns TooLarge.
        let cfg_small_hdrs = SecureConfig { max_headers: 1, max_value: 128, ..Default::default() };
        let mut too_many_and_big = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        too_many_and_big.extend(core::iter::repeat_n(b'v', 200));
        too_many_and_big.extend_from_slice(b"\r\n\r\n");
        assert_parity_err(&too_many_and_big, &cfg_small_hdrs, SecureError::TooLarge, "max_headers and TooLarge");

        // 8. Precedence: syntax error after oversized header -> Parse(Invalid).
        let mut big_then_bad_syntax = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: ".to_vec();
        big_then_bad_syntax.extend(core::iter::repeat_n(b'v', 200));
        big_then_bad_syntax.extend_from_slice(b"\r\nBad Name: x\r\n\r\n");
        assert_parity_err(&big_then_bad_syntax, &cfg_val, SecureError::Parse(ParseError::Invalid), "syntax error beats TooLarge");
    }

    #[test]
    fn request_and_response_metadata_packed_in_cache_line_0() {
        let req_headers_off = core::mem::offset_of!(Request, headers);
        assert!(core::mem::offset_of!(Request, count) < 64);
        assert!(core::mem::offset_of!(Request, method) < 64);
        assert!(core::mem::offset_of!(Request, path) < 64);
        assert!(core::mem::offset_of!(Request, version) < 64);
        assert!(core::mem::offset_of!(Request, count) < req_headers_off);
        assert!(core::mem::offset_of!(Request, method) < req_headers_off);
        assert!(core::mem::offset_of!(Request, path) < req_headers_off);
        assert!(core::mem::offset_of!(Request, version) < req_headers_off);

        let resp_headers_off = core::mem::offset_of!(Response, headers);
        assert!(core::mem::offset_of!(Response, count) < 64);
        assert!(core::mem::offset_of!(Response, reason) < 64);
        assert!(core::mem::offset_of!(Response, code) < 64);
        assert!(core::mem::offset_of!(Response, version) < 64);
        assert!(core::mem::offset_of!(Response, count) < resp_headers_off);
        assert!(core::mem::offset_of!(Response, reason) < resp_headers_off);
        assert!(core::mem::offset_of!(Response, code) < resp_headers_off);
        assert!(core::mem::offset_of!(Response, version) < resp_headers_off);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(core::mem::size_of::<Request>(), 800);
            assert_eq!(core::mem::size_of::<Response>(), 792);
            assert_eq!(req_headers_off, 28);
            assert_eq!(resp_headers_off, 20);
        }

        // Zero-capacity RequestN<0> and ResponseN<0> remain valid.
        let r0 = RequestN::<0>::default();
        let p0 = ResponseN::<0>::default();
        assert_eq!(r0.count, 0);
        assert_eq!(p0.count, 0);
    }

    #[test]
    fn cross_tier_parity_short_medium_long_and_start_lines() {
        let mut long_val_req = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nX-Long: ".to_vec();
        long_val_req.extend(core::iter::repeat_n(b'x', 192));
        long_val_req.extend_from_slice(b"\r\nX-Next-Header-Name: val\twith\ttab\r\n\r\n");

        let mut medium_multi = b"PUT /items/42 HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        for i in 0..8 {
            medium_multi.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-abcdefghijkl\r\n").as_bytes());
        }
        medium_multi.extend_from_slice(b"\r\n");

        let mut bad_long_val = b"DELETE /x HTTP/1.1\r\nHost: a\r\nX-Big: ".to_vec();
        bad_long_val.extend(core::iter::repeat_n(b'a', 80));
        bad_long_val.push(0x7f);
        bad_long_val.extend_from_slice(b"tail\r\n\r\n");

        let req_cases: Vec<&[u8]> = vec![
            b"GET / HTTP/1.1\r\n\r\n",
            b"POST /a HTTP/1.1\r\nHost: x\r\n\r\n",
            b"PATCH /p HTTP/1.1\r\nHost: x\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
            b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
            b"CUSTOM /z HTTP/1.1\r\nHost: x\r\n\r\n",
            b"\r\nPOST /lead HTTP/1.1\r\nHost: x\r\n\r\n",
            &medium_multi,
            &long_val_req,
            &bad_long_val,
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Trunc: abcdefghijklmnopqrstuvwxyz",
        ];

        for buf in req_cases { let _ = test_support::assert_all_req_tiers(buf, false); }

        let mut long_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Data: ".to_vec();
        long_resp.extend(core::iter::repeat_n(b'z', 200));
        long_resp.extend_from_slice(b"\r\n\r\n");

        let resp_cases: Vec<&[u8]> = vec![
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n",
            b"HTTP/1.0 204\r\n\r\n",
            b"HTTP/1.1 200\nContent-Length: 0\n\n",
            b"HTTP/1.1 20",
            b"HTTP/1.1 20X",
            b"HTTP/1.1X",
            b"HTTP/1.",
            &long_resp,
        ];

        for buf in resp_cases { let _ = test_support::assert_all_resp_tiers(buf); }
    }

    #[test]
    fn validate_response_headers_delegates_cap_to_config_max_headers() {
        let buf = test_support::resp_with_headers(65);

        let mut resp = ResponseN::<128>::default();
        parse_response(&buf, &mut resp).unwrap();
        assert_eq!(resp.count, 65);

        // Allowed when config.max_headers >= 65.
        let cfg_allow = SecureConfig::new().with_max_headers(128);
        assert!(validate_response_headers(&buf, &resp.headers, resp.count, &cfg_allow, resp.version, Some(resp.code)).is_ok());

        // Exceeding config.max_headers returns TooLarge (not Parse(Invalid)).
        let cfg_cap = SecureConfig::new().with_max_headers(64);
        assert_eq!(
            validate_response_headers(&buf, &resp.headers, resp.count, &cfg_cap, resp.version, Some(resp.code)).unwrap_err(),
            SecureError::TooLarge
        );

        // Out-of-bounds count still returns Parse(Invalid).
        assert_eq!(
            validate_response_headers(&buf, &resp.headers[..10], 11, &cfg_allow, resp.version, Some(resp.code)).unwrap_err(),
            SecureError::Parse(ParseError::Invalid)
        );

        // Verify RequestN, ResponseN, and ParserConfig PartialEq/Eq derives.
        let mut resp2 = ResponseN::<128>::default();
        parse_response(&buf, &mut resp2).unwrap();
        assert_eq!(resp, resp2);
        assert_eq!(crate::ParserConfig::default(), crate::ParserConfig::default());
    }

    #[test]
    fn parse_response_secure_parity_and_limits() {
        // 1. Valid responses: single-pass parse_response_secure matches parse_response + validate_response_headers
        //    and validate_preparsed_response_headers.
        let valid_cases: &[&[u8]] = &[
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
        ];
        let cfg = SecureConfig::default();
        for &buf in valid_cases {
            let mut r_sec = Response::default();
            let o = match parse_response_secure(buf, &mut r_sec, &cfg).unwrap() {
                SecureResponseStatus::Complete(o) => o,
                SecureResponseStatus::Partial => panic!("expected Complete for {:?}", buf),
            };
            let mut r_def = Response::default();
            assert_eq!(parse_response_secure_default(buf, &mut r_def).unwrap(), SecureResponseStatus::Complete(o));
            assert_eq!(r_sec, r_def);

            let mut r_norm = Response::default();
            let n = parse_response(buf, &mut r_norm).unwrap();
            let m_strict = validate_response_headers(buf, &r_norm.headers, r_norm.count, &cfg, r_norm.version, Some(r_norm.code)).unwrap();
            let m_pre = validate_preparsed_response_headers(buf, &r_norm.headers, r_norm.count, &cfg, r_norm.version, Some(r_norm.code)).unwrap();
            assert_eq!(m_strict, m_pre);
            assert_eq!(o.consumed, n);
            assert_eq!(o.version, r_norm.version);
            assert_eq!(o.code, r_norm.code);
            assert_eq!(o.reason, r_norm.reason);
            assert_eq!(o.header_count, r_norm.count);
            assert_eq!(o.content_length, m_strict.content_length);
            assert_eq!(o.is_chunked, m_strict.is_chunked);
            assert_eq!(o.upgrade, m_strict.upgrade);
            assert_eq!(o.h2c_upgrade, m_strict.h2c_upgrade);
            assert_eq!(r_sec, r_norm);
        }

        // 2. Malformed / framing rejections match validate_response_headers.
        let framing_err_cases: &[(&[u8], SecureError)] = &[
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", SecureError::DuplicateContentLength),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::DuplicateTransferEncoding),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::ContentLengthAndTransferEncoding),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 200 OK\r\nX_Custom: 1\r\n\r\n", SecureError::UnderscoreInHeaderName),
            (b"HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n", SecureError::ConnectionListsFramingHeader),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 12abc\r\n\r\n", SecureError::MalformedContentLength),
        ];
        for &(buf, expected) in framing_err_cases {
            let mut r = Response::default();
            // Pre-populate `r` with a valid response to verify full reset on error.
            parse_response_secure(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n", &mut r, &cfg).unwrap();
            assert_eq!(r.code, 200);
            assert_eq!(r.count, 1);

            assert_eq!(parse_response_secure(buf, &mut r, &cfg).unwrap_err(), expected, "{:?}", buf);
            assert_eq!(r.count, 0, "ResponseN must reset count on error");
            assert_eq!(r.code, 0, "ResponseN must reset code on error");
            assert_eq!(r.version, 0, "ResponseN must reset version on error");
            assert_eq!(r.reason, Span::default(), "ResponseN must reset reason on error");

            let mut r_norm = Response::default();
            parse_response(buf, &mut r_norm).unwrap();
            assert_eq!(
                validate_response_headers(buf, &r_norm.headers, r_norm.count, &cfg, r_norm.version, Some(r_norm.code)).unwrap_err(),
                expected
            );
        }

        // 3. Strict CRLF checks on leading empty lines, status line (with & without reason), headers, and blank line.
        let crlf_err_cases: &[&[u8]] = &[
            b"\nHTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\n\r\n",
            b"HTTP/1.1 200\n\r\n",
            b"HTTP/1.1 200 \n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: 1\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\n",
            b"HTTP/1.1 200 OK\r\n\n",
            b"HTTP/1.1 200 OK\nX-A: 1\n\n",
        ];
        let lenient_crlf = SecureConfig::new().with_strict_crlf(false);
        for &buf in crlf_err_cases {
            let mut r = Response::default();
            assert_eq!(parse_response_secure(buf, &mut r, &cfg).unwrap_err(), SecureError::BareLineEnding, "{:?}", buf);
            assert_eq!(r.count, 0);
            assert_eq!(r.code, 0);
            assert!(matches!(parse_response_secure(buf, &mut r, &lenient_crlf), Ok(SecureResponseStatus::Complete(_))), "{:?}", buf);
        }

        // 4. Leading empty lines cap.
        let mut r = Response::default();
        assert_eq!(
            parse_response_secure(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &cfg).unwrap_err(),
            SecureError::TooManyLeadingEmptyLines
        );
        let allow_two = SecureConfig::new().with_max_leading_empty_lines(2);
        assert!(matches!(
            parse_response_secure(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &allow_two),
            Ok(SecureResponseStatus::Complete(_))
        ));
        // Bare LF on second leading line still rejected under strict_crlf.
        assert_eq!(
            parse_response_secure(b"\r\n\nHTTP/1.1 200 OK\r\n\r\n", &mut r, &allow_two).unwrap_err(),
            SecureError::BareLineEnding
        );

        // 5. max_head enforcement (complete > max_head, incomplete > max_head, large body after valid head <= max_head).
        let small_head_cfg = SecureConfig::new().with_max_head(64);
        let mut big_complete = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big_complete.extend(core::iter::repeat_n(b'a', 64));
        big_complete.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_response_secure(&big_complete, &mut r, &small_head_cfg).unwrap_err(), SecureError::TooLarge);

        let mut big_incomplete = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big_incomplete.extend(core::iter::repeat_n(b'a', 64));
        assert_eq!(parse_response_secure(&big_incomplete, &mut r, &small_head_cfg).unwrap_err(), SecureError::TooLarge);

        // Incomplete within max_head returns Partial.
        assert_eq!(parse_response_secure(b"HTTP/1.1 200 OK\r\nX-A: 1", &mut r, &small_head_cfg), Ok(SecureResponseStatus::Partial));

        // Large body after small head succeeds.
        let mut head_plus_body = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".to_vec();
        let hlen = head_plus_body.len();
        head_plus_body.resize(hlen + 100_000, b'z');
        match parse_response_secure(&head_plus_body, &mut r, &small_head_cfg).unwrap() {
            SecureResponseStatus::Complete(o) => {
                assert_eq!(o.consumed, hlen);
                assert_eq!(o.content_length, Some(100_000));
            }
            SecureResponseStatus::Partial => panic!("expected Complete"),
        }

        // 6. TooManyHeaders (past N) and config.max_headers both map to SecureError::TooLarge.
        let hdrs_50 = test_support::resp_with_headers(50);
        assert_eq!(parse_response_secure(&hdrs_50, &mut r, &cfg).unwrap_err(), SecureError::TooLarge);
        // ResponseN<64> with parse_response_secure_default allows 50 headers; explicit max_headers=10 rejects.
        let mut r64 = ResponseN::<64>::default();
        assert!(matches!(parse_response_secure_default(&hdrs_50, &mut r64), Ok(SecureResponseStatus::Complete(_))));
        assert_eq!(parse_response_secure(&hdrs_50, &mut r64, &SecureConfig::new().with_max_headers(10)).unwrap_err(), SecureError::TooLarge);
        assert_eq!(r64.count, 0);

        // 7. validate_preparsed_response_headers facade bounds check.
        assert_eq!(
            validate_preparsed_response_headers(b"HTTP/1.1 200 OK\r\n\r\n", &r.headers[..2], 3, &cfg, 1, Some(200)).unwrap_err(),
            SecureError::Parse(ParseError::Invalid)
        );
    }

    #[test]
    fn cross_tier_fused_response_differential_parity() {
        let mut med_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_vec();
        for i in 0..10 {
            med_resp.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-abcdefghijkl\r\n").as_bytes());
        }
        med_resp.extend_from_slice(b"Content-Length: 12345\r\n\r\n");

        let mut long_resp = b"HTTP/1.1 200 OK\r\nX-Data: ".to_vec();
        long_resp.extend(core::iter::repeat_n(b'k', 200));
        long_resp.extend_from_slice(b"\r\nTransfer-Encoding: chunked\r\n\r\n");

        let mut bare_lf_long = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
        bare_lf_long.extend(core::iter::repeat_n(b'b', 80));
        bare_lf_long.extend_from_slice(b"\nContent-Length: 5\r\n\r\n");

        let mut cl_te_long = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        cl_te_long.extend(core::iter::repeat_n(b'p', 70));
        cl_te_long.extend_from_slice(b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n");

        let cases: Vec<&[u8]> = vec![
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", // 38B -> exercises avx512 small (32..64)
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n", // 45B -> exercises avx512 small (32..64)
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-Trunc: abcdefghijklmnopqrstuvwxyz",
            &med_resp,
            &long_resp,
            &bare_lf_long,
            &cl_te_long,
        ];

        let cfg = SecureConfig::default();
        for buf in cases { test_support::assert_all_resp_tiers_fused(buf, &cfg); }
    }
}

#[cfg(test)]
mod wave_b2_g1b_tests {
    use super::*;
    use super::diagnostic::{
        diagnose_request, diagnose_request_with_cap, diagnose_response, diagnose_response_with_cap,
        SyntaxDiagnostic, SyntaxErrorKind,
    };
    use super::test_support::lcg;

    #[test]
    fn error_result_size_stays_16_bytes() {
        assert_eq!(core::mem::size_of::<Result<usize, Error>>(), 16);
    }

    #[test]
    fn headers_iter_and_get_header_request_and_response() {
        let req_buf = b"GET /test HTTP/1.1\r\nHost: a.example\r\nX-Dup: first\r\nContent-Type: text/plain\r\nx-dup: second\r\n\r\n";
        let mut req = Request::default();
        parse_request(req_buf, &mut req).unwrap();

        assert_eq!(req.method_slice(req_buf), b"GET");
        assert_eq!(req.path_slice(req_buf), b"/test");

        let mut iter = req.headers_iter(req_buf);
        assert_eq!(iter.len(), 4);
        assert_eq!(iter.size_hint(), (4, Some(4)));
        assert_eq!(iter.next(), Some((b"Host".as_slice(), b"a.example".as_slice())));
        assert_eq!(iter.next_back(), Some((b"x-dup".as_slice(), b"second".as_slice())));
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.next(), Some((b"X-Dup".as_slice(), b"first".as_slice())));
        assert_eq!(iter.next_back(), Some((b"Content-Type".as_slice(), b"text/plain".as_slice())));
        assert_eq!(iter.len(), 0);
        // FusedIterator: repeated next() / next_back() return None.
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);

        // Case-insensitive lookup returns first match on duplicates.
        assert_eq!(req.get_header(req_buf, b"host"), Some(b"a.example".as_slice()));
        assert_eq!(req.get_header(req_buf, b"HOST"), Some(b"a.example".as_slice()));
        assert_eq!(req.get_header(req_buf, b"X-DUP"), Some(b"first".as_slice()));
        assert_eq!(req.get_header(req_buf, b"content-type"), Some(b"text/plain".as_slice()));
        assert_eq!(req.get_header(req_buf, b"Missing"), None);

        // Checked accessor bounds & overflow safety.
        assert_eq!(req.header_slice_checked(req_buf, 0), Some((b"Host".as_slice(), b"a.example".as_slice())));
        assert_eq!(req.header_slice_checked(req_buf, 4), None);
        assert_eq!(req.header_slice_checked(&req_buf[..10], 0), None);

        let resp_buf = b"HTTP/1.1 200 OK\r\nServer: mh\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\n\r\n";
        let mut resp = Response::default();
        parse_response(resp_buf, &mut resp).unwrap();

        assert_eq!(resp.reason_slice(resp_buf), b"OK");
        let pairs: Vec<_> = resp.headers_iter(resp_buf).rev().collect();
        assert_eq!(
            pairs,
            vec![
                (b"set-cookie".as_slice(), b"b=2".as_slice()),
                (b"Set-Cookie".as_slice(), b"a=1".as_slice()),
                (b"Server".as_slice(), b"mh".as_slice()),
            ]
        );
        assert_eq!(resp.get_header(resp_buf, b"SET-COOKIE"), Some(b"a=1".as_slice()));
        assert_eq!(resp.get_header(resp_buf, b"server"), Some(b"mh".as_slice()));
        assert_eq!(resp.get_header(resp_buf, b"Date"), None);

        // Empty headers iterator.
        let empty_req_buf = b"GET / HTTP/1.1\r\n\r\n";
        let mut empty_req = Request::default();
        parse_request(empty_req_buf, &mut empty_req).unwrap();
        let mut eiter = empty_req.headers_iter(empty_req_buf);
        assert_eq!(eiter.len(), 0);
        assert_eq!(eiter.next(), None);
        assert_eq!(empty_req.get_header(empty_req_buf, b"Host"), None);
    }

    #[test]
    fn syntax_diagnostics_exact_offsets_all_kinds() {
        // Valid & incomplete inputs return None.
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), None);
        assert_eq!(diagnose_request(b"\r\nGET / HTTP/1.0\nHost: a\n\n"), None);
        assert_eq!(diagnose_request(b""), None);
        assert_eq!(diagnose_request(b"\r"), None);
        assert_eq!(diagnose_request(b"GE"), None);
        assert_eq!(diagnose_request(b"GET /foo"), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1."), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r"), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r\nHost"), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r\nHost: "), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r\nHost: a\r"), None);
        assert_eq!(diagnose_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r"), None);

        assert_eq!(diagnose_response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), None);
        assert_eq!(diagnose_response(b"HTTP/1.0 204\n\n"), None);
        assert_eq!(diagnose_response(b""), None);
        assert_eq!(diagnose_response(b"HTTP/1.1 20"), None);
        assert_eq!(diagnose_response(b"HTTP/1.1 200 OK"), None);
        assert_eq!(diagnose_response(b"HTTP/1.1 200 OK\r"), None);

        // Request syntax errors with exact offsets.
        let req_cases: &[(&[u8], SyntaxErrorKind, usize)] = &[
            (b" / HTTP/1.1\r\n\r\n", SyntaxErrorKind::Method, 0),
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
        ];
        for &(buf, kind, offset) in req_cases {
            let mut out = Request::default();
            assert_eq!(parse_request(buf, &mut out), Err(Error::Invalid), "parser {:?}", buf);
            let diag = diagnose_request(buf).expect("expected diagnostic");
            assert_eq!(diag, SyntaxDiagnostic { kind, offset }, "diag {:?}", buf);
            assert!(diag.to_string().contains(&offset.to_string()));
        }

        // Response syntax errors with exact offsets.
        let resp_cases: &[(&[u8], SyntaxErrorKind, usize)] = &[
            (b"HTXP/1.1 200 OK\r\n\r\n", SyntaxErrorKind::Version, 2),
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
        ];
        for &(buf, kind, offset) in resp_cases {
            let mut out = Response::default();
            assert_eq!(parse_response(buf, &mut out), Err(Error::Invalid), "parser {:?}", buf);
            let diag = diagnose_response(buf).expect("expected diagnostic");
            assert_eq!(diag, SyntaxDiagnostic { kind, offset }, "diag {:?}", buf);
        }

        // TooManyHeaders vs malformed (cap+1)-th line.
        let two_hdrs_req = b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n";
        assert_eq!(
            diagnose_request_with_cap(two_hdrs_req, 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::TooManyHeaders, offset: 22 })
        );
        let bad_second_req = b"GET / HTTP/1.1\r\nA: 1\r\n B: 2\r\n\r\n";
        assert_eq!(
            diagnose_request_with_cap(bad_second_req, 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeaderName, offset: 22 })
        );
        let two_hdrs_resp = b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n";
        assert_eq!(
            diagnose_response_with_cap(two_hdrs_resp, 1),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::TooManyHeaders, offset: 23 })
        );

        // HeadTooLarge (> MAX_TOTAL unterminated) vs valid small head + huge body.
        let mut huge_req = b"GET / HTTP/1.1\r\nX: ".to_vec();
        huge_req.resize(crate::simd::MAX_TOTAL + 16, b'a');
        assert_eq!(
            diagnose_request(&huge_req),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL })
        );
        let mut huge_resp = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        huge_resp.resize(crate::simd::MAX_TOTAL + 16, b'a');
        assert_eq!(
            diagnose_response(&huge_resp),
            Some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL })
        );

        let mut valid_huge_body = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        valid_huge_body.resize(crate::simd::MAX_TOTAL + 64, b'z');
        assert_eq!(diagnose_request(&valid_huge_body), None);
    }

    #[test]
    fn parse_headers_and_resume_full_matrix() {
        // Empty blocks (CRLF and LF), including zero-capacity slice.
        assert_eq!(parse_headers(b"\r\n", &mut []), Ok((2, 0)));
        assert_eq!(parse_headers(b"\n", &mut []), Ok((1, 0)));
        assert_eq!(parse_headers(b"", &mut []), Err(Error::Incomplete));
        assert_eq!(parse_headers(b"\r", &mut []), Err(Error::Incomplete));

        let mut cursor = ParseCursor::default();
        assert_eq!(parse_headers_resume(b"\r\n", &mut [], &mut cursor), Ok((2, 0)));
        assert_eq!(cursor, ParseCursor::default());
        assert_eq!(parse_headers_resume(b"\n", &mut [], &mut cursor), Ok((1, 0)));
        assert_eq!(cursor, ParseCursor::default());

        // Valid multi-header blocks of varying lengths (<32, 32..64, >=64) with OWS and trailing body.
        let cases: &[&[u8]] = &[
            b"\r\n",
            b"\n",
            b"X-A: 1\r\n\r\n",
            b"X-A:  \tval\t  \r\nX-Empty:\r\n\r\nbody",
            b"Host: example.com\r\nContent-Length: 42\r\n\r\n", // 41B -> AVX2/SSE4.2
            b"Trailer-One: alpha-beta-gamma\r\nTrailer-Two:   0123456789abcdef0123456789abcdef   \r\nTrailer-Three: ok\r\n\r\ntrailing", // >64B -> AVX512/NEON
        ];

        for &buf in cases {
            let mut d_hdrs = [Header::default(); 16];
            let (d_end, d_cnt) = parse_headers(buf, &mut d_hdrs).unwrap();

            let mut s_hdrs = [Header::default(); 16];
            let (s_end, s_cnt) = crate::simd::swar::swar_parse_headers_into_const::<false>(
                buf,
                0,
                0,
                s_hdrs.as_mut_ptr(),
                s_hdrs.len(),
                None,
            )
            .unwrap();
            assert_eq!((d_end, d_cnt), (s_end, s_cnt), "dispatch vs swar {:?}", buf);
            assert_eq!(&d_hdrs[..d_cnt], &s_hdrs[..s_cnt]);

            // Byte-by-byte trickle with parse_headers_resume.
            let mut r_hdrs = [Header::default(); 16];
            let mut cur = ParseCursor::default();
            let mut done = None;
            for i in 0..=buf.len() {
                match parse_headers_resume(&buf[..i], &mut r_hdrs, &mut cur) {
                    Ok(res) => {
                        assert_eq!(cur, ParseCursor::default());
                        done = Some(res);
                        break;
                    }
                    Err(Error::Incomplete) => {}
                    Err(e) => panic!("unexpected {:?} at {} on {:?}", e, i, buf),
                }
            }
            assert_eq!(done, Some((d_end, d_cnt)));
            assert_eq!(&r_hdrs[..d_cnt], &d_hdrs[..d_cnt]);
        }

        // Malformed inputs: dispatch, SWAR, and resume must all return Error::Invalid.
        let invalid_cases: &[&[u8]] = &[
            b"\rX",
            b" bad: 1\r\n\r\n",
            b"\tbad: 1\r\n\r\n",
            b": val\r\n\r\n",
            b"NoColon\r\n\r\n",
            b"Bad Name: 1\r\n\r\n",
            b"X-A: a\x00b\r\n\r\n",
            b"X-A: a\x7fb\r\n\r\n",
            b"X-A: val\rX\r\n\r\n",
            b"X-Long-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nNoColonLine\r\n\r\n",
            b"X-Long-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nBad(Name): 1\r\n\r\n",
        ];
        for &buf in invalid_cases {
            let mut h1 = [Header::default(); 8];
            let mut h2 = [Header::default(); 8];
            let mut h3 = [Header::default(); 8];
            let mut cur = ParseCursor::default();
            assert_eq!(parse_headers(buf, &mut h1), Err(Error::Invalid), "dispatch {:?}", buf);
            assert_eq!(
                crate::simd::swar::swar_parse_headers_into_const::<false>(buf, 0, 0, h2.as_mut_ptr(), h2.len(), None),
                Err(Error::Invalid),
                "swar {:?}",
                buf
            );
            assert_eq!(parse_headers_resume(buf, &mut h3, &mut cur), Err(Error::Invalid), "resume {:?}", buf);
            assert_eq!(cur, ParseCursor::default());
        }

        // Header cap overflow maps TooManyHeaders -> Error::Invalid.
        let two = b"A: 1\r\nB: 2\r\n\r\n";
        let mut one_slot = [Header::default(); 1];
        assert_eq!(parse_headers(two, &mut one_slot), Err(Error::Invalid));
        let mut cur = ParseCursor::default();
        assert_eq!(parse_headers_resume(two, &mut one_slot, &mut cur), Err(Error::Invalid));
        assert_eq!(cur, ParseCursor::default());

        // MAX_TOTAL enforcement.
        let mut huge = b"X-Big: ".to_vec();
        huge.resize(crate::simd::MAX_TOTAL + 16, b'a');
        let mut slots = [Header::default(); 4];
        assert_eq!(parse_headers(&huge, &mut slots), Err(Error::Invalid));
        let mut cur = ParseCursor::default();
        assert_eq!(parse_headers_resume(&huge, &mut slots, &mut cur), Err(Error::Invalid));
        assert_eq!(cur, ParseCursor::default());

        // Forged cursors rejected with Error::Invalid and reset.
        let sample = b"X-Header: value\r\n\r\n";
        let forged_cursors = [
            ParseCursor { offset: 0, count: 0, scan: 0, aux: 0, phase: 3 },
            ParseCursor { offset: 0, count: 0, scan: 0, aux: 0, phase: 4 },
            ParseCursor { offset: 0, count: 0, scan: 0, aux: 0, phase: 99 },
            ParseCursor { offset: 0, count: 1, scan: 0, aux: 0, phase: 0 },
            ParseCursor { offset: 0, count: 10, scan: 0, aux: 0, phase: 0 },
            ParseCursor { offset: 999, count: 0, scan: 0, aux: 0, phase: 0 },
            ParseCursor { offset: 5, count: 0, scan: 2, aux: 0, phase: 1 },
            ParseCursor { offset: 0, count: 0, scan: 999, aux: 0, phase: 1 },
            ParseCursor { offset: 0, count: 0, scan: 5, aux: 0, phase: 2 },
            ParseCursor { offset: 0, count: 0, scan: 5, aux: 3, phase: 2 }, // buf[3] != ':'
            ParseCursor { offset: 0, count: 0, scan: 8, aux: 8, phase: 2 }, // scan <= aux
        ];
        for mut fc in forged_cursors {
            assert_eq!(parse_headers_resume(sample, &mut slots, &mut fc), Err(Error::Invalid));
            assert_eq!(fc, ParseCursor::default());
        }
    }

    #[test]
    fn parse_response_resume_and_secure_resume_full_matrix() {
        let valid_cases: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nX-Req-Id: abc\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
            b"\r\nHTTP/1.1 200 Very Long Reason Phrase That Spans Multiple SWAR Words For Testing\r\nX-One:   spaced   \r\nContent-Length: 3\r\n\r\nabc",
        ];

        let cfg = SecureConfig::default();
        let mut rng = 0x1234_5678_9abc_def0u64;

        for &buf in valid_cases {
            let mut single = Response::default();
            let single_n = parse_response(buf, &mut single).unwrap();
            let mut sec_single = Response::default();
            let sec_single_st = parse_response_secure(buf, &mut sec_single, &cfg).unwrap();

            // 1. Byte-by-byte trickle for syntax resume.
            let mut out = Response::default();
            let mut cur = ParseCursor::default();
            let mut got_n = None;
            for i in 0..=buf.len() {
                match parse_response_resume(&buf[..i], &mut out, &mut cur) {
                    Ok(n) => {
                        assert_eq!(cur, ParseCursor::default());
                        got_n = Some(n);
                        break;
                    }
                    Err(Error::Incomplete) => {}
                    Err(e) => panic!("syntax trickle err {:?} at {} for {:?}", e, i, buf),
                }
            }
            assert_eq!(got_n, Some(single_n));
            assert_eq!(out, single);

            // 2. Byte-by-byte trickle for secure resume & secure_default_resume.
            let mut sec_out = Response::default();
            let mut sec_cur = ParseCursor::default();
            let mut got_st = None;
            for i in 0..=buf.len() {
                match parse_response_secure_resume(&buf[..i], &mut sec_out, &mut sec_cur, &cfg) {
                    Ok(SecureResponseStatus::Complete(o)) => {
                        assert_eq!(sec_cur, ParseCursor::default());
                        got_st = Some(SecureResponseStatus::Complete(o));
                        break;
                    }
                    Ok(SecureResponseStatus::Partial) => {}
                    Err(e) => panic!("secure trickle err {:?} at {} for {:?}", e, i, buf),
                }
            }
            assert_eq!(got_st, Some(sec_single_st));
            assert_eq!(sec_out, sec_single);

            let mut def_out = Response::default();
            let mut def_cur = ParseCursor::default();
            assert_eq!(
                parse_response_secure_default_resume(buf, &mut def_out, &mut def_cur).unwrap(),
                sec_single_st
            );
            assert_eq!(def_cur, ParseCursor::default());
            assert_eq!(def_out, sec_single);

            // 3. Random chunk splits.
            for _ in 0..10 {
                let mut r_out = Response::default();
                let mut r_cur = ParseCursor::default();
                let mut pos = 0usize;
                let mut res = None;
                while pos < buf.len() {
                    let step = 1 + (lcg(&mut rng) as usize % 7);
                    pos = (pos + step).min(buf.len());
                    match parse_response_secure_resume(&buf[..pos], &mut r_out, &mut r_cur, &cfg) {
                        Ok(SecureResponseStatus::Complete(o)) => {
                            assert_eq!(r_cur, ParseCursor::default());
                            res = Some(SecureResponseStatus::Complete(o));
                            break;
                        }
                        Ok(SecureResponseStatus::Partial) => {}
                        Err(e) => panic!("random split err {:?} for {:?}", e, buf),
                    }
                }
                assert_eq!(res, Some(sec_single_st));
                assert_eq!(r_out, sec_single);
            }
        }
    }

    #[test]
    fn parse_response_resume_monotonic_scan_and_forged_cursors() {
        // Verify monotonic cursor.scan across reason phrase (phase 4),
        // header name (phase 1), and header value (phase 2).
        let msg = b"HTTP/1.1 200 ReasonPhraseLongEnoughToCheckMonotonicScan\r\nX-Long-Header-Name: SomeLongHeaderValueForScanCheck\r\n\r\n";
        let mut out = Response::default();
        let mut cur = ParseCursor::default();

        let mut saw_phase4 = false;
        let mut saw_phase1 = false;
        let mut saw_phase2 = false;
        let mut prev_scan_p4 = 0u32;
        let mut prev_scan_p1 = 0u32;
        let mut prev_scan_p2 = 0u32;

        for i in 1..=msg.len() {
            match parse_response_resume(&msg[..i], &mut out, &mut cur) {
                Ok(n) => {
                    assert_eq!(n, msg.len());
                    assert_eq!(cur, ParseCursor::default());
                    break;
                }
                Err(Error::Incomplete) => match cur.phase {
                    4 => {
                        if saw_phase4 {
                            assert!(cur.scan >= prev_scan_p4, "phase 4 scan regressed: {} -> {}", prev_scan_p4, cur.scan);
                        }
                        saw_phase4 = true;
                        prev_scan_p4 = cur.scan;
                    }
                    1 => {
                        if saw_phase1 {
                            assert!(cur.scan >= prev_scan_p1, "phase 1 scan regressed: {} -> {}", prev_scan_p1, cur.scan);
                        }
                        saw_phase1 = true;
                        prev_scan_p1 = cur.scan;
                    }
                    2 => {
                        if saw_phase2 {
                            assert!(cur.scan >= prev_scan_p2, "phase 2 scan regressed: {} -> {}", prev_scan_p2, cur.scan);
                        }
                        saw_phase2 = true;
                        prev_scan_p2 = cur.scan;
                    }
                    0 => {}
                    other => panic!("unexpected phase {}", other),
                },
                Err(e) => panic!("unexpected err {:?} at {}", e, i),
            }
        }
        assert!(saw_phase4 && saw_phase1 && saw_phase2);
        assert_eq!(out.code, 200);
        assert_eq!(out.reason_slice(msg), b"ReasonPhraseLongEnoughToCheckMonotonicScan");
        assert_eq!(out.get_header(msg, b"x-long-header-name"), Some(b"SomeLongHeaderValueForScanCheck".as_slice()));

        // Forged cursors in syntax and secure response resume.
        let sample = b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n";
        let cfg = SecureConfig::default();
        let forged = [
            ParseCursor { offset: 0, count: 0, scan: 0, aux: 0, phase: 3 },
            ParseCursor { offset: 0, count: 0, scan: 0, aux: 0, phase: 5 },
            ParseCursor { offset: 0, count: 1, scan: 0, aux: 0, phase: 0 },
            ParseCursor { offset: 999, count: 0, scan: 0, aux: 0, phase: 0 },
            ParseCursor { offset: 13, count: 0, scan: 13, aux: (2 << 16) | 200, phase: 4 }, // bad version
            ParseCursor { offset: 13, count: 0, scan: 13, aux: (1 << 16) | 1000, phase: 4 }, // bad code
            ParseCursor { offset: 5, count: 0, scan: 5, aux: (1 << 16) | 200, phase: 4 }, // offset < 13
            ParseCursor { offset: 13, count: 0, scan: 10, aux: (1 << 16) | 200, phase: 4 }, // scan < offset
            ParseCursor { offset: 14, count: 0, scan: 14, aux: (1 << 16) | 200, phase: 4 }, // buf[13] != ' '
            ParseCursor { offset: 17, count: 49, scan: 0, aux: 0, phase: 0 }, // count > N
        ];
        for fc in forged {
            let mut r1 = Response::default();
            let mut c1 = fc;
            assert_eq!(parse_response_resume(sample, &mut r1, &mut c1), Err(Error::Invalid), "syntax forged {:?}", fc);
            assert_eq!(c1, ParseCursor::default());
            assert_eq!(r1, Response::default());

            let mut r2 = Response::default();
            let mut c2 = fc;
            assert_eq!(
                parse_response_secure_resume(sample, &mut r2, &mut c2, &cfg),
                Err(SecureError::Parse(ParseError::Invalid)),
                "secure forged {:?}",
                fc
            );
            assert_eq!(c2, ParseCursor::default());
            assert_eq!(r2, Response::default());
        }
    }

    #[test]
    fn parse_response_secure_resume_enforces_all_secure_config_rules() {
        let cfg = SecureConfig::default();

        fn assert_response_reset<const N: usize>(r: &ResponseN<N>) {
            assert_eq!(r.count, 0);
            assert_eq!(r.code, 0);
            assert_eq!(r.version, 0);
            assert_eq!(r.reason, Span::default());
        }

        // Framing rejections & reset.
        let framing_cases: &[(&[u8], SecureError)] = &[
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::ContentLengthAndTransferEncoding),
            (b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n", SecureError::UnderscoreInHeaderName),
        ];
        for &(buf, expected) in framing_cases {
            let mut out = Response::default();
            let mut cur = ParseCursor::default();
            let mut got_err = None;
            for i in 1..=buf.len() {
                match parse_response_secure_resume(&buf[..i], &mut out, &mut cur, &cfg) {
                    Ok(SecureResponseStatus::Partial) => {}
                    Ok(SecureResponseStatus::Complete(_)) => panic!("expected {:?} for {:?}", expected, buf),
                    Err(e) => {
                        got_err = Some(e);
                        break;
                    }
                }
            }
            assert_eq!(got_err, Some(expected), "{:?}", buf);
            assert_response_reset(&out);
            assert_eq!(cur, ParseCursor::default());
        }

        // strict_crlf checks (including trailing OWS before bare LF in header).
        let crlf_cases: &[&[u8]] = &[
            b"\nHTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\n\r\n",
            b"HTTP/1.1 200\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: 1   \n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\n",
        ];
        let lenient = SecureConfig::new().with_strict_crlf(false);
        for &buf in crlf_cases {
            let mut out = Response::default();
            let mut cur = ParseCursor::default();
            assert_eq!(parse_response_secure_resume(buf, &mut out, &mut cur, &cfg), Err(SecureError::BareLineEnding));
            assert_response_reset(&out);
            assert_eq!(cur, ParseCursor::default());
            assert!(matches!(
                parse_response_secure_resume(buf, &mut out, &mut cur, &lenient),
                Ok(SecureResponseStatus::Complete(_))
            ));
            assert_eq!(cur, ParseCursor::default());
        }

        // max_leading_empty_lines.
        let mut out = Response::default();
        let mut cur = ParseCursor::default();
        assert_eq!(
            parse_response_secure_resume(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", &mut out, &mut cur, &cfg),
            Err(SecureError::TooManyLeadingEmptyLines)
        );
        assert_eq!(cur, ParseCursor::default());

        // max_head (incomplete > max_head -> TooLarge; small head + huge body -> Complete).
        let small_head = SecureConfig::new().with_max_head(64);
        let mut big_inc = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big_inc.resize(80, b'a');
        assert_eq!(parse_response_secure_resume(&big_inc[..40], &mut out, &mut cur, &small_head), Ok(SecureResponseStatus::Partial));
        assert_eq!(parse_response_secure_resume(&big_inc, &mut out, &mut cur, &small_head), Err(SecureError::TooLarge));
        assert_response_reset(&out);
        assert_eq!(cur, ParseCursor::default());

        // max_headers.
        let max_one = SecureConfig::new().with_max_headers(1);
        assert_eq!(
            parse_response_secure_resume(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n", &mut out, &mut cur, &max_one),
            Err(SecureError::TooLarge)
        );
        assert_response_reset(&out);
        assert_eq!(cur, ParseCursor::default());
    }
}

#[cfg(test)]
mod wave_b2_h3_tests {
    use super::*;
    use marbhttp_header_secure::{
        validate_preparsed_request_headers, validate_preparsed_response_headers,
        Header as SecHeader, ParseError as SecParseError, SecureConfig, SecureError,
        SecureMetadata, SecureResponseStatus, SecureStatus,
    };

    fn extract_req_meta(r: Result<SecureStatus, SecureError>) -> Result<SecureMetadata, SecureError> {
        match r {
            Ok(SecureStatus::Complete(o)) => Ok(SecureMetadata {
                content_length: o.content_length,
                is_chunked: o.is_chunked,
                host: o.host,
                upgrade: o.upgrade,
                h2c_upgrade: o.h2c_upgrade,
            }),
            Ok(SecureStatus::Partial) => panic!("unexpected Partial"),
            Err(e) => Err(e),
        }
    }

    fn extract_resp_meta(r: Result<SecureResponseStatus, SecureError>) -> Result<SecureMetadata, SecureError> {
        match r {
            Ok(SecureResponseStatus::Complete(o)) => Ok(SecureMetadata {
                content_length: o.content_length,
                is_chunked: o.is_chunked,
                host: None,
                upgrade: o.upgrade,
                h2c_upgrade: o.h2c_upgrade,
            }),
            Ok(SecureResponseStatus::Partial) => panic!("unexpected Partial"),
            Err(e) => Err(e),
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn encode_decode_hdr_res_roundtrip_and_sentinels() {
        use crate::simd::{decode_hdr_res, encode_hdr_res};
        // Error sentinels never collide with Ok encodings.
        assert_eq!(encode_hdr_res(Err(Error::Incomplete)), u64::MAX);
        assert_eq!(encode_hdr_res(Err(Error::Invalid)), u64::MAX - 1);
        assert_eq!(encode_hdr_res(Err(Error::TooManyHeaders)), u64::MAX - 2);
        let mut dummy = [Header::default(); 1];
        assert_eq!(
            unsafe { decode_hdr_res::<false>(u64::MAX, b"", 1, dummy.as_mut_ptr(), 1, None) },
            Err(Error::Incomplete),
        );
        assert_eq!(
            unsafe { decode_hdr_res::<false>(u64::MAX - 1, b"", 1, dummy.as_mut_ptr(), 1, None) },
            Err(Error::Invalid),
        );
        assert_eq!(
            unsafe { decode_hdr_res::<false>(u64::MAX - 2, b"", 1, dummy.as_mut_ptr(), 1, None) },
            Err(Error::TooManyHeaders),
        );

        // Round-trip (end, rem, all_crlf, has_underscore) across boundary values.
        for &end in &[0usize, 1, 64, 4096, crate::simd::MAX_TOTAL] {
            for &rem in &[0usize, 1, 48, 0x1fff_ffff] {
                for &all_crlf in &[false, true] {
                    for &has_us in &[false, true] {
                        let enc = encode_hdr_res(Ok((end, rem, all_crlf, has_us)));
                        assert!(enc < u64::MAX - 2, "Ok encoding collided with sentinel");
                        assert_eq!((enc as u32) as usize, end);
                        assert_eq!(((enc >> 32) & 0x1fff_ffff) as usize, rem);
                        assert_eq!(((enc >> 61) & 1) != 0, has_us);
                        assert_eq!((enc >> 62) != 0, all_crlf);
                    }
                }
            }
        }
    }

    #[test]
    fn underscore_name_vs_value_and_block_boundaries() {
        for &strict_us in &[true, false] {
            let cfg = SecureConfig::new().with_strict_no_underscores(strict_us);

            // 1. Underscores only in header values (including right after ':') must match preparsed validation.
            let val_us_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A:_underscore_val\r\nCookie: a_b=c_d; e_f=g_h\r\nUser-Agent: ua_1_2_3\r\n\r\n";
            let mut req_out = Request::default();
            let fused_res = extract_req_meta(parse_request_secure(val_us_req, &mut req_out, &cfg));
            let mut norm_out = Request::default();
            let n = parse_request(val_us_req, &mut norm_out).unwrap();
            let sec_hdrs: Vec<SecHeader> = norm_out.headers[..norm_out.count]
                .iter()
                .map(|h| SecHeader { name: h.name, value: h.value })
                .collect();
            let expected = validate_preparsed_request_headers(
                val_us_req,
                &sec_hdrs,
                &cfg,
                Some(norm_out.path),
                norm_out.version,
                Some(norm_out.method),
            );
            assert_eq!(fused_res, expected);
            assert_eq!(n, val_us_req.len());

            // Verify AVX2 has_underscore bit (bit 61) is 0 when underscores are only in values,
            // and verify SSE4.2 fused request entry matches preparsed validation.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if has_sse42() {
                    let mut s_out = Request::default();
                    let mut s_fs = FramingState::new(&cfg);
                    let sn = unsafe { crate::simd::x86::parse_request_sse42_fused(val_us_req, &mut s_out, &mut s_fs) }.unwrap();
                    assert_eq!(sn, val_us_req.len());
                    assert_eq!(s_fs.finish(val_us_req, Some(s_out.method), Some(s_out.path), s_out.version, None), expected);
                }
                if has_avx2() {
                    let mut hdrs = [Header::default(); 16];
                    let r = unsafe {
                        crate::simd::x86::avx2_parse_headers_into::<true>(
                            val_us_req,
                            16,
                            hdrs.as_mut_ptr(),
                            hdrs.len(),
                        )
                    };
                    assert!(r < u64::MAX - 2);
                    assert_eq!((r >> 61) & 1, 0, "value underscores must not set has_underscore");
                }
            }

            // 2. Underscores in header names at offsets spanning 32B and 64B block boundaries.
            for pad_len in 0..=70usize {
                let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
                req.resize(req.len() + pad_len, b'p');
                req.extend_from_slice(b"\r\nX_Custom: v\r\n\r\n");

                let mut f_out = Request::default();
                let f_res = extract_req_meta(parse_request_secure(&req, &mut f_out, &cfg));

                let mut n_out = Request::default();
                parse_request(&req, &mut n_out).unwrap();
                let sh: Vec<SecHeader> = n_out.headers[..n_out.count]
                    .iter()
                    .map(|h| SecHeader { name: h.name, value: h.value })
                    .collect();
                let exp = validate_preparsed_request_headers(
                    &req,
                    &sh,
                    &cfg,
                    Some(n_out.path),
                    n_out.version,
                    Some(n_out.method),
                );
                assert_eq!(f_res, exp, "req parity failed at pad_len={pad_len}, strict_us={strict_us}");
                if strict_us {
                    assert_eq!(f_res, Err(SecureError::UnderscoreInHeaderName));
                }

                // Also test obscured security header name (Content_Length) under both strict=true and strict=false.
                let mut req_smug = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
                req_smug.resize(req_smug.len() + pad_len, b'q');
                req_smug.extend_from_slice(b"\r\nContent_Length: 5\r\n\r\n");
                let mut f_smug = Request::default();
                assert_eq!(
                    parse_request_secure(&req_smug, &mut f_smug, &cfg),
                    Err(SecureError::UnderscoreInHeaderName),
                    "obscured Content_Length must be rejected at pad_len={pad_len}, strict_us={strict_us}",
                );
            }

            // 3. Long header name spanning > 64 bytes with underscore in first or second block.
            for us_pos in [0usize, 31, 32, 63, 64, 65] {
                let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
                let mut name = vec![b'a'; 72];
                name[us_pos] = b'_';
                req.extend_from_slice(&name);
                req.extend_from_slice(b": ok\r\n\r\n");

                let mut f_out = Request::default();
                let f_res = extract_req_meta(parse_request_secure(&req, &mut f_out, &cfg));
                let mut n_out = Request::default();
                parse_request(&req, &mut n_out).unwrap();
                let sh: Vec<SecHeader> = n_out.headers[..n_out.count]
                    .iter()
                    .map(|h| SecHeader { name: h.name, value: h.value })
                    .collect();
                let exp = validate_preparsed_request_headers(
                    &req,
                    &sh,
                    &cfg,
                    Some(n_out.path),
                    n_out.version,
                    Some(n_out.method),
                );
                assert_eq!(f_res, exp, "long name underscore parity failed at us_pos={us_pos}");

                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                if has_avx2() {
                    let mut hdrs = [Header::default(); 8];
                    let r = unsafe {
                        crate::simd::x86::avx2_parse_headers_into::<true>(
                            &req,
                            16,
                            hdrs.as_mut_ptr(),
                            hdrs.len(),
                        )
                    };
                    assert!(r < u64::MAX - 2);
                    assert_eq!((r >> 61) & 1, 1, "name underscore at {us_pos} must set has_underscore");
                }
            }

            // 4. Response parity with value underscores and name underscores.
            let resp_val_us = b"HTTP/1.1 200 OK\r\nServer: mh_1\r\nSet-Cookie: sid_1=abc_def\r\nContent-Length: 0\r\n\r\n";
            let mut r_out = Response::default();
            let rf = extract_resp_meta(parse_response_secure(resp_val_us, &mut r_out, &cfg));
            let mut rn_out = Response::default();
            parse_response(resp_val_us, &mut rn_out).unwrap();
            let rsh: Vec<SecHeader> = rn_out.headers[..rn_out.count]
                .iter()
                .map(|h| SecHeader { name: h.name, value: h.value })
                .collect();
            let rexp = validate_preparsed_response_headers(resp_val_us, &rsh, &cfg, rn_out.version, Some(rn_out.code));
            assert_eq!(rf, rexp);

            let resp_name_us = b"HTTP/1.1 200 OK\r\nX_Resp: 1\r\nContent-Length: 0\r\n\r\n";
            let mut r_out2 = Response::default();
            let rf2 = extract_resp_meta(parse_response_secure(resp_name_us, &mut r_out2, &cfg));
            let mut rn_out2 = Response::default();
            parse_response(resp_name_us, &mut rn_out2).unwrap();
            let rsh2: Vec<SecHeader> = rn_out2.headers[..rn_out2.count]
                .iter()
                .map(|h| SecHeader { name: h.name, value: h.value })
                .collect();
            let rexp2 = validate_preparsed_response_headers(resp_name_us, &rsh2, &cfg, rn_out2.version, Some(rn_out2.code));
            assert_eq!(rf2, rexp2);
        }
    }

    #[test]
    fn request_line_long_paths_and_truncation_parity() {
        // Covers path lengths 15, 16, 17, 63, 64, 65, 80, invalid bytes in both <16 and >=16,
        // and truncated requests (verifying Error::Invalid beats Error::Incomplete).
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for &plen in &[1usize, 15, 16, 17, 31, 32, 63, 64, 65, 80] {
            let mut req = b"GET ".to_vec();
            req.push(b'/');
            req.resize(req.len() + plen - 1, b'a');
            req.extend_from_slice(b" HTTP/1.1\r\nHost: x\r\n\r\n");
            cases.push(req);
        }
        // Invalid control and high bytes in prefix (<16) and tail (>=16).
        for &bad_pos in &[0usize, 7, 15, 16, 17, 63, 64, 79] {
            for &bad_byte in &[0x00u8, 0x1f, 0x7f, 0x80, 0xff] {
                let mut req = b"GET ".to_vec();
                let mut path = vec![b'a'; 80];
                path[0] = b'/';
                path[bad_pos] = bad_byte;
                req.extend_from_slice(&path);
                req.extend_from_slice(b" HTTP/1.1\r\nHost: x\r\n\r\n");
                cases.push(req);
            }
        }
        // Truncated requests with valid and invalid prefixes.
        cases.push(b"GET /valid-prefix-no-space".to_vec());
        cases.push(b"GET /bad\x01prefix-no-space".to_vec());
        cases.push(b"GET /bad\x80prefix-no-space".to_vec());
        cases.push(b"GET /valid-prefix-16-bytes-and-bad\x01tail".to_vec());
        cases.push(b"GET /valid-prefix-16-bytes-and-bad\xfftail".to_vec());
        cases.push(b"GET /0123456789abcde".to_vec()); // exact 16B truncated
        cases.push(b"GET ".to_vec()); // empty path truncated

        for buf in &cases { let _ = test_support::assert_all_req_tiers(buf, false); }
    }

    #[test]
    fn header_scan_long_names_control_lanes_and_mixed_crlf_parity() {
        let cfg = SecureConfig::new().with_strict_crlf(true);
        // 1. Long header names (>=16B) with invalid non-tchar '(' or high byte in prefix, both complete and truncated.
        let bad_long_names: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nX-Long-Name-With(Paren: val\r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-Long-Name-With\x80High: val\r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-Long-Name-With(Paren-Truncated-No-Colon-At-All-Here",
            b"GET / HTTP/1.1\r\nX-Long-Name-With\xffHigh-Truncated-No-Colon-At-All-Here",
        ];
        for &buf in bad_long_names {
            let mut s_out = Request::default();
            let s_res = scalar_parse_request(buf, &mut s_out);
            assert_eq!(s_res, Err(Error::Invalid));
            let mut d_out = Request::default();
            assert_eq!(parse_request(buf, &mut d_out), Err(Error::Invalid));
        }

        // 2. Control bytes at every lane 0..16 inside a header value.
        for lane in 0..16usize {
            let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: ".to_vec();
            let mut val = vec![b'v'; 32];
            val[lane] = 0x07;
            req.extend_from_slice(&val);
            req.extend_from_slice(b"\r\n\r\n");
            let mut d_out = Request::default();
            assert_eq!(parse_request(&req, &mut d_out), Err(Error::Invalid), "lane={lane}");
        }

        // 3. Mixed CRLF/LF in fused mode must report BareLineEnding, and syntax error on later header must outrank framing error.
        let mixed = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-One: 1\nX-Two: 2\r\n\r\n";
        let mut out = Request::default();
        assert_eq!(parse_request_secure(mixed, &mut out, &cfg), Err(SecureError::BareLineEnding));

        let syntax_after_framing = b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Bad: \x01\r\n\r\n";
        let mut out2 = Request::default();
        assert_eq!(
            parse_request_secure(syntax_after_framing, &mut out2, &cfg),
            Err(SecureError::Parse(SecParseError::Invalid)),
        );
    }

    #[test]
    fn runtime_dispatch_floor_upgrades_and_matches_scalar() {
        let req = b"GET /api/v1/items?limit=10 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\nConnection: keep-alive\r\nX-Request-Id: 1234567890abcdef1234567890abcdef\r\n\r\n";
        let mut s_out = Request::default();
        let s_n = scalar_parse_request(req, &mut s_out).unwrap();
        let mut d_out = Request::default();
        let d_n = parse_request(req, &mut d_out).unwrap();
        assert_eq!(d_n, s_n);
        assert_eq!(d_out, s_out);

        // Standalone parse_headers dispatch parity.
        let hdr_buf = &req[37..];
        let mut h_out = [Header::default(); 8];
        let (hn, hcount) = parse_headers(hdr_buf, &mut h_out).unwrap();
        assert_eq!(hn, hdr_buf.len());
        assert_eq!(hcount, 4);

        // On x86_64/x86 with runtime AVX2 available, verify feature_bits() reports FEAT_AVX2
        // even when compiled with -C target-cpu=x86-64-v2 (-C target-feature=+sse4.2).
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if has_avx2() {
                assert_ne!(
                    crate::simd::feature_bits() & crate::simd::FEAT_AVX2,
                    0,
                    "feature_bits() must detect runtime AVX2 for dispatch-floor upgrade",
                );
            }
        }
    }
}
