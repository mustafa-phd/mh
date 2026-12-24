//! marbhttp-header span API: strict-level syntax validation with offset headers.
//!
//! # Normal span request & response parsing
//! ```
//! use marbhttp_header::span::{parse_request, parse_response, Request, Response};
//! let (req_raw, mut req) = (b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n", Request::default());
//! assert_eq!((parse_request(req_raw, &mut req), req.method_slice(req_raw), req.path_slice(req_raw)), (Ok(req_raw.len()), b"GET".as_slice(), b"/health".as_slice()));
//! let (resp_raw, mut resp) = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Response::default());
//! assert_eq!((parse_response(resp_raw, &mut resp), resp.code, resp.reason_slice(resp_raw)), (Ok(resp_raw.len() - 2), 200, b"OK".as_slice()));
//! ```
//! # Opt-in leniency with `SpanConfig`
//! ```
//! use marbhttp_header::span::{parse_response_with_config, Response, SpanConfig};
//! let (raw, mut resp) = (b"HTTP/1.1 200 OK\r\nServer : upstream\r\n\r\n", Response::default());
//! assert_eq!(parse_response_with_config(raw, &mut resp, &SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true)), Ok(raw.len()));
//! assert_eq!(resp.get_header(raw, b"Server"), Some(b"upstream".as_slice()));
//! ```
//! # Secure request & response parsing (untrusted input)
//! ```
//! use marbhttp_header::span::{parse_request_secure_default, parse_response_secure_default, Request, Response, SecureResponseStatus, SecureStatus};
//! let (req_raw, mut req) = (b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello", Request::default());
//! let SecureStatus::Complete(ro) = parse_request_secure_default(req_raw, &mut req).unwrap() else { unreachable!() };
//! assert_eq!((ro.content_length, ro.should_keep_alive()), (Some(5), true));
//! let (resp_raw, mut resp) = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Response::default());
//! let SecureResponseStatus::Complete(so) = parse_response_secure_default(resp_raw, &mut resp).unwrap() else { unreachable!() };
//! assert_eq!((so.code, so.is_chunked), (200, true));
//! ```
//! # Resumable parsing across fragmented reads
//! ```
//! use marbhttp_header::span::{parse_request_resume, parse_request_secure_default_resume, Error, ParseCursor, Request, SecureStatus};
//! let (raw, mut req, mut cur) = (b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n", Request::default(), ParseCursor::default());
//! assert_eq!((parse_request_resume(&raw[..14], &mut req, &mut cur), parse_request_resume(raw, &mut req, &mut cur)), (Err(Error::Incomplete), Ok(raw.len())));
//! let (mut sreq, mut scur) = (Request::default(), ParseCursor::default());
//! assert_eq!(parse_request_secure_default_resume(&raw[..14], &mut sreq, &mut scur), Ok(SecureStatus::Partial));
//! assert!(matches!(parse_request_secure_default_resume(raw, &mut sreq, &mut scur), Ok(SecureStatus::Complete(_))));
//! ```

use crate::def_items;
def_items! {
    use crate::{def_err_enum, ensure};
    use core::{fmt, mem::MaybeUninit};
    pub use marbhttp_header_secure::{classify_known_header, uri, Header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader, Span};
    pub(crate) const MAX_HEADERS: usize = 48;
    macro_rules! def_msg_types {
        ($H:ident, $C:ident, $Alias:ident, $reset:ident, $reset_h:ident, ($($fdoc:literal, $f:ident : $ty:ty = $def:expr),*), ($($sl:ident : $sf:ident),*)) => {
            /// Parsed HTTP/1.x start-line metadata and header count without inline header storage.
            #[repr(C)] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct $H {
                /// Number of parsed headers stored in the accompanying header buffer.
                pub count: usize,
                $(#[doc = $fdoc] pub $f: $ty,)*
            }
            impl $H { $(/// Returns the corresponding byte slice from `b`.
            #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })* }
            /// Parsed HTTP/1.x message head with inline storage for up to `N` header spans.
            #[repr(C)] #[derive(Clone, Debug, PartialEq, Eq)] pub struct $C<const N: usize> {
                /// Number of active parsed headers in `headers[..count]`.
                pub count: usize,
                $(#[doc = $fdoc] pub $f: $ty,)*
                /// Inline fixed-capacity array of parsed header spans.
                pub headers: [Header; N],
            }
            /// Convenience alias with the default inline header capacity (`48`).
            pub type $Alias = $C<MAX_HEADERS>;
            impl<const N: usize> Default for $C<N> { fn default() -> Self { Self { count: 0, $($f: $def,)* headers: [Header::default(); N] } } }
            impl<const N: usize> $C<N> {
                /// Returns the active parsed header spans (`&self.headers[..self.count.min(N)]`).
                pub fn headers_slice(&self) -> &[Header] { &self.headers[..self.count.min(N)] }
                /// Iterates over `(name, value)` byte slices for all parsed headers.
                #[inline] pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> { HeadersIter { headers: self.headers_slice().iter(), buf } }
                /// Finds the first header value matching `name` (ASCII case-insensitive), returning `None` if absent or spans are out of bounds.
                #[inline] pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> { get_header_in(self.headers_slice(), buf, name) }
                /// Iterates over all header values matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers.
                #[inline] pub fn get_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> { get_headers_in(self.headers_slice(), buf, name) }
                /// Alias for [`Self::get_all`] iterating over all header values matching `name` (ASCII case-insensitive).
                #[inline] pub fn headers_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> { self.get_all(buf, name) }
                /// Builds a stack-allocated O(1) [`HeaderIndex`] over the parsed headers referencing `buf`.
                #[inline] pub fn header_index(&self, buf: &[u8]) -> HeaderIndex { HeaderIndex::from_headers(buf, self.headers_slice()) }
                /// Returns `(name, value)` byte slices for active header `i`, panicking if `i >= self.count`.
                pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) { let h = self.headers[..self.count][i]; (h.name.as_slice(buf), h.value.as_slice(buf)) }
                /// Checked variant of [`Self::header_slice`] returning `None` if `i >= self.count` or spans are out of bounds.
                pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> { let h = self.headers.get(..self.count)?.get(i)?; Some((h.name.get(buf)?, h.value.get(buf)?)) }
                #[inline(always)] pub(crate) fn head(&self) -> $H { $H { count: self.count, $($f: self.$f,)* } }
                #[inline(always)] pub(crate) fn apply_head(&mut self, h: $H) { self.count = h.count; $(self.$f = h.$f;)* }
                #[inline(always)] pub(crate) fn apply_head_clear(&mut self, h: $H) { let old = self.count.min(N); self.apply_head(h); if h.count < old { clear_headers_tail(&mut self.headers[h.count..old]); } }
                $(/// Returns the corresponding byte slice from `b`.
                #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })*
            }
            #[inline(always)] pub(crate) fn $reset_h(out: &mut $H) { *out = $H::default(); }
            pub(crate) fn $reset<const N: usize>(out: &mut $C<N>) { out.apply_head_clear($H::default()); }
        };
    }
    #[cold] #[inline(never)] fn clear_headers_tail(s: &mut [Header]) { s.fill(Header::default()); }
    def_msg_types!(RequestHead, RequestN, Request, reset_request, reset_request_head, ("Span of the HTTP request method.", method: Span = Span::default(), "Span of the HTTP request target/path.", path: Span = Span::default(), "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0), (method_slice: method, path_slice: path));
    impl RequestHead {
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] using strict RFC 3986 rules.
        #[inline] pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target(buf, self.path) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
    }
    impl<const N: usize> RequestN<N> {
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] using strict RFC 3986 rules.
        #[inline] pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target(buf, self.path) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
        /// Finds the first `Host` header span and parses it into a zero-copy [`uri::Authority`].
        #[inline] pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
            let h = self.headers_slice().iter().find(|h| h.name.len == 4 && h.name.get(buf).is_some_and(|n| n.eq_ignore_ascii_case(b"host")))?;
            Some(uri::parse_authority(buf, h.value))
        }
    }
    def_msg_types!(ResponseHead, ResponseN, Response, reset_response, reset_response_head, ("Span of the HTTP response reason phrase.", reason: Span = Span::default(), "Three-digit HTTP status code.", code: u16 = 0, "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0), (reason_slice: reason));
    /// Double-ended iterator over `(name, value)` byte slices of parsed headers.
    #[derive(Clone, Debug)] pub struct HeadersIter<'a> { headers: core::slice::Iter<'a, Header>, buf: &'a [u8] }
    impl<'a> HeadersIter<'a> {
        /// Creates a [`HeadersIter`] over a dynamic slice of parsed [`Header`] spans referencing `buf`.
        #[inline] pub fn new(headers: &'a [Header], buf: &'a [u8]) -> Self { Self { headers: headers.iter(), buf } }
    }
    impl<'a> Iterator for HeadersIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> { self.headers.next().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf))) }
        #[inline] fn size_hint(&self) -> (usize, Option<usize>) { self.headers.size_hint() }
    }
    impl DoubleEndedIterator for HeadersIter<'_> { #[inline] fn next_back(&mut self) -> Option<Self::Item> { self.headers.next_back().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf))) } }
    impl ExactSizeIterator for HeadersIter<'_> { #[inline] fn len(&self) -> usize { self.headers.len() } }
    impl core::iter::FusedIterator for HeadersIter<'_> {}
    /// Double-ended O(1)-per-step iterator over all header value slices matching a header name (ASCII case-insensitive).
    #[derive(Clone, Debug)]
    pub struct HeaderValuesIter<'a, 'n> {
        headers: core::slice::Iter<'a, Header>,
        buf: &'a [u8],
        name: &'n [u8],
        lf: u8,
        lt: u8,
    }
    #[inline(always)] fn match_header_span<'a>(h: &Header, buf: &'a [u8], name: &[u8], lf: u8, lt: u8) -> Option<&'a [u8]> {
        let nlen = name.len();
        if h.name.len as usize != nlen { return None; }
        if nlen == 0 { return h.value.get(buf); }
        let off = h.name.off as usize;
        if off.checked_add(nlen)? > buf.len() { return None; }
        // SAFETY: `off + nlen <= buf.len()` and `nlen >= 1`.
        let (nb, last) = unsafe {
            let nb = buf.get_unchecked(off..off + nlen);
            (nb, *nb.get_unchecked(nlen - 1))
        };
        if (last | lf) != lt { return None; }
        if nlen > 1 && !crate::lazy::name_eq_ci_unchecked(nb, name) { return None; }
        h.value.get(buf)
    }
    impl<'a> HeaderValuesIter<'a, '_> {
        #[inline(always)]
        fn match_hdr(&self, h: &Header) -> Option<&'a [u8]> { match_header_span(h, self.buf, self.name, self.lf, self.lt) }
    }
    impl<'a> Iterator for HeaderValuesIter<'a, '_> {
        type Item = &'a [u8];
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            while let Some(h) = self.headers.next() { if let Some(v) = self.match_hdr(h) { return Some(v); } }
            None
        }
        #[inline] fn size_hint(&self) -> (usize, Option<usize>) { (0, Some(self.headers.len())) }
    }
    impl DoubleEndedIterator for HeaderValuesIter<'_, '_> {
        #[inline] fn next_back(&mut self) -> Option<Self::Item> {
            while let Some(h) = self.headers.next_back() { if let Some(v) = self.match_hdr(h) { return Some(v); } }
            None
        }
    }
    impl core::iter::FusedIterator for HeaderValuesIter<'_, '_> {}
    /// Iterates over all header values matching `name` (ASCII case-insensitive) in a dynamic header slice.
    #[inline] pub fn get_headers_in<'a, 'n>(headers: &'a [Header], buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> {
        let (lf, lt) = if name.is_empty() { (0, 0) } else { crate::lazy::fold_byte(name[name.len() - 1]) };
        HeaderValuesIter { headers: headers.iter(), buf, name, lf, lt }
    }
    def_err_enum!(
        /// Syntax error returned by the span HTTP/1.x parser APIs.
        pub enum Error { Incomplete => "incomplete HTTP message", Invalid => "invalid HTTP syntax", TooManyHeaders => "too many HTTP headers" }
    );
    pub(crate) const CUR_NON_CRLF: u8 = 1;
    pub(crate) const CUR_US: u8 = 2;
    pub(crate) const CUR_KNOWN_METHOD: u8 = 4;
    /// Opaque resumable parser cursor for incremental HTTP/1.x head parsing.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ParseCursor { pub(crate) offset: u32, pub(crate) count: u32, pub(crate) scan: u32, pub(crate) aux: u32, pub(crate) phase: u8, pub(crate) flags: u8 }
    impl ParseCursor {
        /// Creates a fresh cursor at the start of an HTTP message.
        #[inline(always)] pub const fn new() -> Self { Self { offset: 0, count: 0, scan: 0, aux: 0, phase: 0, flags: 0 } }
        /// Resets this cursor back to its initial state.
        #[inline(always)] pub fn reset(&mut self) { *self = Self::new(); }
        /// Returns `true` if no partial parse progress is stored in this cursor.
        #[inline(always)] pub const fn is_fresh(&self) -> bool { self.offset == 0 && self.count == 0 && self.scan == 0 && self.aux == 0 && self.phase == 0 && self.flags == 0 }
    }
    #[inline(always)] fn cur(offset: usize, count: usize, scan: usize, aux: usize, phase: u8) -> ParseCursor { ParseCursor { offset: offset as u32, count: count as u32, scan: scan as u32, aux: aux as u32, phase, flags: 0 } }
    #[inline(always)] pub(crate) fn headers_as_uninit_mut(headers: &mut [Header]) -> &mut [MaybeUninit<Header>] {
        // SAFETY: `Header` is `Copy` with identical layout to `MaybeUninit<Header>` and `headers` is uniquely borrowed.
        unsafe { core::slice::from_raw_parts_mut(headers.as_mut_ptr().cast(), headers.len()) }
    }
    /// Finds the first header value matching `name` (ASCII case-insensitive) in a dynamic header slice, returning `None` if absent or spans are out of bounds.
    #[inline] pub fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        let (lf, lt) = if name.is_empty() { (0, 0) } else { crate::lazy::fold_byte(name[name.len() - 1]) };
        headers.iter().find_map(|h| match_header_span(h, buf, name, lf, lt))
    }
    pub(crate) use crate::simd::{dispatch_parse, dispatch_parse_headers, dispatch_parse_response};
    pub(crate) use marbhttp_header_secure::{FramingState, HeadMeta};
    pub use marbhttp_header_secure::{ConnectionSignals, ParseError, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus};
    #[inline(always)] fn capped_head(b: &[u8]) -> &[u8] { &b[..b.len().min(crate::simd::MAX_TOTAL)] }
    #[inline(always)] fn cap_inc(e: Error, over: bool) -> Error { if e == Error::Incomplete && over { Error::Invalid } else { e } }
    #[inline(always)] fn parse_capped<T>(b: &[u8], o: &mut T, f: impl FnOnce(&[u8], &mut T) -> Result<usize, Error>, r: fn(&mut T)) -> Result<usize, Error> { f(capped_head(b), o).map_err(|e| { r(o); cap_inc(e, b.len() > crate::simd::MAX_TOTAL) }) }
    #[inline(always)] fn parse_uninit_headers<T>(h: &mut [MaybeUninit<Header>], f: impl FnOnce(&mut [MaybeUninit<Header>]) -> Result<(T, usize), Error>) -> Result<(T, &[Header]), Error> {
        // SAFETY: `assert!(n <= cap)` and `f` initialized the first `n` elements of `h`.
        let cap = h.len(); f(h).map(|(v, n)| { assert!(n <= cap); (v, unsafe { core::slice::from_raw_parts(h.as_ptr().cast::<Header>(), n) }) })
    }
    fn run_capped_resume<T>(b: &[u8], h: &mut T, c: &mut ParseCursor, r: fn(&mut T), f: impl FnOnce(&[u8], &mut T, &mut ParseCursor) -> Result<usize, Error>) -> Result<(usize, u8), Error> {
        match f(capped_head(b), h, c) { Ok(n) => { let fl = c.flags; *c = ParseCursor::default(); Ok((n, fl)) } Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete), Err(e) => { r(h); *c = ParseCursor::default(); Err(cap_inc(e, true)) } }
    }
    #[inline(always)] fn parse_headers_raw(b: &[u8], h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
        // SAFETY: `dispatch_parse_headers` verifies CPU features and respects `capped_head(b)` and `h` bounds.
        unsafe { dispatch_parse_headers(capped_head(b), h) }.map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
    }
    /// Parses a standalone HTTP/1.x header or trailer block into `o`, returning `(consumed, count)`.
    #[inline] pub fn parse_headers(b: &[u8], o: &mut [Header]) -> Result<(usize, usize), Error> { parse_headers_raw(b, headers_as_uninit_mut(o)) }
    /// Parses a standalone HTTP/1.x header block into uninitialized storage `o`.
    #[inline] pub fn parse_headers_uninit<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(o, |h| parse_headers_raw(b, h)) }
    /// Incrementally parses a standalone HTTP/1.x header block across fragmented reads.
    pub fn parse_headers_resume(b: &[u8], o: &mut [Header], c: &mut ParseCursor) -> Result<(usize, usize), Error> {
        if c.is_fresh() {
            match parse_headers(b, o) {
                Ok(r) => return Ok(r),
                Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => {}
                Err(e) => return Err(e),
            }
        }
        match crate::simd::dispatch_parse_headers_resume::<false>(capped_head(b), c.offset as usize, o, c, c.count as usize) { Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete), r => { *c = ParseCursor::default(); r.map_err(|e| cap_inc(e, true)) } }
    }
    macro_rules! define_span_config {
        ($($fdoc:literal, $f:ident / $s:ident),*; $edoc:literal, $e:ident / $es:ident) => {
            /// Opt-in leniency flags for the span HTTP/1.x parser APIs.
            #[non_exhaustive] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SpanConfig { $(#[doc = $fdoc] pub $f: bool,)* #[doc = $edoc] pub $e: bool }
            impl SpanConfig {
                /// Creates a strict `SpanConfig` with all leniency flags disabled.
                #[inline(always)] pub const fn new() -> Self { Self { $($f: false,)* $e: false } }
                $(/// Builder setter for the corresponding leniency flag.
                #[inline(always)] pub const fn $s(mut self, v: bool) -> Self { self.$f = v; self })*
                /// Builder setter for `allow_relaxed_header_values`.
                #[inline(always)] pub const fn $es(mut self, v: bool) -> Self { self.$e = v; self }
                #[inline(always)] const fn has_resp_hdr_flags(&self) -> bool { self.allow_spaces_after_header_name_in_responses || self.allow_obsolete_multiline_headers_in_responses || self.ignore_invalid_headers_in_responses }
                #[inline(always)] const fn has_header_body_leniency(&self, r: bool) -> bool { self.allow_relaxed_header_values || if r { self.has_resp_hdr_flags() } else { self.ignore_invalid_headers_in_requests } }
                #[inline(always)] const fn ignores_invalid_headers(&self, r: bool) -> bool { if r { self.ignore_invalid_headers_in_responses } else { self.ignore_invalid_headers_in_requests } }
                #[inline(always)] const fn from_secure_response(c: &SecureConfig) -> Self { Self::new().with_allow_spaces_after_header_name_in_responses(c.allow_spaces_after_header_name_in_responses).with_allow_multiple_spaces_in_response_status_delimiters(c.allow_multiple_spaces_in_response_status_delimiters).with_allow_relaxed_header_values(c.allow_relaxed_header_values) }
            }
            impl From<&crate::ParserConfig> for SpanConfig { #[inline] fn from(c: &crate::ParserConfig) -> Self { Self { $($f: c.$f,)* $e: false } } }
        };
    }
    define_span_config!(
        "Allow spaces/tabs between a response header name and `:`.", allow_spaces_after_header_name_in_responses / with_allow_spaces_after_header_name_in_responses,
        "Allow obsolete multiline (`obs-fold`) continuation headers in responses.", allow_obsolete_multiline_headers_in_responses / with_allow_obsolete_multiline_headers_in_responses,
        "Allow multiple spaces between request-line delimiters.", allow_multiple_spaces_in_request_line_delimiters / with_allow_multiple_spaces_in_request_line_delimiters,
        "Allow multiple spaces between response status-line delimiters.", allow_multiple_spaces_in_response_status_delimiters / with_allow_multiple_spaces_in_response_status_delimiters,
        "Allow leading whitespace before the first header name.", allow_space_before_first_header_name / with_allow_space_before_first_header_name,
        "Skip malformed header lines in responses instead of failing.", ignore_invalid_headers_in_responses / with_ignore_invalid_headers_in_responses,
        "Skip malformed header lines in requests instead of failing.", ignore_invalid_headers_in_requests / with_ignore_invalid_headers_in_requests;
        "Allow non-NUL/non-CR/non-LF control bytes in header values.", allow_relaxed_header_values / with_allow_relaxed_header_values
    );
    #[inline(always)] fn is_val_byte(b: u8, relaxed: bool) -> bool { if relaxed { b != 0 && b != b'\r' && b != b'\n' } else { b == b'\t' || (b >= 0x20 && b != 0x7f) } }
    #[inline(always)] fn consume_eol_scalar_meta(buf: &[u8], pos: usize) -> Result<(usize, bool), Error> { match buf.get(pos) { None => Err(Error::Incomplete), Some(b'\r') => match buf.get(pos + 1) { None => Err(Error::Incomplete), Some(b'\n') => Ok((pos + 2, true)), Some(_) => Err(Error::Invalid) }, Some(b'\n') => Ok((pos + 1, false)), Some(_) => Err(Error::Invalid) } }
}

/// Cold-path syntax diagnostics reporting the exact error kind and byte offset.
pub mod diagnostic {
    use super::{cur, is_val_byte, Error, Header, ParseCursor, Span, SpanConfig};
    use crate::{def_items, ensure};
    use core::{fmt, mem::MaybeUninit};
    def_items! {
        macro_rules! def_syntax_errors {
            ($($v:ident => ($m:literal, $c:ident)),* $(,)?) => {
                /// Classification of an HTTP/1.x syntax error reported by [`SyntaxDiagnostic`].
                #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SyntaxErrorKind { $(#[doc = $m] $v,)* }
                impl fmt::Display for SyntaxErrorKind { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str([$($m,)*][*self as usize]) } }
                impl DiagOutcome {
                    pub(crate) fn into_compat<T>(res: Result<T, Self>) -> crate::Result<T> {
                        const MAP: [crate::Error; 10] = [$(crate::Error::$c,)*];
                        match res { Ok(v) => Ok(crate::Status::Complete(v)), Err(Self::Incomplete) => Ok(crate::Status::Partial), Err(Self::Invalid(d)) => Err(MAP[d.kind as usize]) }
                    }
                }
            };
        }
        def_syntax_errors!(
            Method => ("invalid HTTP method", Token), Path => ("invalid HTTP request path", Token), Version => ("invalid HTTP version", Version),
            Status => ("invalid HTTP status code", Status), Reason => ("invalid HTTP reason phrase", Status), HeaderName => ("invalid HTTP header name", HeaderName),
            HeaderValue => ("invalid HTTP header value", HeaderValue), NewLine => ("invalid HTTP line ending", NewLine),
            TooManyHeaders => ("too many HTTP headers", TooManyHeaders), HeadTooLarge => ("HTTP head too large", HeaderName),
        );
        /// Detailed syntax error with classification and 0-based byte offset.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct SyntaxDiagnostic {
            /// Category of the syntax failure.
            pub kind: SyntaxErrorKind,
            /// Zero-based byte offset in the input buffer where the error occurred.
            pub offset: usize,
        }
        impl fmt::Display for SyntaxDiagnostic { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{} at byte offset {}", self.kind, self.offset) } }
        impl core::error::Error for SyntaxDiagnostic {}
        pub(crate) enum DiagOutcome { Incomplete, Invalid(SyntaxDiagnostic) }
        impl DiagOutcome { pub(super) fn into_err(self) -> Error { match self { Self::Incomplete => Error::Incomplete, Self::Invalid(d) if d.kind == SyntaxErrorKind::TooManyHeaders => Error::TooManyHeaders, Self::Invalid(_) => Error::Invalid } } }
        pub(crate) trait HeaderSink<'b> {
            const IS_DIAG: bool = false;
            fn cap(&self) -> usize; fn push(&mut self, b: &'b [u8], i: usize, n: Span, v: Span); fn fold(&mut self, b: &'b [u8], i: usize, p: usize, ve: usize);
            fn span_dst(&mut self) -> Option<&mut [MaybeUninit<Header>]> { None }
        }
        struct DiagSink(usize);
        impl<'b> HeaderSink<'b> for DiagSink { const IS_DIAG: bool = true; fn cap(&self) -> usize { self.0 } fn push(&mut self, _: &'b [u8], _: usize, _: Span, _: Span) {} fn fold(&mut self, _: &'b [u8], _: usize, _: usize, _: usize) {} }
        pub(super) struct SpanSink<'a>(pub &'a mut [MaybeUninit<Header>]);
        impl<'b> HeaderSink<'b> for SpanSink<'_> {
            fn cap(&self) -> usize { self.0.len() }
            fn push(&mut self, _: &'b [u8], i: usize, name: Span, value: Span) { self.0[i].write(Header { name, value }); }
            fn fold(&mut self, b: &'b [u8], i: usize, mut p: usize, ve: usize) {
                // SAFETY: `i == cnt - 1` was previously initialized by `push`.
                let prev = &mut unsafe { self.0[i].assume_init_mut() }.value;
                if prev.len == 0 { while p < ve && matches!(b[p], b' ' | b'\t') { p += 1; } *prev = Span { off: p as u32, len: (ve - p) as u32 }; }
                else if ve > prev.off as usize { prev.len = (ve - prev.off as usize) as u32; }
            }
            fn span_dst(&mut self) -> Option<&mut [MaybeUninit<Header>]> { Some(self.0) }
        }
        #[inline] fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome { DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset }) }
        fn expect_eol(b: &[u8], p: usize, non_eol: SyntaxErrorKind, bare_cr: SyntaxErrorKind) -> Result<usize, DiagOutcome> {
            match *b.get(p).ok_or(DiagOutcome::Incomplete)? { b'\n' => Ok(p + 1), b'\r' => match b.get(p + 1) { None => Err(DiagOutcome::Incomplete), Some(b'\n') => Ok(p + 2), Some(_) => Err(err(bare_cr, p + 1)) }, _ => Err(err(non_eol, p)) }
        }
        fn leading_empty(b: &[u8]) -> Result<usize, DiagOutcome> {
            let mut p = 0; while matches!(b.get(p), Some(b'\r' | b'\n')) { p = expect_eol(b, p, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?; }
            if p < b.len() { Ok(p) } else { Err(DiagOutcome::Incomplete) }
        }
        pub(crate) fn version(b: &[u8], p: usize) -> Result<(u8, usize), DiagOutcome> {
            for (i, &e) in b"HTTP/1.".iter().enumerate() { ensure!(*b.get(p + i).ok_or(DiagOutcome::Incomplete)? == e, err(SyntaxErrorKind::Version, p + i)); }
            match *b.get(p + 7).ok_or(DiagOutcome::Incomplete)? { c @ (b'0' | b'1') => Ok((c - b'0', p + 8)), _ => Err(err(SyntaxErrorKind::Version, p + 7)) }
        }
        fn scan_until(b: &[u8], mut p: usize, k: SyntaxErrorKind, bare_cr: SyntaxErrorKind, ok: impl Fn(u8) -> bool) -> Result<(usize, usize), DiagOutcome> {
            while let Some(&c) = b.get(p) { if matches!(c, b'\r' | b'\n') { return Ok((p, expect_eol(b, p, bare_cr, bare_cr)?)); } ensure!(ok(c), err(k, p)); p += 1; }
            Err(DiagOutcome::Incomplete)
        }
        fn skip_sp(b: &[u8], mut p: usize, multi: bool) -> usize { while multi && b.get(p) == Some(&b' ') { p += 1; } p }
        pub(crate) fn scalar_req_line(b: &[u8], multi: bool, utf8: bool) -> Result<(Span, Span, u8, usize), DiagOutcome> {
            let (mut p, mut sp) = (leading_empty(b)?, [Span::default(); 2]);
            let path_ok: fn(u8) -> bool = if utf8 { |c| crate::URI_MAP[c as usize] } else { |c| (33..=126).contains(&c) };
            for (i, (k, ok)) in [(SyntaxErrorKind::Method, (|c| crate::TOKEN_MAP[c as usize]) as fn(u8) -> bool), (SyntaxErrorKind::Path, path_ok)].into_iter().enumerate() {
                let st = p;
                loop {
                    let &c = b.get(p).ok_or(DiagOutcome::Incomplete)?;
                    if c == b' ' { ensure!(p != st && !(i == 1 && utf8 && core::str::from_utf8(&b[st..p]).is_err()), err(k, st)); sp[i] = Span { off: st as u32, len: (p - st) as u32 }; p = skip_sp(b, p + 1, multi); break; }
                    ensure!(ok(c), err(k, p)); p += 1;
                }
            }
            let (v, vp) = version(b, p)?; Ok((sp[0], sp[1], v, expect_eol(b, vp, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?))
        }
        pub(crate) fn scalar_resp_line(b: &[u8], multi: bool, rel: bool, diag_cr: bool) -> Result<(u8, u16, Span, usize), DiagOutcome> {
            let (v, mut p) = version(b, leading_empty(b)?)?;
            ensure!(*b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ', err(SyntaxErrorKind::Version, p));
            p = skip_sp(b, p + 1, multi);
            let mut code = 0u16;
            for i in 0..3 { let &c = b.get(p + i).ok_or(DiagOutcome::Incomplete)?; ensure!(c.is_ascii_digit(), err(SyntaxErrorKind::Status, p + i)); code = code * 10 + (c - b'0') as u16; }
            p += 3;
            let bcr = if diag_cr { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::Reason };
            if *b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ' { p = skip_sp(b, p + 1, multi); let (re, nx) = scan_until(b, p, SyntaxErrorKind::Reason, bcr, |c| is_val_byte(c, rel))?; Ok((v, code, Span { off: p as u32, len: (re - p) as u32 }, nx)) }
            else { Ok((v, code, Span { off: p as u32, len: 0 }, expect_eol(b, p, SyntaxErrorKind::Status, bcr)?)) }
        }
        pub(crate) fn scalar_headers<'b, S: HeaderSink<'b>>(b: &'b [u8], (mut pos, mut cnt): (usize, usize), sink: &mut S, cfg: &SpanConfig, is_resp: bool, mut cursor: Option<&mut ParseCursor>) -> Result<(usize, usize), DiagOutcome> {
            let (tot, cap) = (b.len(), sink.cap());
            let (skip_ows, trim_r) = (|mut q: usize| { while q < tot && matches!(b[q], b' ' | b'\t') { q += 1; } q }, |s: usize, mut e: usize| { while e > s && matches!(b[e - 1], b' ' | b'\t') { e -= 1; } e });
            if cnt == 0 && cfg.allow_space_before_first_header_name { pos = skip_ows(pos); if matches!(*b.get(pos).ok_or(DiagOutcome::Incomplete)?, b'\r' | b'\n') { return Ok((expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, 0)); } }
            if !cfg.has_header_body_leniency(is_resp) && cursor.is_none() && cnt == 0 {
                if let Some(d) = sink.span_dst() {
                    // SAFETY: `dispatch_parse_headers` verifies CPU features and initializes `n <= d.len()` spans.
                    let (se, n) = unsafe { super::dispatch_parse_headers(&b[pos..], d) }.map_err(|e| match e { Error::Incomplete => DiagOutcome::Incomplete, Error::TooManyHeaders => err(SyntaxErrorKind::TooManyHeaders, pos), Error::Invalid => err(SyntaxErrorKind::HeaderName, pos) })?;
                    // SAFETY: `n <= d.len()` elements were initialized by `dispatch_parse_headers`.
                    if pos > 0 { for h in unsafe { core::slice::from_raw_parts_mut(d.as_mut_ptr().cast::<Header>(), n) } { h.name.off += pos as u32; h.value.off += pos as u32; } }
                    return Ok((pos + se, n));
                }
            }
            let (sp_a, fold, ign, rel) = (is_resp && cfg.allow_spaces_after_header_name_in_responses, is_resp && cfg.allow_obsolete_multiline_headers_in_responses, cfg.ignores_invalid_headers(is_resp), cfg.allow_relaxed_header_values);
            let bcr = if S::IS_DIAG { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::HeaderValue };
            let skip_ln = |p, k| scan_until(b, p, k, SyntaxErrorKind::NewLine, |c| c != 0).map(|(_, nx)| nx);
            let scan_v = |p| match scan_until(b, p, SyntaxErrorKind::HeaderValue, bcr, |c| is_val_byte(c, rel)) { Ok((ve, nx)) => Ok((Some(trim_r(p, ve)), nx)), Err(DiagOutcome::Invalid(_)) if ign => Ok((None, skip_ln(p, SyntaxErrorKind::HeaderValue)?)), Err(e) => Err(e) };
            let bad = |p, ep, k| if ign { skip_ln(p, k) } else { Err(err(k, ep)) };
            loop {
                if let Some(c) = cursor.as_deref_mut() { *c = cur(pos, cnt, 0, 0, 1); }
                let &b0 = b.get(pos).ok_or(DiagOutcome::Incomplete)?;
                if matches!(b0, b'\r' | b'\n') { return Ok((expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, cnt)); }
                if fold && matches!(b0, b' ' | b'\t') && cnt > 0 { let (ve, nx) = scan_v(pos)?; if let Some(ve) = ve { sink.fold(b, cnt - 1, pos, ve); } pos = nx; continue; }
                if b0 <= 32 { pos = bad(pos, pos, SyntaxErrorKind::HeaderName)?; continue; }
                if S::IS_DIAG && !ign && cnt >= cap { return Err(err(SyntaxErrorKind::TooManyHeaders, pos)); }
                let (ns, mut p) = (pos, pos);
                while p < tot && crate::TOKEN_MAP[b[p] as usize] { p += 1; }
                let ne = p; if sp_a { p = skip_ows(p); }
                let &sep = b.get(p).ok_or(DiagOutcome::Incomplete)?;
                if sep != b':' || ne == ns { pos = bad(p, if sep == b':' { ns } else { p }, SyntaxErrorKind::HeaderName)?; continue; }
                let vs = skip_ows(p + 1); let (ve, nx) = scan_v(vs)?;
                if let Some(ve) = ve { if cnt >= cap { return Err(err(SyntaxErrorKind::TooManyHeaders, ns)); } sink.push(b, cnt, Span { off: ns as u32, len: (ne - ns) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 }); cnt += 1; }
                pos = nx;
            }
        }
        fn diagnose_head(b: &[u8], cap: usize, cfg: &SpanConfig, is_resp: bool) -> Option<SyntaxDiagnostic> {
            let (head, mut sink) = (super::capped_head(b), DiagSink(cap));
            let pos = if is_resp { scalar_resp_line(head, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).map(|x| x.3) } else { scalar_req_line(head, cfg.allow_multiple_spaces_in_request_line_delimiters, false).map(|x| x.3) };
            match pos.and_then(|p| scalar_headers(head, (p, 0), &mut sink, cfg, is_resp, None)) {
                Ok(_) => None, Err(DiagOutcome::Incomplete) => (b.len() > crate::simd::MAX_TOTAL).then_some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL }), Err(DiagOutcome::Invalid(d)) => Some(d),
            }
        }
        macro_rules! def_diag_api {
            ($($base:ident, $cap:ident, $cfg:ident, $r:expr);* $(;)?) => { $(
                /// Diagnoses an HTTP/1.x message head with default header capacity, returning `None` if valid or incomplete.
                #[cold] #[inline(never)] pub fn $base(b: &[u8]) -> Option<SyntaxDiagnostic> { $cap(b, super::MAX_HEADERS) }
                /// Diagnoses an HTTP/1.x message head with custom header capacity `c`.
                #[cold] #[inline(never)] pub fn $cap(b: &[u8], c: usize) -> Option<SyntaxDiagnostic> { diagnose_head(b, c, &SpanConfig::new(), $r) }
                /// Diagnoses an HTTP/1.x message head with custom header capacity `c` and `SpanConfig` leniency `g`.
                #[cold] #[inline(never)] pub fn $cfg(b: &[u8], c: usize, g: &SpanConfig) -> Option<SyntaxDiagnostic> { diagnose_head(b, c, g, $r) }
            )* };
        }
        def_diag_api!(diagnose_request, diagnose_request_with_cap, diagnose_request_with_config, false; diagnose_response, diagnose_response_with_cap, diagnose_response_with_config, true);
        /// Diagnoses a standalone HTTP/1.x header or trailer block with default header capacity, returning `None` if valid or incomplete.
        #[cold] #[inline(never)] pub fn diagnose_headers(b: &[u8]) -> Option<SyntaxDiagnostic> { diagnose_headers_with_cap(b, super::MAX_HEADERS) }
        /// Diagnoses a standalone HTTP/1.x header or trailer block with custom header capacity `c`.
        #[cold] #[inline(never)] pub fn diagnose_headers_with_cap(b: &[u8], c: usize) -> Option<SyntaxDiagnostic> { diagnose_headers_with_config(b, c, &SpanConfig::new()) }
        /// Diagnoses a standalone HTTP/1.x header or trailer block with custom header capacity `c` and `SpanConfig` leniency `g`.
        #[cold] #[inline(never)] pub fn diagnose_headers_with_config(b: &[u8], c: usize, g: &SpanConfig) -> Option<SyntaxDiagnostic> {
            let (head, mut sink) = (super::capped_head(b), DiagSink(c));
            match scalar_headers(head, (0, 0), &mut sink, g, g.has_resp_hdr_flags(), None) {
                Ok(_) => None,
                Err(DiagOutcome::Incomplete) => (b.len() > crate::simd::MAX_TOTAL).then_some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL }),
                Err(DiagOutcome::Invalid(d)) => Some(d),
            }
        }
    }
}

def_items! {
    #[cold] #[inline(never)] fn parse_head_cfg_core(b: &[u8], dst: &mut [MaybeUninit<Header>], mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool, line: impl FnOnce(&[u8]) -> Result<usize, Error>) -> Result<(usize, usize), Error> {
        let head = capped_head(b);
        let r = (|| {
            let (p, cnt) = match c.as_deref() { None => (line(head)?, 0), Some(k) if k.is_fresh() => (line(head)?, 0), Some(k) if k.phase == 1 && (k.count as usize) <= dst.len() && (k.offset as usize) <= head.len() => (k.offset as usize, k.count as usize), Some(_) => return Err(Error::Invalid) };
            diagnostic::scalar_headers(head, (p, cnt), &mut diagnostic::SpanSink(dst), cfg, is_resp, c.as_deref_mut()).map_err(diagnostic::DiagOutcome::into_err)
        })();
        if !matches!(r, Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL) { if let Some(k) = c { *k = ParseCursor::default(); } }
        r.map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
    }
    #[cold] #[inline(never)] fn parse_msg_cfg<H: Copy + Default>(b: &[u8], head: &mut H, hs: &mut [MaybeUninit<Header>], mut c: Option<&mut ParseCursor>, (cfg, is_resp): (&SpanConfig, bool), set_c: fn(&mut H, usize), line: impl FnOnce(&[u8], &mut H) -> Result<usize, Error>) -> Result<usize, Error> {
        let (mut h, is_res) = (if c.as_deref().is_none_or(|k| k.is_fresh()) { H::default() } else { *head }, c.is_some());
        match parse_head_cfg_core(b, hs, c.as_deref_mut(), cfg, is_resp, |x| line(x, &mut h)) {
            Ok((end, cnt)) => { set_c(&mut h, cnt); *head = h; Ok(end) }
            Err(Error::Incomplete) if is_res => { if let Some(k) = c { set_c(&mut h, k.count as usize); } *head = h; Err(Error::Incomplete) }
            Err(e) => { *head = H::default(); Err(e) }
        }
    }
    macro_rules! try_fast_cfg {
        ($b:expr, $c:expr, $cfg:expr, $is_resp:expr, $on_err:expr, |$cap:ident| $call:expr, |$ok:ident| $post:expr) => {
            if $c.is_none() {
                let $cap = capped_head($b);
                match $call {
                    Ok($ok) => { $post; return Ok($ok); }
                    Err(Error::Incomplete) => { $on_err; return Err(cap_inc(Error::Incomplete, $b.len() > crate::simd::MAX_TOTAL)); }
                    Err(Error::TooManyHeaders) if !$cfg.ignores_invalid_headers($is_resp) => { $on_err; return Err(Error::TooManyHeaders); }
                    Err(_) => { $on_err; }
                }
            }
        };
    }
    #[inline] fn parse_resp_cfg_inner(b: &[u8], head: &mut ResponseHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
        // SAFETY: `dispatch_parse_response` verifies CPU features and respects `cap` and `hs` bounds.
        try_fast_cfg!(b, c, cfg, true, reset_response_head(head), |cap| unsafe { dispatch_parse_response(cap, head, hs) }, |_n| { if cfg.allow_multiple_spaces_in_response_status_delimiters { while head.reason.len > 0 && cap[head.reason.off as usize] == b' ' { head.reason.off += 1; head.reason.len -= 1; } } });
        parse_msg_cfg(b, head, hs, c, (cfg, true), |h, n| h.count = n, |x, h| { let (v, co, r, p) = diagnostic::scalar_resp_line(x, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).map_err(diagnostic::DiagOutcome::into_err)?; (h.version, h.code, h.reason) = (v, co, r); Ok(p) })
    }
    #[inline] fn parse_req_cfg_inner(b: &[u8], head: &mut RequestHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
        // SAFETY: `dispatch_parse` verifies CPU features and respects `cap` and `hs` bounds.
        try_fast_cfg!(b, c, cfg, false, reset_request_head(head), |cap| unsafe { dispatch_parse(cap, head, hs) }, |_n| {});
        parse_msg_cfg(b, head, hs, c, (cfg, false), |h, n| h.count = n, |x, h| { let (m, pa, v, p) = diagnostic::scalar_req_line(x, cfg.allow_multiple_spaces_in_request_line_delimiters, false).map_err(diagnostic::DiagOutcome::into_err)?; (h.method, h.path, h.version) = (m, pa, v); Ok(p) })
    }
    #[inline] fn parse_headers_cfg_raw(b: &[u8], hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<(usize, usize), Error> {
        let is_resp = g.has_resp_hdr_flags();
        // SAFETY: `dispatch_parse_headers` verifies CPU features and respects `cap` and `hs` bounds.
        try_fast_cfg!(b, c, g, is_resp, {}, |cap| unsafe { dispatch_parse_headers(cap, hs) }, |_r| {});
        parse_head_cfg_core(b, hs, c, g, is_resp, |_| Ok(0))
    }
    /// Parses a standalone HTTP/1.x header block with opt-in `SpanConfig` leniency.
    #[inline] pub fn parse_headers_with_config(b: &[u8], o: &mut [Header], g: &SpanConfig) -> Result<(usize, usize), Error> { parse_headers_cfg_raw(b, headers_as_uninit_mut(o), None, g) }
    /// Parses a standalone HTTP/1.x header block into uninitialized storage with `SpanConfig` leniency.
    #[inline] pub fn parse_headers_uninit_with_config<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(o, |h| parse_headers_cfg_raw(b, h, None, g)) }
    /// Incrementally parses a standalone HTTP/1.x header block with `SpanConfig` leniency.
    pub fn parse_headers_resume_with_config(b: &[u8], o: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<(usize, usize), Error> { parse_headers_cfg_raw(b, headers_as_uninit_mut(o), Some(c), g) }
    macro_rules! cfg_scalar_fb { ($($i:item)*) => { $(#[cfg(not(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2")))))] $i)* }; }
    cfg_scalar_fb! {
        mod scalar_fallback {
            use super::*;
            macro_rules! def_scalar_pair {
                ($p:ident, $f:ident, $a:ident, $H:ty, $r:ident, $l:ident, ($x:ident, $y:ident, $z:ident, $pos:ident, $meta:ident) => |$o:ident| $s:block) => {
                    #[cold] #[inline(never)] pub(crate) unsafe fn $p<'b, O: crate::simd::HeaderOut<'b>>(b: &'b [u8], o: &mut $H, h: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
                        // SAFETY: scalar SWAR fallback requires no CPU target features.
                        let v = unsafe { $a::<false, O>(b, o, h) };
                        if (v & crate::simd::FUSED_ERR_BIT) == 0 { Ok(v as usize) } else { Err(crate::simd::unpack_fused_err(v)) }
                    }
                    // SAFETY: scalar SWAR fallback requires no CPU target features.
                    #[cold] #[inline(never)] pub(crate) unsafe fn $f(b: &[u8], o: &mut $H, h: &mut [MaybeUninit<Header>]) -> u64 { unsafe { $a::<true, crate::simd::SpanOut>(b, o, h) } }
                    #[inline(always)] unsafe fn $a<'b, const F: bool, O: crate::simd::HeaderOut<'b>>(b: &'b [u8], out: &mut $H, h: &mut [MaybeUninit<O::Item>]) -> u64 {
                        match (|| { let ($x, $y, $z, $pos, mut $meta) = $l(b, 0)?; let $o = &mut *out; let _ = $s; let (e, c, crlf, us_idx) = crate::simd::swar_parse_headers_into_const::<O>(b, $pos, h)?; $o.count = c; if F { $meta.strict_crlf &= crlf; Ok(crate::simd::pack_fused(e, us_idx, false, $meta)) } else { Ok(e as u64) } })() {
                            Ok(v) => v,
                            Err(e) => { $r(out); crate::simd::pack_fused_err(e) }
                        }
                    }
                };
            }
            def_scalar_pair!(scalar_parse_request, scalar_parse_request_fused, scalar_parse_request_accum, RequestHead, reset_request_head, parse_request_line_meta, (m, p, v, pos, meta) => |o| { (o.method, o.path, o.version) = (m, p, v); v });
            def_scalar_pair!(scalar_parse_response, scalar_parse_response_fused, scalar_parse_response_accum, ResponseHead, reset_response_head, parse_response_line_meta, (v, c, r, pos, meta) => |o| { (o.version, o.code, o.reason) = (v, c, r); v });
        }
        pub(crate) use scalar_fallback::{scalar_parse_request, scalar_parse_request_fused, scalar_parse_response, scalar_parse_response_fused};
    }
    #[inline(always)] fn finish_resume_headers<const FUSED: bool>(b: &[u8], p: usize, hs: &mut [Header], c: &mut ParseCursor, cnt: usize, oc: &mut usize, init_flags: Option<u8>) -> Result<usize, Error> {
        if let Some(fl) = init_flags { *oc = 0; *c = ParseCursor { offset: p as u32, count: 0, scan: 0, aux: 0, phase: 0, flags: fl }; }
        match crate::simd::dispatch_parse_headers_resume::<FUSED>(b, p, hs, c, cnt) { Ok((e, n)) => { *oc = n; Ok(e) } Err(Error::Incomplete) => { *oc = c.count as usize; Err(Error::Incomplete) } Err(e) => Err(e) }
    }
    fn skip_leading_empty_lines_resume(b: &[u8], c: &mut ParseCursor) -> Result<(usize, bool), Error> {
        let sc = c.scan as usize; ensure!(c.count == 0 && c.offset == 0 && c.aux == 0 && sc != 0 && sc <= b.len() && b[sc - 1] == b'\n', Error::Invalid);
        let prev_crlf = (c.flags & CUR_NON_CRLF) == 0;
        let (p, crlf, _) = skip_crlf_loop_meta(b, sc, Some(c))?;
        Ok((p, prev_crlf & crlf))
    }
    fn request_line_method_from(b: &[u8], ms: usize, sc: usize, c: &mut ParseCursor) -> Result<(Span, usize, bool), Error> {
        let tot = b.len();
        if sc == ms {
            if ms >= tot { if ms > 0 { *c = ParseCursor { offset: 0, count: 0, scan: ms as u32, aux: 0, phase: 5, flags: c.flags }; } return Err(Error::Incomplete); }
            if let Some((ml, mw, _)) = match_known_method(b, ms) { return Ok((Span { off: ms as u32, len: ml as u32 }, ms + mw, true)); }
        }
        let mut e = sc; while e < tot && b[e] != b' ' { ensure!(crate::TOKEN_MAP[b[e] as usize], Error::Invalid); e += 1; }
        if e >= tot { if e > ms { *c = ParseCursor { offset: ms as u32, count: 0, scan: e as u32, aux: 0, phase: 6, flags: c.flags }; } else if ms > 0 { *c = ParseCursor { offset: 0, count: 0, scan: ms as u32, aux: 0, phase: 5, flags: c.flags }; } return Err(Error::Incomplete); }
        ensure!(e != ms, Error::Invalid); Ok((Span { off: ms as u32, len: (e - ms) as u32 }, e + 1, false))
    }
    pub(crate) fn scalar_parse_request_resume<const FUSED: bool>(b: &[u8], o: &mut RequestHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        ensure!(c.count as usize <= hs.len() && c.phase != 4 && c.phase <= 6 && c.flags <= 7, Error::Invalid);
        if matches!(c.phase, 3 | 5 | 6) || c.offset == 0 {
            if c.phase != 3 {
                let (ms, ps, lead_crlf, known) = match c.phase {
                    5 => { let (m, lc) = skip_leading_empty_lines_resume(b, c)?; let (ms, ps, km) = request_line_method_from(b, m, m, c)?; (ms, ps, lc, km) }
                    6 => { let (tot, ms, sc, lc) = (b.len(), c.offset as usize, c.scan as usize, (c.flags & CUR_NON_CRLF) == 0); ensure!(c.count == 0 && c.aux == 0 && ms < tot && sc > ms && sc <= tot && (ms == 0 || b[ms - 1] == b'\n') && crate::TOKEN_MAP[b[ms] as usize] && crate::TOKEN_MAP[b[sc - 1] as usize], Error::Invalid); let (mspan, ps, km) = request_line_method_from(b, ms, sc, c)?; (mspan, ps, lc, km) }
                    _ => { ensure!(c.is_fresh(), Error::Invalid); reset_request_head(o); let (m, lc, _) = skip_crlf_loop_meta(b, 0, Some(c))?; let (ms, ps, km) = request_line_method_from(b, m, m, c)?; (ms, ps, lc, km) }
                };
                let fl = (u8::from(!lead_crlf) * CUR_NON_CRLF) | (u8::from(known) * CUR_KNOWN_METHOD);
                *c = ParseCursor { offset: ps as u32, count: 0, scan: ps as u32, aux: ms.off, phase: 3, flags: fl };
            }
            let (total, pstart, moff, scan) = (b.len(), c.offset as usize, c.aux as usize, c.scan as usize);
            ensure!(c.count == 0 && pstart > moff && pstart <= total && scan >= pstart && scan <= total, Error::Invalid);
            let pos = match path_scan(b, scan) { PathScan::Space(p) if p > pstart => p, PathScan::Eof => { c.scan = total as u32; return Err(Error::Incomplete); } _ => return Err(Error::Invalid) };
            c.scan = pos as u32; let (ver, end, line_crlf) = version_and_crlf_meta(b, pos + 1)?;
            let fl = c.flags | (u8::from(!line_crlf) * CUR_NON_CRLF);
            (o.method, o.path, o.version) = (Span { off: c.aux, len: c.offset - c.aux - 1 }, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver);
            return finish_resume_headers::<FUSED>(b, end, hs, c, 0, &mut o.count, Some(fl));
        }
        finish_resume_headers::<FUSED>(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, None)
    }
    pub(crate) fn scalar_parse_response_resume<const FUSED: bool>(b: &[u8], o: &mut ResponseHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        ensure!(c.count as usize <= hs.len() && c.phase != 3 && c.phase <= 5 && c.flags <= 7, Error::Invalid);
        if matches!(c.phase, 4 | 5) || c.offset == 0 {
            let (v, co, r, pos, fl) = if c.phase == 4 {
                let lc = (c.flags & CUR_NON_CRLF) == 0;
                let (v, co, r, pos, rc) = response_line_reason_resume(b, c)?;
                (v, co, r, pos, u8::from(!(lc & rc)) * CUR_NON_CRLF)
            } else {
                let (st, lc) = if c.phase == 5 { skip_leading_empty_lines_resume(b, c)? } else { ensure!(c.is_fresh(), Error::Invalid); reset_response_head(o); let (p, lc, _) = skip_crlf_loop_meta(b, 0, Some(c))?; (p, lc) };
                let lfl = u8::from(!lc) * CUR_NON_CRLF;
                if st > 0 { *c = ParseCursor { offset: 0, count: 0, scan: st as u32, aux: 0, phase: 5, flags: lfl }; }
                match response_line_prefix_after_empty_lines(b, st)? {
                    ResponseLinePrefix::Done(v, co, r, p, cr) => (v, co, r, p, lfl | (u8::from(!cr) * CUR_NON_CRLF)),
                    ResponseLinePrefix::Reason(v, co, rs) => {
                        *c = ParseCursor { offset: rs as u32, count: 0, scan: rs as u32, aux: (((v as usize) << 16) | co as usize) as u32, phase: 4, flags: lfl };
                        let (v, co, r, p, rc) = response_line_reason_resume(b, c)?;
                        (v, co, r, p, lfl | (u8::from(!rc) * CUR_NON_CRLF))
                    }
                }
            };
            (o.version, o.code, o.reason) = (v, co, r);
            return finish_resume_headers::<FUSED>(b, pos, hs, c, 0, &mut o.count, Some(fl));
        }
        finish_resume_headers::<FUSED>(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, None)
    }
    fn response_line_reason_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<(u8, u16, Span, usize, bool), Error> {
        let (total, rs, scan, ver, code) = (buf.len(), cursor.offset as usize, cursor.scan as usize, (cursor.aux >> 16) as u8, (cursor.aux & 0xFFFF) as u16);
        ensure!(cursor.count == 0 && (cursor.aux >> 17) == 0 && code <= 999 && rs >= 13 && rs <= total && scan >= rs && scan <= total && buf[rs - 1] == b' ', Error::Invalid);
        let (reason, next, cr) = scan_reason_line(buf, rs, scan, Some(cursor))?; Ok((ver, code, reason, next, cr))
    }
    #[cold] #[inline(never)] pub(crate) fn count_leading_empty_lines(buf: &[u8], limit: usize) -> usize {
        let (mut pos, mut n) = (0usize, 0usize);
        while pos < buf.len() && n <= limit { match buf[pos] { b'\r' if buf.get(pos + 1) == Some(&b'\n') => { n += 1; pos += 2; } b'\n' => { n += 1; pos += 1; } _ => break } }
        n
    }
    #[inline(always)] fn match_known_method_from_w4(buf: &[u8], pos: usize, w4: u32) -> Option<(usize, usize, u8)> {
        const PUT: u32 = u32::from_le_bytes(*b"PUT "); const POST: u32 = u32::from_le_bytes(*b"POST"); const HEAD: u32 = u32::from_le_bytes(*b"HEAD"); const DELE: u32 = u32::from_le_bytes(*b"DELE");
        const PATC: u32 = u32::from_le_bytes(*b"PATC"); const TRAC: u32 = u32::from_le_bytes(*b"TRAC"); const OPTI: u32 = u32::from_le_bytes(*b"OPTI"); const CONN: u32 = u32::from_le_bytes(*b"CONN");
        let rem = buf.len() - pos;
        if rem >= 8 {
            // SAFETY: `rem = buf.len() - pos >= 8`, so reading 8 bytes at `pos` is in bounds.
            let w8 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
            return match w4 {
                POST if (w8 & 0x0000_00FF_FFFF_FFFF) == u64::from_le_bytes(*b"POST \0\0\0") => Some((4, 5, HeadMeta::METHOD_POST)),
                HEAD if (w8 & 0x0000_00FF_FFFF_FFFF) == u64::from_le_bytes(*b"HEAD \0\0\0") => Some((4, 5, HeadMeta::METHOD_HEAD)),
                PUT => Some((3, 4, HeadMeta::METHOD_PUT)),
                DELE if (w8 & 0x00FF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") => Some((6, 7, HeadMeta::METHOD_DELETE)),
                PATC if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") => Some((5, 6, HeadMeta::METHOD_PATCH)),
                TRAC if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"TRACE \0\0") => Some((5, 6, HeadMeta::METHOD_TRACE)),
                OPTI if w8 == u64::from_le_bytes(*b"OPTIONS ") => Some((7, 8, HeadMeta::METHOD_OPTIONS)),
                CONN if w8 == u64::from_le_bytes(*b"CONNECT ") => Some((7, 8, HeadMeta::METHOD_CONNECT)),
                _ => None,
            };
        }
        match w4 {
            PUT => Some((3, 4, HeadMeta::METHOD_PUT)),
            POST if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5, HeadMeta::METHOD_POST)),
            HEAD if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5, HeadMeta::METHOD_HEAD)),
            PATC if rem >= 6 && buf[pos + 4..pos + 6] == *b"H " => Some((5, 6, HeadMeta::METHOD_PATCH)),
            TRAC if rem >= 6 && buf[pos + 4..pos + 6] == *b"E " => Some((5, 6, HeadMeta::METHOD_TRACE)),
            DELE if rem >= 7 && buf[pos + 4..pos + 7] == *b"TE " => Some((6, 7, HeadMeta::METHOD_DELETE)),
            _ => None,
        }
    }
    #[inline(always)] pub(crate) fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize, u8)> {
        if buf.len() - pos < 4 { return None; }
        // SAFETY: `buf.len() - pos >= 4`, so reading 4 bytes at `pos` is in bounds.
        let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
        if w4 == u32::from_le_bytes(*b"GET ") { Some((3, 4, HeadMeta::METHOD_GET)) } else { match_known_method_from_w4(buf, pos, w4) }
    }
    #[cold] #[inline(never)] fn method_token_len_slow(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
        let mut end = pos; while end < buf.len() && buf[end] != b' ' { ensure!(crate::TOKEN_MAP[buf[end] as usize], Error::Invalid); end += 1; }
        if end >= buf.len() { return Err(Error::Incomplete); }
        ensure!(end != pos, Error::Invalid); Ok((end - pos, end - pos + 1))
    }
    #[inline(always)] fn method_token_len_meta(buf: &[u8], pos: usize) -> Result<(usize, usize, u8), Error> {
        if pos >= buf.len() { return Err(Error::Incomplete); }
        match_known_method(buf, pos).map_or_else(|| method_token_len_slow(buf, pos).map(|(l, w)| (l, w, HeadMeta::METHOD_UNKNOWN)), Ok)
    }
    #[cold] #[inline(never)] fn skip_crlf_loop_meta(b: &[u8], mut p: usize, mut c: Option<&mut ParseCursor>) -> Result<(usize, bool, u16), Error> {
        let (tot, mut all_crlf, mut n) = (b.len(), true, 0u16);
        loop {
            if p >= tot || (b[p] == b'\r' && p + 1 >= tot) {
                if p > 0 { if let Some(k) = c.as_deref_mut() { *k = ParseCursor { offset: 0, count: 0, scan: p as u32, aux: 0, phase: 5, flags: k.flags | (u8::from(!all_crlf) * CUR_NON_CRLF) }; } }
                return Err(Error::Incomplete);
            }
            match b[p] {
                b'\r' if b[p + 1] != b'\n' => return Err(Error::Invalid),
                b'\r' => { n = n.saturating_add(1); p += 2; }
                b'\n' => { all_crlf = false; n = n.saturating_add(1); p += 1; }
                _ => return Ok((p, all_crlf, n)),
            }
        }
    }
    #[inline(always)] fn skip_leading_empty_lines_meta(b: &[u8], p: usize) -> Result<(usize, bool, u16), Error> {
        if p >= b.len() { return Err(Error::Incomplete); }
        // SAFETY: `p < b.len()`.
        let f = unsafe { *b.get_unchecked(p) };
        if f != b'\r' && f != b'\n' { return Ok((p, true, 0)); }
        skip_crlf_loop_meta(b, p, None)
    }
    #[cfg(not(any(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
    #[inline(always)] pub(crate) fn parse_request_line_meta(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize, HeadMeta), Error> {
        let (method_span, pstart, mut meta) = request_line_prefix_meta::<true>(buf, pos)?;
        let pos = match path_scan(buf, pstart) { PathScan::Space(p) if p > pstart => p, PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) };
        let (ver, next, line_crlf) = version_and_crlf_meta(buf, pos + 1)?;
        meta.strict_crlf &= line_crlf;
        Ok((method_span, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver, next, meta))
    }
    #[inline(always)] pub(crate) fn parse_request_line(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize), Error> {
        let (method_span, pstart, _) = request_line_prefix_meta::<false>(buf, pos)?;
        let pos = match path_scan(buf, pstart) { PathScan::Space(p) if p > pstart => p, PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) };
        let (ver, next, _) = version_and_crlf_meta(buf, pos + 1)?;
        Ok((method_span, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver, next))
    }
    #[cold] #[inline(never)] fn request_line_prefix_slow<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
        const EMPTY_META: HeadMeta = HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0);
        if buf.len().saturating_sub(pos) >= 4 {
            // SAFETY: `buf.len() - pos >= 4`.
            let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
            let b0 = w4 as u8;
            if b0 != b'\r' && b0 != b'\n' {
                let (mlen, mws, tag) = match match_known_method_from_w4(buf, pos, w4) { Some(m) => m, None => { let (l, w) = method_token_len_slow(buf, pos)?; (l, w, HeadMeta::METHOD_UNKNOWN) } };
                return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws, if FUSED { HeadMeta::new(tag, true, 0) } else { EMPTY_META }));
            }
        }
        let (pos, lead_crlf, lead_cnt) = skip_leading_empty_lines_meta(buf, pos)?;
        let (mlen, mws, tag) = method_token_len_meta(buf, pos)?;
        Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws, if FUSED { HeadMeta::new(tag, lead_crlf, lead_cnt) } else { EMPTY_META }))
    }
    #[inline(always)] pub(crate) fn request_line_prefix_meta<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
        const EMPTY_META: HeadMeta = HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0);
        if buf.len().saturating_sub(pos) >= 4 {
            // SAFETY: `buf.len() - pos >= 4`.
            let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
            if w4 == u32::from_le_bytes(*b"GET ") {
                return Ok((Span { off: pos as u32, len: 3 }, pos + 4, if FUSED { HeadMeta::new(HeadMeta::METHOD_GET, true, 0) } else { EMPTY_META }));
            }
        }
        request_line_prefix_slow::<FUSED>(buf, pos)
    }
    #[inline(always)] pub(crate) fn path_stop_mask(x: u64) -> u64 { ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64)) & 0x8080_8080_8080_8080u64 }
    #[inline(always)] fn parse_http_version_ge8(buf: &[u8], pos: usize) -> Result<u8, Error> {
        // SAFETY: callers guarantee `buf.len() - pos >= 8`.
        let v = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
        if (v ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56) != 0 { return Err(Error::Invalid); }
        Ok(((v >> 56) & 1) as u8)
    }
    #[cold] #[inline(never)] fn parse_http_version(buf: &[u8], pos: usize) -> Result<u8, Error> {
        if buf.len() - pos < 8 { let avail = &buf[pos..]; return Err(if avail != &b"HTTP/1."[..avail.len()] { Error::Invalid } else { Error::Incomplete }); }
        parse_http_version_ge8(buf, pos)
    }
    #[cold] #[inline(never)] fn version_and_crlf_slow(buf: &[u8], pos: usize) -> Result<(u8, usize, bool), Error> {
        let ver = parse_http_version(buf, pos)?;
        let (next, crlf) = consume_eol_scalar_meta(buf, pos + 8)?;
        Ok((ver, next, crlf))
    }
    #[inline(always)] pub(crate) fn version_and_crlf_meta(buf: &[u8], pos: usize) -> Result<(u8, usize, bool), Error> {
        if buf.len() - pos >= 10 {
            let ver = parse_http_version_ge8(buf, pos)?;
            // SAFETY: `buf.len() - pos >= 10`, so `pos + 8..pos + 10` is in bounds.
            let nl = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
            if nl == u16::from_le_bytes(*b"\r\n") { return Ok((ver, pos + 10, true)); }
            if (nl as u8) == b'\n' { return Ok((ver, pos + 9, false)); }
            return Err(Error::Invalid);
        }
        version_and_crlf_slow(buf, pos)
    }
    pub(crate) enum PathScan { Space(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        while pos + 8 <= total {
            // SAFETY: `pos + 8 <= total`.
            let stop = path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le());
            if stop == 0 { pos += 8; continue; }
            let at = pos + (stop.trailing_zeros() as usize) / 8;
            // SAFETY: `at < pos + 8 <= total`.
            return if unsafe { *ptr.add(at) } == b' ' { PathScan::Space(at) } else { PathScan::Invalid };
        }
        // SAFETY: `pos < total`.
        while pos < total { let b = unsafe { *ptr.add(pos) }; if b == b' ' { return PathScan::Space(pos); } else if !(33..=126).contains(&b) { return PathScan::Invalid; } pos += 1; }
        PathScan::Eof
    }
    #[inline(always)] pub(crate) fn parse_status_code_3(b0: u8, b1: u8, b2: u8) -> Option<u16> {
        let (d0, d1, d2) = (b0.wrapping_sub(b'0'), b1.wrapping_sub(b'0'), b2.wrapping_sub(b'0'));
        if (d0 > 9) | (d1 > 9) | (d2 > 9) { None } else { Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16)) }
    }
    pub(crate) enum ResponseLinePrefix { Done(u8, u16, Span, usize, bool), Reason(u8, u16, usize) }
    #[inline(always)] fn parse_status_prefix_w16(pos: usize, w16: u128) -> Result<ResponseLinePrefix, Error> {
        let ver_w = w16 as u64;
        if (ver_w ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56) != 0 { return Err(Error::Invalid); }
        let ver = ((ver_w >> 56) & 1) as u8;
        if ((w16 >> 64) as u8) != b' ' { return Err(Error::Invalid); }
        let code = parse_status_code_3((w16 >> 72) as u8, (w16 >> 80) as u8, (w16 >> 88) as u8).ok_or(Error::Invalid)?;
        let (b12, b13, b14) = ((w16 >> 96) as u8, (w16 >> 104) as u8, (w16 >> 112) as u8);
        match b12 {
            b' ' => match b13 {
                b'\r' if b14 == b'\n' => Ok(ResponseLinePrefix::Done(ver, code, Span { off: (pos + 13) as u32, len: 0 }, pos + 15, true)),
                b'\r' => Err(Error::Invalid),
                b'\n' => Ok(ResponseLinePrefix::Done(ver, code, Span { off: (pos + 13) as u32, len: 0 }, pos + 14, false)),
                _ => Ok(ResponseLinePrefix::Reason(ver, code, pos + 13)),
            },
            b'\r' if b13 == b'\n' => Ok(ResponseLinePrefix::Done(ver, code, Span { off: (pos + 12) as u32, len: 0 }, pos + 14, true)),
            b'\n' => Ok(ResponseLinePrefix::Done(ver, code, Span { off: (pos + 12) as u32, len: 0 }, pos + 13, false)),
            _ => Err(Error::Invalid),
        }
    }
    #[cold] #[inline(never)] fn response_line_prefix_slow(buf: &[u8], pos: usize) -> Result<(ResponseLinePrefix, bool, u16), Error> {
        let (st, lead_crlf, lead_cnt) = skip_leading_empty_lines_meta(buf, pos)?;
        Ok((response_line_prefix_after_empty_lines(buf, st)?, lead_crlf, lead_cnt))
    }
    #[inline(always)] fn response_line_prefix_meta(buf: &[u8], pos: usize) -> Result<(ResponseLinePrefix, bool, u16), Error> {
        if buf.len().saturating_sub(pos) >= 17 {
            // SAFETY: `buf.len() - pos >= 17`, so reading 16 bytes + 1 byte at `pos` is in bounds.
            let (w16, b16) = unsafe {
                let p = buf.as_ptr().add(pos);
                (core::ptr::read_unaligned(p as *const u128).to_le(), *p.add(16))
            };
            if w16 == u128::from_le_bytes(*b"HTTP/1.1 200 OK\r") && b16 == b'\n' {
                return Ok((ResponseLinePrefix::Done(1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17, true), true, 0));
            }
            let b0 = w16 as u8;
            if b0 != b'\r' && b0 != b'\n' { return Ok((parse_status_prefix_w16(pos, w16)?, true, 0)); }
        }
        response_line_prefix_slow(buf, pos)
    }
    #[cold] #[inline(never)] fn response_line_prefix_after_empty_lines(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
        let total = buf.len();
        if total - pos >= 17 {
            // SAFETY: `total - pos >= 17`, so reading 16 bytes + 1 byte at `pos` is in bounds.
            let (w16, b16) = unsafe {
                let p = buf.as_ptr().add(pos);
                (core::ptr::read_unaligned(p as *const u128).to_le(), *p.add(16))
            };
            if w16 == u128::from_le_bytes(*b"HTTP/1.1 200 OK\r") && b16 == b'\n' {
                return Ok(ResponseLinePrefix::Done(1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17, true));
            }
            return parse_status_prefix_w16(pos, w16);
        }
        let (pos, version, code, b) = if total - pos >= 13 {
            let ver = parse_http_version_ge8(buf, pos)?;
            // SAFETY: `total - pos >= 13`, so `p.add(8..=12)` are all in bounds.
            let (sp8, d0, d1, d2, b12) = unsafe {
                let p = buf.as_ptr().add(pos);
                (*p.add(8), *p.add(9), *p.add(10), *p.add(11), *p.add(12))
            };
            if sp8 != b' ' { return Err(Error::Invalid); }
            (pos + 12, ver, parse_status_code_3(d0, d1, d2).ok_or(Error::Invalid)?, b12)
        } else {
            let (ver, p) = (parse_http_version(buf, pos)?, pos + 8);
            if *buf.get(p).ok_or(Error::Incomplete)? != b' ' { return Err(Error::Invalid); }
            if total - (p + 1) < 3 { return Err(if buf[p + 1..].iter().any(|&b| !b.is_ascii_digit()) { Error::Invalid } else { Error::Incomplete }); }
            (p + 4, ver, parse_status_code_3(buf[p + 1], buf[p + 2], buf[p + 3]).ok_or(Error::Invalid)?, *buf.get(p + 4).ok_or(Error::Incomplete)?)
        };
        if b == b' ' { Ok(ResponseLinePrefix::Reason(version, code, pos + 1)) }
        else { let (next, crlf) = consume_eol_scalar_meta(buf, pos)?; Ok(ResponseLinePrefix::Done(version, code, Span { off: pos as u32, len: 0 }, next, crlf)) }
    }
    #[cold] #[inline(never)] fn scan_reason_line(buf: &[u8], reason_start: usize, scan: usize, cursor: Option<&mut ParseCursor>) -> Result<(Span, usize, bool), Error> {
        let total = buf.len();
        let (eol_pos, is_cr) = match crate::simd::swar_value_scan(buf, scan) {
            crate::simd::SwarValueScan::Eol(e, cr) => (e, cr), crate::simd::SwarValueScan::Invalid => return Err(Error::Invalid),
            crate::simd::SwarValueScan::Eof => { if let Some(c) = cursor { c.scan = total as u32; } return Err(Error::Incomplete); }
        };
        let next_pos = if is_cr {
            if eol_pos + 1 >= total { if let Some(c) = cursor { c.scan = eol_pos as u32; } return Err(Error::Incomplete); }
            ensure!(buf[eol_pos + 1] == b'\n', Error::Invalid); eol_pos + 2
        } else { eol_pos + 1 };
        Ok((Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 }, next_pos, is_cr))
    }
    #[inline(always)] pub(crate) fn parse_response_line_meta(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize, HeadMeta), Error> {
        let (pref, lead_crlf, lead_cnt) = response_line_prefix_meta(buf, pos)?;
        match pref {
            ResponseLinePrefix::Done(v, c, r, next, crlf) => Ok((v, c, r, next, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, lead_crlf & crlf, lead_cnt))),
            ResponseLinePrefix::Reason(v, c, rs) => {
                // Fast inline path for common short non-200 reason phrases (e.g. `No Content`, `Not Found`, `Not Modified`).
                if let Some((reason, next, crlf)) = scan_reason_fast(buf, rs) {
                    return Ok((v, c, reason, next, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, lead_crlf & crlf, lead_cnt)));
                }
                let (reason, next, crlf) = scan_reason_line(buf, rs, rs, None)?;
                Ok((v, c, reason, next, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, lead_crlf & crlf, lead_cnt)))
            }
        }
    }
    #[cold] #[inline(never)] fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
        #[cfg(target_arch = "x86_64")]
        if rs + 16 <= buf.len() {
            use core::arch::x86_64::*;
            // SAFETY: SSE2 is baseline on x86_64 and `rs + 16 <= buf.len()`.
            let m = unsafe {
                let d = _mm_loadu_si128(buf.as_ptr().add(rs) as *const __m128i);
                let bad = _mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, _mm_set1_epi8(0x1f)), d), _mm_cmpeq_epi8(d, _mm_set1_epi8(127)));
                _mm_movemask_epi8(bad) as u32
            };
            if m != 0 {
                let at = rs + m.trailing_zeros() as usize;
                // SAFETY: `at + 1 < buf.len()` checked before unaligned `u16` load.
                if at + 1 < buf.len() && unsafe { core::ptr::read_unaligned(buf.as_ptr().add(at) as *const u16) }.to_le() == u16::from_le_bytes(*b"\r\n") {
                    return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
                }
            }
        }
        None
    }
    #[inline(always)] fn prepare_secure_prefix<'a>(b: &'a [u8], cfg: &SecureConfig) -> Result<(&'a [u8], usize), SecureError> {
        ensure!(b.is_empty() || !matches!(b[0], b'\r' | b'\n') || count_leading_empty_lines(b, cfg.max_leading_empty_lines) <= cfg.max_leading_empty_lines, SecureError::TooManyLeadingEmptyLines);
        let mh = cfg.max_head.min(crate::simd::MAX_TOTAL); Ok((&b[..if b.len() > mh { (mh + 1).min(crate::simd::MAX_TOTAL) } else { b.len() }], mh))
    }
    #[cold] #[inline(never)] fn map_secure_err<S>(e: Error, len: usize, mh: usize, partial: S) -> Result<S, SecureError> {
        match e { Error::Incomplete if len > mh => Err(SecureError::TooLarge), Error::Incomplete => Ok(partial), Error::TooManyHeaders => Err(SecureError::TooLarge), Error::Invalid => Err(SecureError::Parse(ParseError::Invalid)) }
    }
    #[cold] #[inline(never)] fn try_lenient_resp(b: &[u8], pre: &[u8], h: &mut ResponseHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SecureConfig, mh: usize) -> Result<SecureResponseStatus, SecureError> {
        match parse_resp_cfg_inner(pre, h, hs, c, &SpanConfig::from_secure_response(cfg)) {
            Ok(n) => {
                ensure!(n <= mh && h.count <= cfg.max_headers, SecureError::TooLarge);
                ensure!((100..=599).contains(&h.code), SecureError::Parse(ParseError::Invalid));
                // SAFETY: `parse_resp_cfg_inner` initialized `h.count <= hs.len()` headers.
                let init = unsafe { core::slice::from_raw_parts(hs.as_ptr().cast(), h.count) };
                let m = marbhttp_header_secure::validate_preparsed_response_headers(b, init, cfg, h.version, Some(h.code))?;
                Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)))
            }
            Err(e) => map_secure_err(e, b.len(), mh, SecureResponseStatus::Partial),
        }
    }
    #[cfg(target_arch = "x86_64")] #[cold] #[inline(never)] fn host_valid_fallback(b: &[u8]) -> bool { marbhttp_header_secure::host_valid(b) }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn try_secure_req_fast(
        (b, pre): (&[u8], &[u8]),
        h: &RequestHead,
        init: &[Header],
        (n, us_idx, path_ok, meta, mh): (usize, usize, bool, HeadMeta, usize),
        g: &SecureConfig,
    ) -> Option<Result<SecureStatus, SecureError>> {
        if us_idx != init.len()
            || n > mh
            || h.count > g.max_headers
            || (g.strict_crlf && !meta.strict_crlf)
            || !meta.is_known_method()
            || meta.is_connect()
            || !path_ok
            || (h.path.len as usize) > g.max_target
        {
            return None;
        }
        let (max_name, max_value, ptr) = (g.max_name.min(u32::MAX as usize) as u32, g.max_value.min(u32::MAX as usize) as u32, pre.as_ptr());
        let mut host_span: Option<Span> = None;
        let mut has_other_sec = false;
        let mut f = FramingState::new_response(g);
        for hdr in init {
            let nl_u32 = hdr.name.len;
            if (nl_u32.wrapping_sub(1) >= max_name) | (hdr.value.len > max_value) {
                return None;
            }
            let nl = nl_u32 as usize;
            if nl == 4 {
                let no = hdr.name.off as usize;
                // SAFETY: `hdr.name` was produced by the SIMD parser within `pre` and `nl == 4`.
                let w4 = unsafe { core::ptr::read_unaligned(ptr.add(no) as *const u32) }.to_le() | 0x2020_2020;
                if marbhttp_header_secure::_swar::is_host_w4(w4) {
                    if host_span.is_some() {
                        return None;
                    }
                    host_span = Some(hdr.value);
                }
            } else if nl <= 17 {
                // SAFETY: `hdr.name` was produced by the SIMD parser within `pre` and `nl >= 1`.
                let f0 = unsafe { *ptr.add(hdr.name.off as usize) };
                if marbhttp_header_secure::_swar::maybe_security_header_first(nl, f0) {
                    if nl == 6 && (f0 | 0x20) == b'e' {
                        return None;
                    }
                    has_other_sec = true;
                    f.header(pre, hdr.name, hdr.value, h.version, true);
                }
            }
        }
        if h.version == 1 && host_span.is_none() {
            if has_other_sec {
                return None;
            }
            return Some(Err(SecureError::MissingHost));
        }
        if let Some(hs) = host_span {
            // SAFETY: SSE2 is baseline on x86_64 and `hs` is within `pre`.
            let ok = unsafe { crate::simd::host_valid_fast_sse2(pre, hs) } || host_valid_fallback(hs.as_slice(pre));
            if !ok {
                if has_other_sec {
                    return None;
                }
                return Some(Err(SecureError::MalformedHost));
            }
        }
        let m = if !has_other_sec {
            SecureMetadata::_new(None, false, host_span, None, false, ConnectionSignals::default())
        } else {
            f.record_crlf(meta.strict_crlf);
            let mut m = match f.finish(b, None, None, h.version, None) {
                Ok(m) => m,
                Err(e) => return Some(Err(e)),
            };
            m.host = host_span;
            m
        };
        Some(Ok(SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m))))
    }
    #[cold] #[inline(never)] fn feed_us_tail(buf: &[u8], hdrs: &[Header], ver: u8, crlf: bool, f: &mut FramingState) {
        for &h in hdrs { f.header(buf, h.name, h.value, ver, crlf); }
    }
    #[inline(always)] fn feed_fused_headers(buf: &[u8], init: &[Header], us_idx: usize, ver: u8, crlf: bool, f: &mut FramingState) {
        if us_idx > 0 { f.headers_no_underscores(buf, &init[..us_idx], ver); }
        if us_idx < init.len() { feed_us_tail(buf, &init[us_idx..], ver, crlf, f); }
    }
    #[cold] #[inline(never)] fn validate_method_cold(b: &[u8], method: Span, cfg: &SecureConfig) -> Result<(), SecureError> {
        marbhttp_header_secure::validate_method(b, method, cfg)
    }
    #[cold] #[inline(never)] fn finish_request_target_slow(b: &[u8], h: &RequestHead, f: &FramingState) -> Result<SecureMetadata, SecureError> {
        f.finish(b, Some(h.method), Some(h.path), h.version, None)
    }
    #[inline(always)] fn secure_complete(b: &[u8], h: &RequestHead, n: usize, cfg: &SecureConfig, mh: usize, f: &FramingState, (meta, path_ok): (HeadMeta, bool)) -> Result<SecureStatus, SecureError> {
        ensure!(n <= mh, SecureError::TooLarge);
        if cfg.strict_crlf { ensure!(f.crlf_ok(), SecureError::BareLineEnding); }
        if !meta.is_known_method() { validate_method_cold(b, h.method, cfg)?; }
        ensure!(h.count <= cfg.max_headers, SecureError::TooLarge);
        let skip_target = path_ok && meta.is_known_method() && !meta.is_connect() && (h.path.len as usize) <= cfg.max_target;
        let m = if skip_target { f.finish(b, None, None, h.version, None)? } else { finish_request_target_slow(b, h, f)? };
        Ok(SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m)))
    }
    #[inline(always)] fn secure_complete_response(b: &[u8], h: &ResponseHead, n: usize, cfg: &SecureConfig, mh: usize, f: &FramingState, _: (HeadMeta, bool)) -> Result<SecureResponseStatus, SecureError> {
        ensure!(n <= mh && h.count <= cfg.max_headers, SecureError::TooLarge);
        ensure!((100..=599).contains(&h.code), SecureError::Parse(ParseError::Invalid));
        if cfg.strict_crlf { ensure!(f.crlf_ok(), SecureError::BareLineEnding); }
        let m = f.finish(b, None, None, h.version, Some(h.code))?;
        Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)))
    }
    macro_rules! define_msg_pipeline {
        (@short_fast , $b:ident, $o:ident) => {
            #[cfg(target_arch = "x86_64")]
            if (16..=80).contains(&$b.len()) {
                // SAFETY: SSE2 is baseline on x86_64 and `16 <= $b.len() <= 80`.
                let (r, _) = unsafe { crate::simd::parse_request_short_fast::<false, crate::simd::SpanOut>($b, headers_as_uninit_mut(&mut $o.headers)) };
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, plen, ver, cnt) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize);
                    let prev = $o.count.min($o.headers.len());
                    ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: 3 }, Span { off: 4, len: plen }, ver, cnt);
                    if prev > cnt { clear_headers_tail(&mut $o.headers[cnt..prev]); }
                    return Ok(pos);
                } else {
                    let written = r as usize;
                    let prev = $o.count.min($o.headers.len());
                    if written > prev { clear_headers_tail(&mut $o.headers[prev..written]); }
                }
            }
        };
        (@short_fast $len:ident, $b:ident, $o:ident) => {
            #[cfg(target_arch = "x86_64")]
            if (16..=76).contains(&$b.len()) {
                let prev = $o.count.min($o.headers.len());
                // SAFETY: SSE2 is baseline on x86_64 and `16 <= $b.len() <= 76`.
                match unsafe { crate::simd::parse_response_short_fast::<false, crate::simd::SpanOut>($b, headers_as_uninit_mut(&mut $o.headers)) } {
                    Ok((pos, ver, code, reason, cnt)) => {
                        ($o.version, $o.code, $o.reason, $o.count) = (ver, code, reason, cnt);
                        if prev > cnt { clear_headers_tail(&mut $o.headers[cnt..prev]); }
                        return Ok(pos);
                    }
                    Err(written) if written > prev => clear_headers_tail(&mut $o.headers[prev..written]),
                    Err(_) => {}
                }
            }
        };
        (@short_fast_secure , $b:ident, $o:ident, $g:ident) => {
            #[cfg(target_arch = "x86_64")]
            if (16..=80).contains(&$b.len()) && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() && $g.max_target >= 15 {
                // SAFETY: SSE2 is baseline on x86_64 and `16 <= $b.len() <= 80`.
                let (r, host_packed) = unsafe { crate::simd::parse_request_short_fast::<true, crate::simd::SpanOut>($b, headers_as_uninit_mut(&mut $o.headers)) };
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, plen, ver, cnt, host_ok) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize, ((r >> 32) & 1) != 0);
                    if cnt <= $g.max_headers && (ver == 0 || host_packed != 0) && (host_ok || host_packed == 0 || {
                        let hs = Span { off: host_packed as u32, len: (host_packed >> 32) as u32 };
                        host_valid_fallback(hs.as_slice($b))
                    }) {
                        let prev = $o.count.min($o.headers.len());
                        let (method, path) = (Span { off: 0, len: 3 }, Span { off: 4, len: plen });
                        ($o.method, $o.path, $o.version, $o.count) = (method, path, ver, cnt);
                        if prev > cnt { clear_headers_tail(&mut $o.headers[cnt..prev]); }
                        let host = (host_packed != 0).then(|| Span { off: host_packed as u32, len: (host_packed >> 32) as u32 });
                        let m = SecureMetadata::_new(None, false, host, None, false, ConnectionSignals::default());
                        return Ok(SecureStatus::Complete(SecureOutcome::_from_meta(pos, method, path, ver, cnt, m)));
                    }
                    let prev = $o.count.min($o.headers.len());
                    if cnt > prev { clear_headers_tail(&mut $o.headers[prev..cnt]); }
                } else {
                    let written = r as usize;
                    let prev = $o.count.min($o.headers.len());
                    if written > prev { clear_headers_tail(&mut $o.headers[prev..written]); }
                }
            }
        };
        (@short_fast_secure $len:ident, $b:ident, $o:ident, $g:ident) => {
            #[cfg(target_arch = "x86_64")]
            if (16..=76).contains(&$b.len()) && !$g.has_response_leniency() && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() {
                let prev = $o.count.min($o.headers.len());
                // SAFETY: SSE2 is baseline on x86_64 and `16 <= $b.len() <= 76`.
                match unsafe { crate::simd::parse_response_short_fast::<true, crate::simd::SpanOut>($b, headers_as_uninit_mut(&mut $o.headers)) } {
                    Ok((pos, ver, code, reason, cnt)) if cnt <= $g.max_headers => {
                        ($o.version, $o.code, $o.reason, $o.count) = (ver, code, reason, cnt);
                        if prev > cnt { clear_headers_tail(&mut $o.headers[cnt..prev]); }
                        let m = SecureMetadata::_new(None, false, None, None, false, ConnectionSignals::default());
                        return Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(pos, ver, code, reason, cnt, m)));
                    }
                    Ok((_, _, _, _, written)) | Err(written) if written > prev => clear_headers_tail(&mut $o.headers[prev..written]),
                    Ok(_) | Err(_) => {}
                }
            }
        };
        (@dispatch_inline , $d:path) => { crate::simd::dispatch_parse_simd };
        (@dispatch_inline $len:ident, $d:path) => { crate::simd::dispatch_parse_response_simd };
        (@secure_req_fast , $b:ident, $pre:ident, $h:ident, $init:ident, $n:ident, $us:ident, $pok:ident, $meta:ident, $mh:ident, $g:ident) => {
            #[cfg(target_arch = "x86_64")]
            if let Some(res) = try_secure_req_fast(($b, $pre), $h, $init, ($n, $us, $pok, $meta, $mh), $g) {
                return res;
            }
        };
        (@secure_req_fast $len:ident, $b:ident, $pre:ident, $h:ident, $init:ident, $n:ident, $us:ident, $pok:ident, $meta:ident, $mh:ident, $g:ident) => {};
        ($H:ty, $C:ident, $St:ident, $rh:ident, $rc:ident, $d:path, $df:path, $scr:ident, $cfgin:ident, $fnew:path, $comp:ident,
         $parse:ident, $wh:ident, $wu:ident, $res:ident, $rwh:ident, $cf:ident, $cfwh:ident, $cfwu:ident, $cr:ident, $crwh:ident,
         $sraw:ident, $sec:ident, $swh:ident, $swu:ident, $sdef:ident, $sres:ident, $srwh:ident, $sdres:ident $(, $len:ident)?) => {
            /// Parses an HTTP/1.x message head into inline storage `o`.
            // SAFETY: `$d` verifies CPU features and writes `<= o.headers.len()` headers.
            #[inline(always)] pub fn $parse<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<usize, Error> {
                define_msg_pipeline!(@short_fast $($len)?, b, o);
                let mut h = <$H>::default();
                // SAFETY: dispatch checks CPU features and writes `<= o.headers.len()` headers.
                let r = match unsafe { define_msg_pipeline!(@dispatch_inline $($len)?, $d)(capped_head(b), &mut h, headers_as_uninit_mut(&mut o.headers)) } {
                    Ok(n) => Ok(n),
                    Err(e) => { $rh(&mut h); Err(cap_inc(e, b.len() > crate::simd::MAX_TOTAL)) }
                };
                o.apply_head_clear(h);
                r
            }
            /// Parses an HTTP/1.x message head into `h` and caller-provided header slice `hs`.
            // SAFETY: `$d` verifies CPU features and writes `<= hs.len()` headers.
            #[inline] pub fn $wh(b: &[u8], h: &mut $H, hs: &mut [Header]) -> Result<usize, Error> { parse_capped(b, h, |x, o| unsafe { $d(x, o, headers_as_uninit_mut(hs)) }, $rh) }
            /// Parses an HTTP/1.x message head into `h` and uninitialized header storage `hs`.
            // SAFETY: `$d` verifies CPU features and initializes `h.count <= hs.len()` headers.
            #[inline] pub fn $wu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(hs, |x| parse_capped(b, h, |bx, o| unsafe { $d(bx, o, x) }, $rh).map(|n| (n, h.count))) }
            /// Incrementally parses an HTTP/1.x message head into `h` and `hs` across fragmented reads.
            pub fn $rwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
                if c.is_fresh() {
                    match $wh(b, h, hs) {
                        Ok(n) => return Ok(n),
                        Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => {}
                        Err(e) => return Err(e),
                    }
                }
                run_capped_resume(b, h, c, $rh, |x, o, k| $scr::<false>(x, o, hs, k)).map(|(n, _)| n)
            }
            /// Incrementally parses an HTTP/1.x message head into inline storage `o`.
            pub fn $res<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<usize, Error> {
                if c.is_fresh() {
                    match $parse(b, o) {
                        Ok(n) => return Ok(n),
                        Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => {}
                        Err(e) => return Err(e),
                    }
                }
                let mut h = o.head(); let r = $rwh(b, &mut h, &mut o.headers, c); if matches!(r, Ok(_) | Err(Error::Incomplete)) { o.apply_head_clear(h); } else { $rc(o); } r
            }
            /// Parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency.
            #[inline] pub fn $cf<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SpanConfig) -> Result<usize, Error> { let mut h = <$H>::default(); let r = $cfgin(b, &mut h, headers_as_uninit_mut(&mut o.headers), None, g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            /// Parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency.
            #[inline] pub fn $cfwh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SpanConfig) -> Result<usize, Error> { $cfgin(b, h, headers_as_uninit_mut(hs), None, g) }
            /// Parses an HTTP/1.x message head into `h` and uninitialized `hs` with `SpanConfig` leniency.
            #[inline] pub fn $cfwu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(hs, |x| $cfgin(b, h, x, None, g).map(|n| (n, h.count))) }
            /// Incrementally parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency.
            pub fn $crwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> { $cfgin(b, h, headers_as_uninit_mut(hs), Some(c), g) }
            /// Incrementally parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency.
            pub fn $cr<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> { let mut h = o.head(); let r = $cfgin(b, &mut h, headers_as_uninit_mut(&mut o.headers), Some(c), g); if matches!(r, Err(Error::Invalid | Error::TooManyHeaders)) { $rc(o); } else { o.apply_head_clear(h); } r }
            #[inline(never)] fn $sraw(b: &[u8], h: &mut $H, hs: &mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<$St, SecureError> {
                let (pre, mh) = prepare_secure_prefix(b, g)?; $( if g.has_response_leniency() { return $len(b, pre, h, hs, None, g, mh); } )?
                // SAFETY: `$df` verifies CPU features and respects `pre` and `hs` bounds.
                let packed = unsafe { $df(pre, h, hs) };
                if (packed & crate::simd::FUSED_ERR_BIT) == 0 {
                    let (n, us_idx, path_ok, meta) = crate::simd::unpack_fused(packed);
                    // SAFETY: `$df` initialized the first `h.count <= hs.len()` elements of `hs`.
                    let init = unsafe { core::slice::from_raw_parts(hs.as_ptr().cast(), h.count) };
                    define_msg_pipeline!(@secure_req_fast $($len)?, b, pre, h, init, n, us_idx, path_ok, meta, mh, g);
                    let mut f = $fnew(g);
                    f.record_crlf(meta.strict_crlf);
                    feed_fused_headers(pre, init, us_idx, h.version, meta.strict_crlf, &mut f);
                    $comp(b, h, n, g, mh, &f, (meta, path_ok))
                } else {
                    map_secure_err(crate::simd::unpack_fused_err(packed), b.len(), mh, $St::Partial)
                }
            }
            /// Parses and security-validates an HTTP/1.x message head into inline storage `o`.
            #[inline(always)] pub fn $sec<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SecureConfig) -> Result<$St, SecureError> {
                define_msg_pipeline!(@short_fast_secure $($len)?, b, o, g);
                let mut h = <$H>::default();
                let r = $sraw(b, &mut h, headers_as_uninit_mut(&mut o.headers), g);
                if r.is_err() { $rc(o); } else { o.apply_head_clear(h); }
                r
            }
            /// Parses and security-validates an HTTP/1.x message head into `h` and `hs`.
            #[inline] pub fn $swh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SecureConfig) -> Result<$St, SecureError> { let r = $sraw(b, h, headers_as_uninit_mut(hs), g); if !matches!(r, Ok($St::Complete(_))) { $rh(h); } r }
            /// Parses and security-validates an HTTP/1.x message head into `h` and uninitialized `hs`.
            #[inline] pub fn $swu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<($St, &'h [Header]), SecureError> {
                let cap = hs.len();
                // SAFETY: `assert!(h.count <= cap)` and `$sraw` initialized the first `h.count` elements of `hs`.
                match $sraw(b, h, hs, g) { Ok($St::Complete(o)) => { assert!(h.count <= cap); Ok(($St::Complete(o), unsafe { core::slice::from_raw_parts(hs.as_ptr().cast(), h.count) })) } Ok($St::Partial) => { $rh(h); Ok(($St::Partial, &[])) } Err(e) => { $rh(h); Err(e) } }
            }
            /// Parses and security-validates an HTTP/1.x message head using default `SecureConfig` settings.
            #[inline(always)] pub fn $sdef<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<$St, SecureError> { $sec(b, o, &const { SecureConfig::new().with_max_headers(N) }) }
            /// Incrementally parses and security-validates an HTTP/1.x message head into `h` and `hs`.
            pub fn $srwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
                if c.is_fresh() {
                    match $swh(b, h, hs, g) {
                        Ok($St::Complete(out)) => return Ok($St::Complete(out)),
                        Ok($St::Partial) => {}
                        Err(e) => return Err(e),
                    }
                }
                let res = (|| {
                    let (pre, mh) = prepare_secure_prefix(b, g)?; $( if g.has_response_leniency() { return $len(b, pre, h, headers_as_uninit_mut(hs), Some(c), g, mh); } )?
                    match run_capped_resume(pre, h, c, $rh, |x, o, k| $scr::<true>(x, o, hs, k)) {
                        Ok((n, flags)) => {
                            let (mut f, crlf, init) = ($fnew(g), (flags & CUR_NON_CRLF) == 0, &hs[..h.count]);
                            f.record_crlf(crlf);
                            if (flags & CUR_US) == 0 { f.headers_no_underscores(b, init, h.version); } else { for &hdr in init { f.header(b, hdr.name, hdr.value, h.version, crlf); } }
                            let meta = HeadMeta::new(if (flags & CUR_KNOWN_METHOD) != 0 { HeadMeta::METHOD_GET } else { HeadMeta::METHOD_UNKNOWN }, crlf, 0);
                            $comp(b, h, n, g, mh, &f, (meta, false))
                        }
                        Err(e) => map_secure_err(e, b.len(), mh, $St::Partial),
                    }
                })();
                if res.is_err() { $rh(h); *c = ParseCursor::default(); } res
            }
            /// Incrementally parses and security-validates an HTTP/1.x message head into inline storage `o`.
            pub fn $sres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
                if c.is_fresh() {
                    match $sec(b, o, g) {
                        Ok($St::Complete(out)) => return Ok($St::Complete(out)),
                        Ok($St::Partial) => {}
                        Err(e) => return Err(e),
                    }
                }
                let mut h = o.head(); let r = $srwh(b, &mut h, &mut o.headers, c, g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r
            }
            /// Incrementally parses and security-validates an HTTP/1.x message head using default `SecureConfig`.
            pub fn $sdres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<$St, SecureError> { $sres(b, o, c, &const { SecureConfig::new().with_max_headers(N) }) }
        };
    }
    define_msg_pipeline! { RequestHead, RequestN, SecureStatus, reset_request_head, reset_request, dispatch_parse, crate::simd::dispatch_parse_fused, scalar_parse_request_resume, parse_req_cfg_inner, FramingState::new, secure_complete, parse_request, parse_request_with_headers, parse_request_with_uninit_headers, parse_request_resume, parse_request_resume_with_headers, parse_request_with_config, parse_request_with_headers_config, parse_request_with_uninit_headers_config, parse_request_resume_with_config, parse_request_resume_with_headers_config, secure_req_raw, parse_request_secure, parse_request_secure_with_headers, parse_request_secure_with_uninit_headers, parse_request_secure_default, parse_request_secure_resume, parse_request_secure_resume_with_headers, parse_request_secure_default_resume }
    define_msg_pipeline! { ResponseHead, ResponseN, SecureResponseStatus, reset_response_head, reset_response, dispatch_parse_response, crate::simd::dispatch_parse_response_fused, scalar_parse_response_resume, parse_resp_cfg_inner, FramingState::new_response, secure_complete_response, parse_response, parse_response_with_headers, parse_response_with_uninit_headers, parse_response_resume, parse_response_resume_with_headers, parse_response_with_config, parse_response_with_headers_config, parse_response_with_uninit_headers_config, parse_response_resume_with_config, parse_response_resume_with_headers_config, secure_resp_raw, parse_response_secure, parse_response_secure_with_headers, parse_response_secure_with_uninit_headers, parse_response_secure_default, parse_response_secure_resume, parse_response_secure_resume_with_headers, parse_response_secure_default_resume, try_lenient_resp }
    macro_rules! def_val_resp { ($($n:ident => $t:path),* $(,)?) => { $(/// Validates parsed response headers against `SecureConfig` framing rules.
    pub fn $n(b: &[u8], h: &[Header], g: &SecureConfig, v: u8, s: Option<u16>) -> Result<SecureMetadata, SecureError> { $t(b, h, g, v, s) })* }; }
    def_val_resp! { validate_response_headers => marbhttp_header_secure::validate_response_headers, validate_preparsed_response_headers => marbhttp_header_secure::validate_preparsed_response_headers }
}
