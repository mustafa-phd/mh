#![forbid(unsafe_code)]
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
pub use crate::uri;
use crate::{def_err_enum, ensure};
use core::{fmt, mem::MaybeUninit};
pub use marbhttp_header_secure::{classify_known_header, Header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader, Span};
const MAX_HEADERS: usize = 48;
trait InlineMsg {
    type Head: Default;
    fn head(&self) -> Self::Head;
    fn set_head(&mut self, h: Self::Head);
    fn apply_head_clear(&mut self, h: Self::Head);
    fn reset(&mut self);
    fn headers_mut(&mut self) -> &mut [Header];
}
#[inline]
fn run_inline<const FRESH: bool, M: InlineMsg, T, E>(o: &mut M, is_fatal: impl FnOnce(&Result<T, E>) -> bool, f: impl FnOnce(&mut M::Head, &mut [Header]) -> Result<T, E>) -> Result<T, E> {
    let mut h = if FRESH { M::Head::default() } else { o.head() };
    let r = f(&mut h, o.headers_mut());
    if is_fatal(&r) {
        o.reset();
    } else {
        o.apply_head_clear(h);
    }
    r
}
macro_rules! def_msg_types {
    (@shared ($($sl:ident : $sf:ident),*) $(, status_code: $sc:tt)?) => {
        $(
            #[doc = "Returns the corresponding byte slice from `b`."]
            #[inline]
            pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] {
                self.$sf.as_slice(b)
            }
        )*
        $(
            #[doc = "Returns the validated [`StatusCode`](crate::StatusCode) if `self.code` is in `100..=599`."]
            #[inline]
            pub const fn $sc(&self) -> Option<crate::StatusCode> {
                crate::StatusCode::from_u16(self.code)
            }
        )?
    };
    ($H:ident, $C:ident, $Alias:ident, $reset:ident, $reset_h:ident, ($($fdoc:literal, $f:ident : $ty:ty = $def:expr),*), ($($sl:ident : $sf:ident),*) $(, status_code: $sc:tt)?) => {
        #[doc = "Parsed HTTP/1.x start-line metadata and header count without inline header storage."]
        #[repr(C)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $H {
            #[doc = "Number of parsed headers stored in the accompanying header buffer."]
            pub count: usize,
            $(#[doc = $fdoc] pub $f: $ty,)*
        }
        impl $H {
            def_msg_types!(@shared ($($sl : $sf),*) $(, status_code: $sc)?);
        }
        #[doc = "Parsed HTTP/1.x message head with inline storage for up to `N` header spans."]
        #[repr(C)]
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $C<const N: usize> {
            #[doc = "Number of active parsed headers in `headers[..count]`."]
            pub count: usize,
            $(#[doc = $fdoc] pub $f: $ty,)*
            #[doc = "Inline fixed-capacity array of parsed header spans."]
            pub headers: [Header; N],
        }
        #[doc = "Convenience alias with the default inline header capacity (`48`)."]
        pub type $Alias = $C<MAX_HEADERS>;
        impl<const N: usize> Default for $C<N> {
            fn default() -> Self {
                Self { count: 0, $($f: $def,)* headers: [Header::default(); N] }
            }
        }
        impl<const N: usize> $C<N> {
            #[doc = "Returns the active parsed header spans (`&self.headers[..self.count.min(N)]`)."]
            pub fn headers_slice(&self) -> &[Header] {
                &self.headers[..self.count.min(N)]
            }
            #[doc = "Iterates over `(name, value)` byte slices for all parsed headers."]
            #[inline]
            pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> {
                HeadersIter::new(self.headers_slice(), buf)
            }
            #[doc = "Finds the first header value matching `name` (ASCII case-insensitive), returning `None` if absent or spans are out of bounds."]
            #[inline]
            pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
                get_header_in(self.headers_slice(), buf, name)
            }
            #[doc = "Iterates over all header values matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers."]
            #[inline]
            pub fn get_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> {
                get_headers_in(self.headers_slice(), buf, name)
            }
            #[doc = "Alias for [`Self::get_all`] iterating over all header values matching `name` (ASCII case-insensitive)."]
            #[inline]
            pub fn headers_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> {
                self.get_all(buf, name)
            }
            #[doc = "Builds a stack-allocated O(1) [`HeaderIndex`] over the parsed headers referencing `buf`."]
            #[inline]
            pub fn header_index(&self, buf: &[u8]) -> HeaderIndex {
                HeaderIndex::from_headers(buf, self.headers_slice())
            }
            #[doc = "Looks up the first value of `header` in O(1) using a prebuilt [`HeaderIndex`] from [`Self::header_index`]."]
            #[inline]
            pub fn get_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, header: KnownHeader) -> Option<&'a [u8]> {
                index.get(header, buf, self.headers_slice())
            }
            #[doc = "Iterates over all values of `header` in O(1) using a prebuilt [`HeaderIndex`] from [`Self::header_index`]."]
            #[inline]
            pub fn get_all_indexed<'a>(&'a self, buf: &'a [u8], index: &HeaderIndex, header: KnownHeader) -> IndexedHeaderValuesIter<'a> {
                index.get_all(header, buf, self.headers_slice())
            }
            #[doc = "Returns `(name, value)` byte slices for active header `i`, panicking if `i >= self.count`."]
            pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) {
                let h = self.headers[..self.count][i];
                (h.name.as_slice(buf), h.value.as_slice(buf))
            }
            #[doc = "Checked variant of [`Self::header_slice`] returning `None` if `i >= self.count` or spans are out of bounds."]
            pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> {
                let h = self.headers.get(..self.count)?.get(i)?;
                Some((h.name.get(buf)?, h.value.get(buf)?))
            }
            def_msg_types!(@shared ($($sl : $sf),*) $(, status_code: $sc)?);
        }
        #[inline(always)]
        pub(crate) fn $reset_h(out: &mut $H) {
            *out = $H::default();
        }
        pub(crate) fn $reset<const N: usize>(out: &mut $C<N>) {
            InlineMsg::apply_head_clear(out, $H::default());
        }
        impl<const N: usize> InlineMsg for $C<N> {
            type Head = $H;
            #[inline(always)]
            fn head(&self) -> $H { $H { count: self.count, $($f: self.$f,)* } }
            #[inline(always)]
            fn set_head(&mut self, h: $H) {
                self.count = h.count;
                $(self.$f = h.$f;)*
            }
            #[inline(always)]
            fn apply_head_clear(&mut self, h: $H) {
                let old = self.count.min(N);
                self.set_head(h);
                clear_tail_if(&mut self.headers, h.count, old);
            }
            #[inline(always)]
            fn reset(&mut self) { $reset(self); }
            #[inline(always)]
            fn headers_mut(&mut self) -> &mut [Header] { &mut self.headers }
        }
    };
}
#[cold]
#[inline(never)]
pub(crate) fn clear_headers_tail(s: &mut [Header]) {
    s.fill(Header::default());
}
#[cold]
#[inline(never)]
pub(crate) fn clear_headers_tail_uninit(s: &mut [MaybeUninit<Header>]) {
    s.fill(MaybeUninit::new(Header::default()));
}
def_msg_types!(
    RequestHead, RequestN, Request, reset_request, reset_request_head,
    ("Span of the HTTP request method.", method: Span = Span::default(), "Span of the HTTP request target/path.", path: Span = Span::default(), "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0),
    (method_slice: method, path_slice: path)
);
impl RequestHead {
    crate::impl_req_target_methods!();
}
impl<const N: usize> RequestN<N> {
    crate::impl_req_target_methods!();
    /// Finds the first `Host` header span and parses it into a zero-copy [`uri::Authority`].
    #[inline]
    pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
        let h = self.headers_slice().iter().find(|h| is_host_hdr_name(buf, h))?;
        Some(uri::parse_authority(buf, h.value))
    }
}
def_msg_types!(
    ResponseHead, ResponseN, Response, reset_response, reset_response_head,
    ("Span of the HTTP response reason phrase.", reason: Span = Span::default(), "Three-digit HTTP status code.", code: u16 = 0, "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0),
    (reason_slice: reason),
    status_code: status_code
);
pub use marbhttp_header_secure::{is_hop_by_hop_header, is_protected_forwarding_header};
#[doc = "Returns `true` if `name` is nominated as a comma-separated token in a `Connection` header value (ASCII case-insensitive)."]
#[inline]
pub fn is_connection_option(mut connection_header: &[u8], name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    loop {
        let (p, nx) = marbhttp_header_secure::_swar::split_byte_swar(connection_header, b',');
        if crate::simd::eq_ci(marbhttp_header_secure::trim_ows(p), name) {
            return true;
        }
        let Some(r) = nx else { return false };
        connection_header = r;
    }
}
#[doc = "Double-ended iterator over `(name, value)` byte slices of parsed headers."]
#[derive(Clone, Debug)]
pub struct HeadersIter<'a> {
    headers: core::slice::Iter<'a, Header>,
    buf: &'a [u8],
}
impl<'a> HeadersIter<'a> {
    #[doc = "Creates a [`HeadersIter`] over a dynamic slice of parsed [`Header`] spans referencing `buf`."]
    #[inline]
    pub fn new(headers: &'a [Header], buf: &'a [u8]) -> Self {
        Self { headers: headers.iter(), buf }
    }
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
#[doc = "Double-ended O(1)-per-step iterator over all header value slices matching a header name (ASCII case-insensitive)."]
#[derive(Clone, Debug)]
pub struct HeaderValuesIter<'a, 'n> {
    headers: core::slice::Iter<'a, Header>,
    buf: &'a [u8],
    name: &'n [u8],
    lf: u8,
    lt: u8,
}
#[inline]
fn match_header_span<'a>(h: &Header, buf: &'a [u8], name: &[u8], lf: u8, lt: u8) -> Option<&'a [u8]> {
    let nlen = name.len();
    if h.name.len as usize != nlen {
        return None;
    } else if nlen == 0 {
        return h.value.get(buf);
    }
    let nb = buf.get(h.name.off as usize..(h.name.off as usize).checked_add(nlen)?)?;
    ((nb[nlen - 1] | lf) == lt && (nlen == 1 || crate::simd::name_eq_ci_unchecked(nb, name))).then(|| h.value.get(buf)).flatten()
}
impl<'a> Iterator for HeaderValuesIter<'a, '_> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.headers.find_map(|h| match_header_span(h, self.buf, self.name, self.lf, self.lt))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.headers.len()))
    }
}
impl DoubleEndedIterator for HeaderValuesIter<'_, '_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.headers.by_ref().rev().find_map(|h| match_header_span(h, self.buf, self.name, self.lf, self.lt))
    }
}
impl core::iter::FusedIterator for HeaderValuesIter<'_, '_> {}
#[inline(always)]
fn fold_last(name: &[u8]) -> (u8, u8) {
    name.last().copied().map_or((0, 0), crate::simd::fold_byte)
}
#[doc = "Iterates over all header values matching `name` (ASCII case-insensitive) in a dynamic header slice."]
#[inline]
pub fn get_headers_in<'a, 'n>(headers: &'a [Header], buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> {
    let (lf, lt) = fold_last(name);
    HeaderValuesIter { headers: headers.iter(), buf, name, lf, lt }
}
def_err_enum!(#[doc = "Syntax error returned by the span HTTP/1.x parser APIs."] pub enum Error { Incomplete => "incomplete HTTP message", Invalid => "invalid HTTP syntax", TooManyHeaders => "too many HTTP headers" });
pub(crate) const CUR_NON_CRLF: u8 = 1;
pub(crate) const CUR_US: u8 = 2;
const CUR_KNOWN_METHOD: u8 = 4;
const CUR_PATH_OK: u8 = 8;
pub(crate) const CUR_LONG_NAME: u8 = 16;
#[doc = "Opaque resumable parser cursor for incremental HTTP/1.x head parsing."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParseCursor {
    pub(crate) offset: u32,
    pub(crate) count: u32,
    pub(crate) scan: u32,
    pub(crate) aux: u32,
    pub(crate) sec_mask: u64,
    pub(crate) phase: u8,
    pub(crate) flags: u8,
}
impl ParseCursor {
    #[doc = "Creates a fresh cursor at the start of an HTTP message."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { offset: 0, count: 0, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 }
    }
    #[doc = "Resets this cursor back to its initial state."]
    #[inline(always)]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
    #[doc = "Returns `true` if no partial parse progress is stored in this cursor."]
    #[inline(always)]
    pub const fn is_fresh(&self) -> bool {
        self.offset == 0 && self.count == 0 && self.scan == 0 && self.aux == 0 && self.sec_mask == 0 && self.phase == 0 && self.flags == 0
    }
    #[doc = "Returns the current committed byte offset where the next incremental resume will continue."]
    #[inline(always)]
    pub const fn offset(&self) -> usize {
        self.offset as usize
    }
    #[doc = "Returns the number of complete headers already parsed and preserved in this cursor."]
    #[inline(always)]
    pub const fn header_count(&self) -> usize {
        self.count as usize
    }
    #[inline(always)]
    pub(crate) const fn with(offset: usize, count: usize, scan: usize, aux: usize, phase: u8, flags: u8) -> Self {
        Self { offset: offset as u32, count: count as u32, scan: scan as u32, aux: aux as u32, sec_mask: 0, phase, flags }
    }
}
#[doc = "Finds the first header value matching `name` (ASCII case-insensitive) in a dynamic header slice, returning `None` if absent or spans are out of bounds."]
#[inline]
pub fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (lf, lt) = fold_last(name);
    headers.iter().find_map(|h| match_header_span(h, buf, name, lf, lt))
}
use crate::simd::{dispatch_parse, dispatch_parse_headers_from, dispatch_parse_response};
pub use marbhttp_header_secure::{ConnectionSignals, ParseError, RequestMethod, ResponseFraming, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus};
use marbhttp_header_secure::{FramingState, HeadMeta};
#[inline(always)]
pub(crate) fn capped_head(b: &[u8]) -> &[u8] {
    &b[..b.len().min(crate::simd::MAX_TOTAL)]
}
#[inline(always)]
pub(crate) fn cap_inc(e: Error, over: bool) -> Error {
    if e == Error::Incomplete && over {
        Error::Invalid
    } else {
        e
    }
}
#[inline(always)]
fn parse_capped<T>(b: &[u8], o: &mut T, f: impl FnOnce(&[u8], &mut T) -> Result<usize, Error>, r: fn(&mut T)) -> Result<usize, Error> {
    f(capped_head(b), o).map_err(|e| {
        r(o);
        cap_inc(e, b.len() > crate::simd::MAX_TOTAL)
    })
}
#[inline(always)]
fn parse_uninit_headers<T>(h: &mut [MaybeUninit<Header>], f: impl FnOnce(&mut crate::simd::InitBuf<'_, Header>) -> Result<T, Error>) -> Result<(T, &[Header]), Error> {
    let mut ib = crate::simd::InitBuf::new(h);
    let v = f(&mut ib)?;
    Ok((v, ib.into_init()))
}
fn run_capped_resume<T>(b: &[u8], h: &mut T, c: &mut ParseCursor, r: fn(&mut T), f: impl FnOnce(&[u8], &mut T, &mut ParseCursor) -> Result<usize, Error>) -> Result<(usize, u8, u64), Error> {
    match f(capped_head(b), h, c) {
        Ok(n) => {
            let (fl, sm) = (c.flags, c.sec_mask);
            *c = ParseCursor::default();
            Ok((n, fl, sm))
        }
        Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete),
        Err(e) => {
            r(h);
            *c = ParseCursor::default();
            Err(cap_inc(e, true))
        }
    }
}
#[inline(always)]
fn parse_headers_raw(b: &[u8], h: &mut crate::simd::InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    dispatch_parse_headers_from(capped_head(b), 0, h).map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
}
#[doc = "Parses a standalone HTTP/1.x header or trailer block into `o`, returning `(consumed, count)`."]
#[inline]
pub fn parse_headers(b: &[u8], o: &mut [Header]) -> Result<(usize, usize), Error> {
    parse_headers_raw(b, &mut crate::simd::InitBuf::from_slice(o))
}
#[doc = "Parses a standalone HTTP/1.x header block into uninitialized storage `o`."]
#[inline]
pub fn parse_headers_uninit<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> {
    parse_uninit_headers(o, |h| parse_headers_raw(b, h).map(|(n, _)| n))
}
#[doc = "Incrementally parses a standalone HTTP/1.x header block across fragmented reads without rescanning completed headers."]
pub fn parse_headers_resume(b: &[u8], o: &mut [Header], c: &mut ParseCursor) -> Result<(usize, usize), Error> {
    match crate::simd::dispatch_parse_headers_resume::<false>(capped_head(b), c.offset as usize, o, c, c.count as usize, 0) {
        Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete),
        r => {
            *c = ParseCursor::default();
            r.map_err(|e| cap_inc(e, true))
        }
    }
}
macro_rules! define_span_config {
    ($($fdoc:literal, $f:ident / $s:ident / $_g:ident),* $(,)?) => {
        #[doc = "Opt-in leniency flags for the span HTTP/1.x parser APIs."]
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct SpanConfig {
            $(#[doc = $fdoc] pub $f: bool,)*
            #[doc = "Allow non-NUL/non-CR/non-LF control bytes in header values."]
            pub allow_relaxed_header_values: bool,
        }
        impl SpanConfig {
            #[doc = "Creates a strict `SpanConfig` with all leniency flags disabled."]
            #[inline(always)]
            pub const fn new() -> Self {
                Self { $($f: false,)* allow_relaxed_header_values: false }
            }
            #[doc = "Builder setter for `allow_relaxed_header_values`."]
            #[inline(always)]
            pub const fn with_allow_relaxed_header_values(mut self, v: bool) -> Self {
                self.allow_relaxed_header_values = v;
                self
            }
            $(
                #[doc = "Builder setter for the corresponding leniency flag."]
                #[inline(always)]
                pub const fn $s(mut self, v: bool) -> Self {
                    self.$f = v;
                    self
                }
            )*
        }
        impl From<&crate::ParserConfig> for SpanConfig {
            #[inline]
            fn from(c: &crate::ParserConfig) -> Self {
                Self { $($f: c.$f,)* allow_relaxed_header_values: false }
            }
        }
    };
}
crate::for_each_compat_leniency_flag!(define_span_config);
impl SpanConfig {
    #[inline(always)]
    const fn has_resp_hdr_flags(&self) -> bool {
        self.allow_spaces_after_header_name_in_responses || self.allow_obsolete_multiline_headers_in_responses || self.ignore_invalid_headers_in_responses
    }
    #[inline(always)]
    const fn has_non_relaxed_header_leniency(&self, r: bool) -> bool {
        (r && self.has_resp_hdr_flags()) || (!r && self.ignore_invalid_headers_in_requests)
    }
    #[inline(always)]
    const fn is_strict(&self) -> bool {
        !(self.has_resp_hdr_flags()
            || self.allow_multiple_spaces_in_request_line_delimiters
            || self.allow_multiple_spaces_in_response_status_delimiters
            || self.allow_space_before_first_header_name
            || self.ignore_invalid_headers_in_requests
            || self.allow_relaxed_header_values)
    }
    #[inline(always)]
    const fn ignores_invalid_headers(&self, r: bool) -> bool {
        (r && self.ignore_invalid_headers_in_responses) || (!r && self.ignore_invalid_headers_in_requests)
    }
    #[inline(always)]
    const fn from_secure_response(c: &SecureConfig) -> Self {
        Self::new()
            .with_allow_spaces_after_header_name_in_responses(c.allow_spaces_after_header_name_in_responses)
            .with_allow_multiple_spaces_in_response_status_delimiters(c.allow_multiple_spaces_in_response_status_delimiters)
            .with_allow_relaxed_header_values(c.allow_relaxed_header_values)
    }
}
#[inline]
fn consume_eol_scalar_meta(buf: &[u8], pos: usize) -> Result<(usize, bool), Error> {
    match (buf.get(pos), buf.get(pos + 1)) {
        (None, _) | (Some(b'\r'), None) => Err(Error::Incomplete),
        (Some(b'\r'), Some(b'\n')) => Ok((pos + 2, true)),
        (Some(b'\n'), _) => Ok((pos + 1, false)),
        _ => Err(Error::Invalid),
    }
}

/// Cold-path syntax diagnostics reporting the exact error kind and byte offset.
///
/// ```
/// use marbhttp_header::span::diagnostic::{diagnose_request, SyntaxErrorKind};
///
/// let err = diagnose_request(b"GET / HTTP/9.9\r\n\r\n").unwrap();
/// assert_eq!(err.kind, SyntaxErrorKind::Version);
/// ```
pub mod diagnostic {
    use super::{Error, Header, Span, SpanConfig};
    use crate::ensure;
    use core::fmt;
    use marbhttp_header_secure::_swar::is_val_byte;

    macro_rules! def_syntax_errors { ($($v:ident => ($m:literal, $c:ident)),* $(,)?) => {
                crate::def_err_enum!(#[doc = "Classification of an HTTP/1.x syntax error reported by [`SyntaxDiagnostic`]."] pub enum SyntaxErrorKind { $($v => $m,)* });
                impl DiagOutcome {
                    pub(crate) fn into_compat<T>(res: Result<T, Self>) -> crate::Result<T> { static MAP: [crate::Error; 10] = [$(crate::Error::$c,)*];
                        match res { Ok(v) => Ok(crate::Status::Complete(v)), Err(Self::Incomplete) => Ok(crate::Status::Partial), Err(Self::Invalid(d)) => Err(MAP[d.kind as usize]) } } } }; }
    def_syntax_errors!(
        Method => ("invalid HTTP method", Token), Path => ("invalid HTTP request path", Token), Version => ("invalid HTTP version", Version),
        Status => ("invalid HTTP status code", Status), Reason => ("invalid HTTP reason phrase", Status), HeaderName => ("invalid HTTP header name", HeaderName),
        HeaderValue => ("invalid HTTP header value", HeaderValue), NewLine => ("invalid HTTP line ending", NewLine),
        TooManyHeaders => ("too many HTTP headers", TooManyHeaders), HeadTooLarge => ("HTTP head too large", HeaderName),
    );
    #[doc = "Detailed syntax error with classification and 0-based byte offset."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SyntaxDiagnostic {
        #[doc = "Category of the syntax failure."]
        pub kind: SyntaxErrorKind,
        #[doc = "Zero-based byte offset in the input buffer where the error occurred."]
        pub offset: usize,
    }
    impl fmt::Display for SyntaxDiagnostic {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} at byte offset {}", self.kind, self.offset)
        }
    }
    impl core::error::Error for SyntaxDiagnostic {}
    pub(crate) enum DiagOutcome {
        Incomplete,
        Invalid(SyntaxDiagnostic),
    }
    impl DiagOutcome {
        pub(super) fn into_err(self) -> Error {
            match self {
                Self::Incomplete => Error::Incomplete,
                Self::Invalid(d) if d.kind == SyntaxErrorKind::TooManyHeaders => Error::TooManyHeaders,
                Self::Invalid(_) => Error::Invalid,
            }
        }
    }
    pub(crate) trait HeaderSink<'b> {
        const IS_DIAG: bool = false;
        fn cap(&self) -> usize;
        fn push(&mut self, b: &'b [u8], i: usize, n: Span, v: Span);
        fn fold(&mut self, b: &'b [u8], i: usize, p: usize, ve: usize);
    }
    struct DiagSink(usize);
    impl<'b> HeaderSink<'b> for DiagSink {
        const IS_DIAG: bool = true;
        fn cap(&self) -> usize {
            self.0
        }
        fn push(&mut self, _: &'b [u8], _: usize, _: Span, _: Span) {}
        fn fold(&mut self, _: &'b [u8], _: usize, _: usize, _: usize) {}
    }
    pub(crate) fn fold_span(b: &[u8], prev_off: usize, prev_empty: bool, pos: usize, ve: usize) -> Option<(usize, usize)> {
        if prev_empty {
            Some((crate::skip_ows(&b[..ve], pos), ve))
        } else {
            (ve > prev_off).then_some((prev_off, ve))
        }
    }
    pub(super) struct SpanSink<'a, 'h>(pub &'a mut crate::simd::InitBuf<'h, Header>);
    impl<'b> HeaderSink<'b> for SpanSink<'_, '_> {
        fn cap(&self) -> usize {
            self.0.cap()
        }
        fn push(&mut self, _: &'b [u8], i: usize, name: Span, value: Span) {
            self.0.push(i, Header { name, value });
        }
        fn fold(&mut self, b: &'b [u8], i: usize, p: usize, ve: usize) {
            if let Some(prev) = self.0.get_mut(i).map(|h| &mut h.value)
                && let Some((s, e)) = fold_span(b, prev.off as usize, prev.len == 0, p, ve)
            {
                *prev = Span { off: s as u32, len: (e - s) as u32 };
            }
        }
    }
    #[inline]
    fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome {
        DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset })
    }
    fn expect_eol(b: &[u8], p: usize, non_eol: SyntaxErrorKind, bare_cr: SyntaxErrorKind) -> Result<usize, DiagOutcome> {
        super::consume_eol_scalar_meta(b, p).map(|(nx, _)| nx).map_err(|e| match e {
            Error::Incomplete => DiagOutcome::Incomplete,
            _ if b.get(p) == Some(&b'\r') => err(bare_cr, p + 1),
            _ => err(non_eol, p),
        })
    }
    fn leading_empty(b: &[u8]) -> Result<usize, DiagOutcome> {
        let mut p = 0;
        while matches!(b.get(p), Some(b'\r' | b'\n')) {
            p = expect_eol(b, p, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?;
        }
        (p < b.len()).then_some(p).ok_or(DiagOutcome::Incomplete)
    }
    pub(crate) fn version(b: &[u8], p: usize) -> Result<(u8, usize), DiagOutcome> {
        for (i, &e) in b"HTTP/1.".iter().enumerate() {
            ensure!(*b.get(p + i).ok_or(DiagOutcome::Incomplete)? == e, err(SyntaxErrorKind::Version, p + i));
        }
        match *b.get(p + 7).ok_or(DiagOutcome::Incomplete)? {
            c @ (b'0' | b'1') => Ok((c - b'0', p + 8)),
            _ => Err(err(SyntaxErrorKind::Version, p + 7)),
        }
    }
    fn scan_until(b: &[u8], mut p: usize, k: SyntaxErrorKind, bare_cr: SyntaxErrorKind, ok: impl Fn(u8) -> bool) -> Result<(usize, usize), DiagOutcome> {
        while let Some(&c) = b.get(p) {
            if matches!(c, b'\r' | b'\n') {
                return Ok((p, expect_eol(b, p, bare_cr, bare_cr)?));
            }
            ensure!(ok(c), err(k, p));
            p += 1;
        }
        Err(DiagOutcome::Incomplete)
    }
    fn skip_sp(b: &[u8], mut p: usize, multi: bool) -> usize {
        while multi && b.get(p) == Some(&b' ') {
            p += 1;
        }
        p
    }
    pub(crate) fn scalar_req_line(b: &[u8], multi: bool, utf8: bool) -> Result<(Span, Span, u8, usize), DiagOutcome> {
        let (mut p, mut sp, path_ok): (usize, [Span; 2], fn(u8) -> bool) = (leading_empty(b)?, [Span::default(); 2], if utf8 { |c| c >= 0x21 && c != 0x7f } else { |c| (33..=126).contains(&c) });
        for (i, (k, ok)) in [(SyntaxErrorKind::Method, crate::is_tchar_byte as fn(u8) -> bool), (SyntaxErrorKind::Path, path_ok)].into_iter().enumerate() {
            let st = p;
            loop {
                let &c = b.get(p).ok_or(DiagOutcome::Incomplete)?;
                if c == b' ' {
                    ensure!(p != st && !(i == 1 && utf8 && core::str::from_utf8(&b[st..p]).is_err()), err(k, st));
                    sp[i] = Span { off: st as u32, len: (p - st) as u32 };
                    p = skip_sp(b, p + 1, multi);
                    break;
                }
                ensure!(ok(c), err(k, p));
                p += 1;
            }
        }
        let (v, vp) = version(b, p)?;
        Ok((sp[0], sp[1], v, expect_eol(b, vp, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?))
    }
    pub(crate) fn scalar_resp_line(b: &[u8], multi: bool, rel: bool, diag_cr: bool) -> Result<(u8, u16, Span, usize), DiagOutcome> {
        let (v, mut p) = version(b, leading_empty(b)?)?;
        ensure!(*b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ', err(SyntaxErrorKind::Version, p));
        p = skip_sp(b, p + 1, multi);
        let mut code = 0u16;
        for i in 0..3 {
            let &c = b.get(p + i).ok_or(DiagOutcome::Incomplete)?;
            ensure!(c.is_ascii_digit(), err(SyntaxErrorKind::Status, p + i));
            code = code * 10 + (c - b'0') as u16;
        }
        p += 3;
        let bcr = if diag_cr { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::Reason };
        if *b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ' {
            p = skip_sp(b, p + 1, multi);
            let (re, nx) = scan_until(b, p, SyntaxErrorKind::Reason, bcr, |c| is_val_byte(c, rel))?;
            Ok((v, code, Span { off: p as u32, len: (re - p) as u32 }, nx))
        } else {
            Ok((v, code, Span { off: p as u32, len: 0 }, expect_eol(b, p, SyntaxErrorKind::Status, bcr)?))
        }
    }
    pub(super) fn scalar_header_one<'b, S: HeaderSink<'b>>(b: &'b [u8], pos: usize, mut cnt: usize, sink: &mut S, cfg: &SpanConfig, is_resp: bool) -> Result<(bool, usize, usize), DiagOutcome> {
        let cap = sink.cap();
        let (sp_a, fold, ign, rel, bcr) = (
            is_resp && cfg.allow_spaces_after_header_name_in_responses,
            is_resp && cfg.allow_obsolete_multiline_headers_in_responses,
            cfg.ignores_invalid_headers(is_resp),
            cfg.allow_relaxed_header_values,
            if S::IS_DIAG { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::HeaderValue },
        );
        let skip_ln = |p, k| scan_until(b, p, k, SyntaxErrorKind::NewLine, |c| c != 0).map(|(_, nx)| nx);
        let scan_v = |p| match scan_until(b, p, SyntaxErrorKind::HeaderValue, bcr, |c| is_val_byte(c, rel)) {
            Ok((ve, nx)) => Ok((Some(crate::scalar::trim_ows(b, p, ve).1), nx)),
            Err(DiagOutcome::Invalid(_)) if ign => Ok((None, skip_ln(p, SyntaxErrorKind::HeaderValue)?)),
            Err(e) => Err(e),
        };
        let bad = |p, ep, k| if ign { skip_ln(p, k) } else { Err(err(k, ep)) };
        let &b0 = b.get(pos).ok_or(DiagOutcome::Incomplete)?;
        if matches!(b0, b'\r' | b'\n') {
            return Ok((true, expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, cnt));
        }
        if fold && matches!(b0, b' ' | b'\t') && cnt > 0 {
            let (ve, nx) = scan_v(pos)?;
            if let Some(ve) = ve {
                sink.fold(b, cnt - 1, pos, ve);
            }
            return Ok((false, nx, cnt));
        }
        if b0 <= 32 {
            return Ok((false, bad(pos, pos, SyntaxErrorKind::HeaderName)?, cnt));
        }
        ensure!(!(S::IS_DIAG && !ign && cnt >= cap), err(SyntaxErrorKind::TooManyHeaders, pos));
        let ne = pos + b[pos..].iter().take_while(|&&c| crate::is_tchar_byte(c)).count();
        let p = if sp_a { crate::skip_ows(b, ne) } else { ne };
        let &sep = b.get(p).ok_or(DiagOutcome::Incomplete)?;
        if sep != b':' || ne == pos {
            return Ok((false, bad(p, if sep == b':' { pos } else { p }, SyntaxErrorKind::HeaderName)?, cnt));
        }
        let vs = crate::skip_ows(b, p + 1);
        let (ve, nx) = scan_v(vs)?;
        if let Some(ve) = ve {
            ensure!(cnt < cap, err(SyntaxErrorKind::TooManyHeaders, pos));
            sink.push(b, cnt, Span { off: pos as u32, len: (ne - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            cnt += 1;
        }
        Ok((false, nx, cnt))
    }
    pub(super) fn skip_first_hdr_space(b: &[u8], pos: usize) -> Result<(usize, Option<usize>), DiagOutcome> {
        let p = crate::skip_ows(b, pos);
        Ok((p, matches!(*b.get(p).ok_or(DiagOutcome::Incomplete)?, b'\r' | b'\n').then(|| expect_eol(b, p, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)).transpose()?))
    }
    pub(crate) fn scalar_headers<'b, S: HeaderSink<'b>>(b: &'b [u8], mut pos: usize, sink: &mut S, cfg: &SpanConfig, is_resp: bool) -> Result<(usize, usize), DiagOutcome> {
        let mut cnt = 0usize;
        if cfg.allow_space_before_first_header_name {
            match skip_first_hdr_space(b, pos)? {
                (_, Some(end)) => return Ok((end, 0)),
                (p, None) => pos = p,
            }
        }
        loop {
            let (done, nx, nc) = scalar_header_one(b, pos, cnt, sink, cfg, is_resp)?;
            if done {
                return Ok((nx, nc));
            }
            (pos, cnt) = (nx, nc);
        }
    }
    fn diagnose_run(b: &[u8], cap: usize, cfg: &SpanConfig, mode: u8) -> Option<SyntaxDiagnostic> {
        let (head, mut sink) = (super::capped_head(b), DiagSink(cap));
        let res = match mode {
            0 => scalar_req_line(head, cfg.allow_multiple_spaces_in_request_line_delimiters, false).and_then(|x| scalar_headers(head, x.3, &mut sink, cfg, false)),
            1 => scalar_resp_line(head, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).and_then(|x| scalar_headers(head, x.3, &mut sink, cfg, true)),
            _ => scalar_headers(head, 0, &mut sink, cfg, cfg.has_resp_hdr_flags()),
        };
        match res {
            Ok(_) => None,
            Err(DiagOutcome::Incomplete) => (b.len() > crate::simd::MAX_TOTAL).then_some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL }),
            Err(DiagOutcome::Invalid(d)) => Some(d),
        }
    }
    macro_rules! def_diag_api {
        ($($base:ident, $cap:ident, $cfg:ident, $m:literal);* $(;)?) => {
            $(
                #[doc = "Diagnoses an HTTP/1.x input with default header capacity, returning `None` if valid or incomplete."]
                #[cold] #[inline(never)] pub fn $base(b: &[u8]) -> Option<SyntaxDiagnostic> { $cap(b, super::MAX_HEADERS) }
                #[doc = "Diagnoses an HTTP/1.x input with custom header capacity `c`."]
                #[cold] #[inline(never)] pub fn $cap(b: &[u8], c: usize) -> Option<SyntaxDiagnostic> { diagnose_run(b, c, &SpanConfig::new(), $m) }
                #[doc = "Diagnoses an HTTP/1.x input with custom header capacity `c` and `SpanConfig` leniency `g`."]
                #[cold] #[inline(never)] pub fn $cfg(b: &[u8], c: usize, g: &SpanConfig) -> Option<SyntaxDiagnostic> { diagnose_run(b, c, g, $m) }
            )*
        };
    }
    def_diag_api!(
        diagnose_request, diagnose_request_with_cap, diagnose_request_with_config, 0;
        diagnose_response, diagnose_response_with_cap, diagnose_response_with_config, 1;
        diagnose_headers, diagnose_headers_with_cap, diagnose_headers_with_config, 2
    );
}

fn parse_headers_cfg_simd(head: &[u8], mut pos: usize, mut cnt: usize, dst: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool) -> Result<(usize, usize), Error> {
    let set_cur = |c: &mut Option<&mut ParseCursor>, p, n| {
        if let Some(k) = c.as_deref_mut() {
            *k = ParseCursor::with(p, n, 0, 0, 1, 0);
        }
    };
    if cnt == 0 && cfg.allow_space_before_first_header_name {
        match diagnostic::skip_first_hdr_space(head, pos).map_err(diagnostic::DiagOutcome::into_err) {
            Ok((_, Some(end))) => return Ok((end, 0)),
            Ok((p, None)) => pos = p,
            Err(Error::Incomplete) => {
                set_cur(&mut c, crate::skip_ows(head, pos), 0);
                return Err(Error::Incomplete);
            }
            Err(e) => return Err(e),
        }
    }
    let (non_rel, ign) = (cfg.has_non_relaxed_header_leniency(is_resp), cfg.ignores_invalid_headers(is_resp));
    loop {
        (pos, cnt) = match crate::simd::dispatch_parse_headers_partial(head, pos, dst, cnt, cfg.allow_relaxed_header_values) {
            crate::simd::PartialHeaders::Done(end, total_cnt) => return Ok((end, total_cnt)),
            crate::simd::PartialHeaders::Incomplete(p, cur_cnt) => {
                set_cur(&mut c, p, cur_cnt);
                return Err(Error::Incomplete);
            }
            crate::simd::PartialHeaders::TooManyHeaders(p, cur_cnt) if ign => (p, cur_cnt),
            crate::simd::PartialHeaders::TooManyHeaders(..) => return Err(Error::TooManyHeaders),
            crate::simd::PartialHeaders::Stop(p, cur_cnt) if non_rel => (p, cur_cnt),
            crate::simd::PartialHeaders::Stop(..) => return Err(Error::Invalid),
        };
        set_cur(&mut c, pos, cnt);
        let (done, nx, nc) = diagnostic::scalar_header_one(head, pos, cnt, &mut diagnostic::SpanSink(dst), cfg, is_resp).map_err(diagnostic::DiagOutcome::into_err)?;
        if done {
            return Ok((nx, nc));
        }
        (pos, cnt) = (nx, nc);
    }
}
fn parse_head_cfg_core(
    b: &[u8], dst: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool, line: impl FnOnce(&[u8]) -> Result<usize, Error>,
) -> Result<(usize, usize), Error> {
    let head = capped_head(b);
    let r = (|| {
        let (p, cnt) = if let Some(k) = c.as_deref().filter(|k| !k.is_fresh()) {
            ensure!(k.phase == 1 && (k.count as usize) <= dst.cap() && (k.offset as usize) <= head.len(), Error::Invalid);
            (k.offset as usize, k.count as usize)
        } else {
            (line(head)?, 0)
        };
        parse_headers_cfg_simd(head, p, cnt, dst, c.as_deref_mut(), cfg, is_resp)
    })();
    if !matches!(r, Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL)
        && let Some(k) = c
    {
        *k = ParseCursor::default();
    }
    r.map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
}
fn parse_msg_cfg<H: Copy + Default>(
    b: &[u8], head: &mut H, hs: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, (cfg, is_resp): (&SpanConfig, bool),
    (set_c, strict): (fn(&mut H, usize), impl FnOnce(&[u8], &mut H, &mut crate::simd::InitBuf<'_, Header>) -> Result<usize, Error>), line: impl FnOnce(&[u8], &mut H) -> Result<usize, Error>,
) -> Result<usize, Error> {
    if c.is_none() && cfg.is_strict() {
        return parse_capped(b, head, |cap, h| strict(cap, h, hs), |h| *h = H::default());
    }
    let mut h = if c.as_deref().is_none_or(ParseCursor::is_fresh) { H::default() } else { *head };
    let res = parse_head_cfg_core(b, hs, c.as_deref_mut(), cfg, is_resp, |x| line(x, &mut h));
    match (&res, c) {
        (Ok((_, cnt)), _) => {
            set_c(&mut h, *cnt);
            *head = h;
        }
        (Err(Error::Incomplete), Some(k)) => {
            set_c(&mut h, k.count as usize);
            *head = h;
        }
        _ => *head = H::default(),
    }
    res.map(|(end, _)| end)
}
#[inline]
fn parse_resp_cfg_inner(b: &[u8], head: &mut ResponseHead, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
    parse_msg_cfg(b, head, hs, c, (cfg, true), (|h, n| h.count = n, dispatch_parse_response), |x, h| {
        let (v, co, mut r, p) = if cfg.allow_multiple_spaces_in_response_status_delimiters || cfg.allow_relaxed_header_values {
            diagnostic::scalar_resp_line(x, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).map_err(diagnostic::DiagOutcome::into_err)?
        } else {
            let (v, co, r, p, _, _) = parse_response_line_meta_with(x, 0, crate::simd::scan_reason_fast_baseline)?;
            (v, co, r, p)
        };
        while cfg.allow_multiple_spaces_in_response_status_delimiters && r.len > 0 && x[r.off as usize] == b' ' {
            (r.off, r.len) = (r.off + 1, r.len - 1);
        }
        (h.version, h.code, h.reason) = (v, co, r);
        Ok(p)
    })
}
#[inline]
fn parse_req_cfg_inner(b: &[u8], head: &mut RequestHead, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
    parse_msg_cfg(b, head, hs, c, (cfg, false), (|h, n| h.count = n, dispatch_parse), |x, h| {
        let (m, pa, v, p) = if cfg.allow_multiple_spaces_in_request_line_delimiters {
            diagnostic::scalar_req_line(x, true, false).map_err(diagnostic::DiagOutcome::into_err)?
        } else {
            let (m, pa, v, p, _) = parse_request_line_meta(x, 0)?;
            (m, pa, v, p)
        };
        (h.method, h.path, h.version) = (m, pa, v);
        Ok(p)
    })
}
#[inline]
fn parse_headers_cfg_raw(b: &[u8], hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<(usize, usize), Error> {
    if c.is_none() && g.is_strict() {
        return parse_headers_raw(b, hs);
    }
    parse_head_cfg_core(b, hs, c, g, g.has_resp_hdr_flags(), |_| Ok(0))
}
#[doc = "Parses a standalone HTTP/1.x header block with opt-in `SpanConfig` leniency."]
#[inline]
pub fn parse_headers_with_config(b: &[u8], o: &mut [Header], g: &SpanConfig) -> Result<(usize, usize), Error> {
    parse_headers_cfg_raw(b, &mut crate::simd::InitBuf::from_slice(o), None, g)
}
#[doc = "Parses a standalone HTTP/1.x header block into uninitialized storage with `SpanConfig` leniency."]
#[inline]
pub fn parse_headers_uninit_with_config<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> {
    parse_uninit_headers(o, |h| parse_headers_cfg_raw(b, h, None, g).map(|(n, _)| n))
}
#[doc = "Incrementally parses a standalone HTTP/1.x header block with `SpanConfig` leniency."]
pub fn parse_headers_resume_with_config(b: &[u8], o: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<(usize, usize), Error> {
    parse_headers_cfg_raw(b, &mut crate::simd::InitBuf::from_slice(o), Some(c), g)
}
#[inline]
fn finish_resume_headers<const FUSED: bool, const IS_RESP: bool>(b: &[u8], p: usize, hs: &mut [Header], c: &mut ParseCursor, cnt: usize, oc: &mut usize, init_flags: Option<u8>) -> Result<usize, Error> {
    if let Some(fl) = init_flags {
        (*oc, *c) = (0, ParseCursor::with(p, 0, 0, 0, 0, fl));
    }
    let slm = if !FUSED {
        0
    } else if IS_RESP {
        marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP
    } else {
        marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ
    };
    crate::simd::dispatch_parse_headers_resume::<FUSED>(b, p, hs, c, cnt, slm)
        .map(|(e, n)| {
            *oc = n;
            e
        })
        .inspect_err(|&e| {
            if e == Error::Incomplete {
                *oc = c.count as usize;
            }
        })
}
fn skip_lead_resume(b: &[u8], c: &mut ParseCursor, on_fresh: impl FnOnce()) -> Result<(usize, bool), Error> {
    if c.phase == 5 {
        let sc = c.scan as usize;
        ensure!(c.count == 0 && c.offset == 0 && c.aux == 0 && sc != 0 && sc <= b.len() && b[sc - 1] == b'\n', Error::Invalid);
        let (p, crlf) = skip_crlf_loop_meta(b, sc, Some(c))?;
        Ok((p, (c.flags & CUR_NON_CRLF) == 0 && crlf))
    } else {
        ensure!(c.is_fresh(), Error::Invalid);
        on_fresh();
        skip_leading_empty_lines_with(b, 0, Some(c))
    }
}
#[inline]
fn scan_method_token_end(b: &[u8], mut e: usize) -> Result<usize, Error> {
    while e < b.len() && b[e] != b' ' {
        ensure!(crate::is_tchar_byte(b[e]), Error::Invalid);
        e += 1;
    }
    Ok(e)
}
fn request_line_method_from(b: &[u8], ms: usize, sc: usize, c: &mut ParseCursor) -> Result<(Span, usize, bool), Error> {
    if sc == ms
        && ms < b.len()
        && let Some((ml, mw, _)) = match_known_method(b, ms)
    {
        return Ok((Span { off: ms as u32, len: ml as u32 }, ms + mw, true));
    }
    let e = scan_method_token_end(b, sc)?;
    if e >= b.len() {
        if e > ms || ms > 0 {
            *c = if e > ms { ParseCursor::with(ms, 0, e, 0, 6, c.flags) } else { ParseCursor::with(0, 0, ms, 0, 5, c.flags) };
        }
        return Err(Error::Incomplete);
    }
    ensure!(e != ms, Error::Invalid);
    Ok((Span { off: ms as u32, len: (e - ms) as u32 }, e + 1, false))
}
fn scalar_parse_request_resume<const FUSED: bool>(b: &[u8], o: &mut RequestHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
    ensure!(c.count as usize <= hs.len() && c.phase != 4 && c.phase <= 6 && c.flags <= 31, Error::Invalid);
    if matches!(c.phase, 3 | 5 | 6) || c.offset == 0 {
        if c.phase != 3 {
            let (m, sc, lead_crlf) = if c.phase == 6 {
                let (tot, ms, sc) = (b.len(), c.offset as usize, c.scan as usize);
                ensure!(c.count == 0 && c.aux == 0 && ms < tot && sc > ms && sc <= tot && (ms == 0 || b[ms - 1] == b'\n') && crate::is_tchar_byte(b[ms]) && crate::is_tchar_byte(b[sc - 1]), Error::Invalid);
                (ms, sc, (c.flags & CUR_NON_CRLF) == 0)
            } else {
                let (m, lc) = skip_lead_resume(b, c, || reset_request_head(o))?;
                c.flags |= u8::from(!lc) * CUR_NON_CRLF;
                (m, m, lc)
            };
            let (ms, ps, known) = request_line_method_from(b, m, sc, c)?;
            let init_pok = FUSED && known && b[ms.off as usize] != b'C';
            let fl = (u8::from(!lead_crlf) * CUR_NON_CRLF) | (u8::from(known) * CUR_KNOWN_METHOD) | (u8::from(init_pok) * CUR_PATH_OK);
            *c = ParseCursor::with(ps, 0, ps, ms.off as usize, 3, fl);
        }
        let (total, pstart, moff, scan) = (b.len(), c.offset as usize, c.aux as usize, c.scan as usize);
        ensure!(c.count == 0 && pstart > moff && pstart <= total && scan >= pstart && scan <= total, Error::Invalid);
        let mut pok = FUSED && (c.flags & CUR_PATH_OK) != 0;
        let pos = match crate::simd::path_scan_resume::<FUSED>(b, scan, &mut pok) {
            crate::simd::PathScan::Space(p) if p > pstart => p,
            crate::simd::PathScan::Eof => {
                c.scan = total as u32;
                c.flags &= !(u8::from(FUSED && !pok) * CUR_PATH_OK);
                return Err(Error::Incomplete);
            }
            _ => return Err(Error::Invalid),
        };
        c.flags &= !(u8::from(FUSED && !(pok && b[pstart] == b'/' && (pos - pstart == 1 || b[pstart + 1] != b'/'))) * CUR_PATH_OK);
        c.scan = pos as u32;
        let (ver, end, line_crlf) = version_and_crlf_meta(b, pos + 1)?;
        (o.method, o.path, o.version) = (Span { off: c.aux, len: c.offset - c.aux - 1 }, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver);
        return finish_resume_headers::<FUSED, false>(b, end, hs, c, 0, &mut o.count, Some(c.flags | (u8::from(!line_crlf) * CUR_NON_CRLF)));
    }
    finish_resume_headers::<FUSED, false>(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, None)
}
fn scalar_parse_response_resume<const FUSED: bool>(b: &[u8], o: &mut ResponseHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
    ensure!(c.count as usize <= hs.len() && c.phase != 3 && c.phase <= 5 && c.flags <= 31, Error::Invalid);
    if matches!(c.phase, 4 | 5) || c.offset == 0 {
        let (v, co, r, pos, fl) = if c.phase == 4 {
            let (total, rs, scan, ver, code) = (b.len(), c.offset as usize, c.scan as usize, (c.aux >> 16) as u8, (c.aux & 0xFFFF) as u16);
            ensure!(c.count == 0 && (c.aux >> 17) == 0 && code <= 999 && rs >= 13 && rs <= total && scan >= rs && scan <= total && b[rs - 1] == b' ', Error::Invalid);
            let (r, pos, rc) = scan_reason_line(b, rs, scan, Some(c))?;
            (ver, code, r, pos, u8::from(!((c.flags & CUR_NON_CRLF) == 0 && rc)) * CUR_NON_CRLF)
        } else {
            let (st, lc) = skip_lead_resume(b, c, || reset_response_head(o))?;
            let lfl = u8::from(!lc) * CUR_NON_CRLF;
            if st > 0 {
                *c = ParseCursor::with(0, 0, st, 0, 5, lfl);
            }
            let (v, co, r, p, cr) = match try_resp_prefix_17(b, st).unwrap_or_else(|| response_line_prefix_after_empty_lines(b, st))? {
                ResponseLinePrefix::Done(v, co, r, p, cr) => (v, co, r, p, cr),
                ResponseLinePrefix::Reason(v, co, rs) => {
                    let (r, p, rc) = match crate::simd::scan_reason_fast(b, rs) {
                        Some(hit) => hit,
                        None => {
                            *c = ParseCursor::with(rs, 0, rs, ((v as usize) << 16) | co as usize, 4, lfl);
                            scan_reason_line(b, rs, rs, Some(c))?
                        }
                    };
                    (v, co, r, p, rc)
                }
            };
            (v, co, r, p, lfl | (u8::from(!cr) * CUR_NON_CRLF))
        };
        (o.version, o.code, o.reason) = (v, co, r);
        return finish_resume_headers::<FUSED, true>(b, pos, hs, c, 0, &mut o.count, Some(fl));
    }
    finish_resume_headers::<FUSED, true>(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, None)
}
#[cold]
#[inline(never)]
fn scan_leading_empty_lines(buf: &[u8], limit: usize, strict_crlf: bool) -> Result<(usize, bool), SecureError> {
    let (mut pos, mut n, mut all_crlf) = (0usize, 0usize, true);
    while let Some(&b0) = buf.get(pos) {
        let step = match (b0, buf.get(pos + 1)) {
            (b'\r', Some(&b'\n')) => 2,
            (b'\n', _) => {
                all_crlf = false;
                1
            }
            _ => break,
        };
        n += 1;
        ensure!(n <= limit, if step == 1 && strict_crlf { SecureError::BareLineEnding } else { SecureError::TooManyLeadingEmptyLines });
        pos += step;
    }
    Ok((pos, all_crlf))
}
#[inline]
pub(crate) fn match_known_method_u64(w8: u64) -> Option<(usize, usize, u8)> {
    match &(w8 as u32).to_le_bytes() {
        b"GET " => Some((3, 4, HeadMeta::METHOD_GET)),
        b"PUT " => Some((3, 4, HeadMeta::METHOD_PUT)),
        b"POST" if (w8 & 0xFF_FFFF_FFFF) == u64::from_le_bytes(*b"POST \0\0\0") => Some((4, 5, HeadMeta::METHOD_POST)),
        b"HEAD" if (w8 & 0xFF_FFFF_FFFF) == u64::from_le_bytes(*b"HEAD \0\0\0") => Some((4, 5, HeadMeta::METHOD_HEAD)),
        b"DELE" if (w8 & 0xFF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") => Some((6, 7, HeadMeta::METHOD_DELETE)),
        b"PATC" if (w8 & 0xFFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") => Some((5, 6, HeadMeta::METHOD_PATCH)),
        b"TRAC" if (w8 & 0xFFFF_FFFF_FFFF) == u64::from_le_bytes(*b"TRACE \0\0") => Some((5, 6, HeadMeta::METHOD_TRACE)),
        b"OPTI" if w8 == u64::from_le_bytes(*b"OPTIONS ") => Some((7, 8, HeadMeta::METHOD_OPTIONS)),
        b"CONN" if w8 == u64::from_le_bytes(*b"CONNECT ") => Some((7, 8, HeadMeta::METHOD_CONNECT)),
        _ => None,
    }
}
#[inline]
fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize, u8)> {
    let rem = buf.len() - pos;
    if rem < 4 {
        return None;
    }
    let w8 = if rem >= 8 {
        crate::simd::read_le_u64(buf, pos)
    } else {
        let mut tmp = [0u8; 8];
        tmp[..rem].copy_from_slice(&buf[pos..]);
        u64::from_le_bytes(tmp)
    };
    match_known_method_u64(w8)
}
#[cold]
#[inline(never)]
fn skip_crlf_loop_meta(b: &[u8], mut p: usize, mut c: Option<&mut ParseCursor>) -> Result<(usize, bool), Error> {
    let mut all_crlf = true;
    while !b.get(p).is_some_and(|&f| !matches!(f, b'\r' | b'\n')) {
        let (nx, cr) = consume_eol_scalar_meta(b, p).inspect_err(|&e| {
            if e == Error::Incomplete
                && p > 0
                && let Some(k) = c.as_deref_mut()
            {
                *k = ParseCursor::with(0, 0, p, 0, 5, k.flags | (u8::from(!all_crlf) * CUR_NON_CRLF));
            }
        })?;
        (p, all_crlf) = (nx, all_crlf & cr);
    }
    Ok((p, all_crlf))
}
#[inline]
fn skip_leading_empty_lines_with(b: &[u8], p: usize, c: Option<&mut ParseCursor>) -> Result<(usize, bool), Error> {
    if b.get(p).is_some_and(|&f| !matches!(f, b'\r' | b'\n')) {
        Ok((p, true))
    } else {
        skip_crlf_loop_meta(b, p, c)
    }
}
#[inline]
pub(crate) fn parse_request_line_meta(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize, HeadMeta), Error> {
    let (ms, ps, mut meta) = request_line_prefix_meta::<true>(buf, pos)?;
    let p = match crate::simd::path_scan(buf, ps) {
        crate::simd::PathScan::Space(p) if p > ps => p,
        crate::simd::PathScan::Eof => return Err(Error::Incomplete),
        _ => return Err(Error::Invalid),
    };
    let (ver, next, lc) = version_and_crlf_meta(buf, p + 1)?;
    meta.strict_crlf &= lc;
    Ok((ms, Span { off: ps as u32, len: (p - ps) as u32 }, ver, next, meta))
}
const EMPTY_META: HeadMeta = HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0);
#[cold]
#[inline(never)]
fn request_line_prefix_slow<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
    let (pos, lc) = skip_leading_empty_lines_with(buf, pos, None)?;
    let (ml, mw, tag) = match match_known_method(buf, pos) {
        Some(v) => v,
        None => {
            let e = scan_method_token_end(buf, pos)?;
            ensure!(e < buf.len(), Error::Incomplete);
            ensure!(e != pos, Error::Invalid);
            (e - pos, e - pos + 1, HeadMeta::METHOD_UNKNOWN)
        }
    };
    Ok((Span { off: pos as u32, len: ml as u32 }, pos + mw, if FUSED { HeadMeta::new(tag, lc, 0) } else { EMPTY_META }))
}
#[inline(always)]
pub(crate) fn request_line_prefix_meta<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
    if crate::simd::get_le_u32(buf, pos) == Some(u32::from_le_bytes(*b"GET ")) {
        return Ok((Span { off: pos as u32, len: 3 }, pos + 4, if FUSED { HeadMeta::new(HeadMeta::METHOD_GET, true, 0) } else { EMPTY_META }));
    }
    request_line_prefix_slow::<FUSED>(buf, pos)
}
#[inline(always)]
fn parse_http_version_u64(v: u64) -> Result<u8, Error> {
    ensure!((v ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56) == 0, Error::Invalid);
    Ok(((v >> 56) & 1) as u8)
}
#[cold]
#[inline(never)]
fn parse_http_version(buf: &[u8], pos: usize) -> Result<u8, Error> {
    let Some(v) = crate::simd::get_le_u64(buf, pos) else {
        let a = &buf[pos..];
        return Err(if a != &b"HTTP/1."[..a.len()] { Error::Invalid } else { Error::Incomplete });
    };
    parse_http_version_u64(v)
}
#[inline]
pub(crate) fn version_and_crlf_meta(buf: &[u8], pos: usize) -> Result<(u8, usize, bool), Error> {
    if let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<10>) {
        let (ver, nl) = (parse_http_version_u64(crate::simd::read_le_u64(c, 0))?, crate::simd::read_le_u16(c, 8));
        return match nl {
            x if x == u16::from_le_bytes(*b"\r\n") => Ok((ver, pos + 10, true)),
            _ if c[8] == b'\n' => Ok((ver, pos + 9, false)),
            _ => Err(Error::Invalid),
        };
    }
    let (v, (n, c)) = (parse_http_version(buf, pos)?, consume_eol_scalar_meta(buf, pos + 8)?);
    Ok((v, n, c))
}
#[inline(always)]
pub(crate) const fn parse_status_code_3(b0: u8, b1: u8, b2: u8) -> Option<u16> {
    let (d0, d1, d2) = (b0.wrapping_sub(b'0'), b1.wrapping_sub(b'0'), b2.wrapping_sub(b'0'));
    if (d0 <= 9) & (d1 <= 9) & (d2 <= 9) {
        Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
    } else {
        None
    }
}
enum ResponseLinePrefix {
    Done(u8, u16, Span, usize, bool),
    Reason(u8, u16, usize),
}
#[inline]
fn parse_status_prefix_w16(pos: usize, lo: u64, hi: u64) -> Result<ResponseLinePrefix, Error> {
    let ver = parse_http_version_u64(lo)?;
    ensure!((hi as u8) == b' ', Error::Invalid);
    let code = parse_status_code_3((hi >> 8) as u8, (hi >> 16) as u8, (hi >> 24) as u8).ok_or(Error::Invalid)?;
    let ((b12, b13, b14), done) =
        (((hi >> 32) as u8, (hi >> 40) as u8, (hi >> 48) as u8), |off: usize, nxt: usize, cr: bool| Ok(ResponseLinePrefix::Done(ver, code, Span { off: (pos + off) as u32, len: 0 }, pos + nxt, cr)));
    match b12 {
        b' ' => match b13 {
            b'\r' if b14 == b'\n' => done(13, 15, true),
            b'\r' => Err(Error::Invalid),
            b'\n' => done(13, 14, false),
            _ => Ok(ResponseLinePrefix::Reason(ver, code, pos + 13)),
        },
        b'\r' if b13 == b'\n' => done(12, 14, true),
        b'\n' => done(12, 13, false),
        _ => Err(Error::Invalid),
    }
}
#[inline]
fn try_resp_prefix_17(buf: &[u8], pos: usize) -> Option<Result<ResponseLinePrefix, Error>> {
    if buf.len().saturating_sub(pos) < 17 {
        return None;
    }
    let (lo, hi) = (crate::simd::read_le_u64(buf, pos), crate::simd::read_le_u64(buf, pos + 8));
    if lo == u64::from_le_bytes(*b"HTTP/1.1") && hi == u64::from_le_bytes(*b" 200 OK\r") && buf[pos + 16] == b'\n' {
        return Some(Ok(ResponseLinePrefix::Done(1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17, true)));
    }
    (!matches!(lo as u8, b'\r' | b'\n')).then(|| parse_status_prefix_w16(pos, lo, hi))
}
#[cold]
#[inline(never)]
fn response_line_prefix_after_empty_lines(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
    if let Some(r) = try_resp_prefix_17(buf, pos) {
        return r;
    }
    let (ver, p) = (parse_http_version(buf, pos)?, pos + 8);
    ensure!(*buf.get(p).ok_or(Error::Incomplete)? == b' ', Error::Invalid);
    if buf.len() - (p + 1) < 3 {
        return Err(if buf[p + 1..].iter().any(|&b| !b.is_ascii_digit()) { Error::Invalid } else { Error::Incomplete });
    }
    let code = parse_status_code_3(buf[p + 1], buf[p + 2], buf[p + 3]).ok_or(Error::Invalid)?;
    if *buf.get(p + 4).ok_or(Error::Incomplete)? == b' ' {
        Ok(ResponseLinePrefix::Reason(ver, code, p + 5))
    } else {
        let (nx, cr) = consume_eol_scalar_meta(buf, p + 4)?;
        Ok(ResponseLinePrefix::Done(ver, code, Span { off: (p + 4) as u32, len: 0 }, nx, cr))
    }
}
#[cold]
#[inline(never)]
fn scan_reason_line(buf: &[u8], rs: usize, scan: usize, mut cursor: Option<&mut ParseCursor>) -> Result<(Span, usize, bool), Error> {
    let set_scan = |c: &mut Option<&mut ParseCursor>, v: usize| {
        if let Some(k) = c.as_deref_mut() {
            k.scan = v as u32;
        }
    };
    let ep = match crate::scalar::swar_value_scan_inner::<false>(buf, scan) {
        crate::scalar::SwarValueScan::Eol(e, _) => e,
        crate::scalar::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::scalar::SwarValueScan::Eof => {
            set_scan(&mut cursor, buf.len());
            return Err(Error::Incomplete);
        }
    };
    let (nx, cr) = consume_eol_scalar_meta(buf, ep).inspect_err(|&e| {
        if e == Error::Incomplete {
            set_scan(&mut cursor, ep);
        }
    })?;
    Ok((Span { off: rs as u32, len: (ep - rs) as u32 }, nx, cr))
}
#[inline]
fn finish_resp_line_prefix(buf: &[u8], pref: ResponseLinePrefix, lc: bool, scan_reason: impl FnOnce(&[u8], usize) -> Option<(Span, usize, bool)>) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    let (v, c, r, nx, cr, asc) = match pref {
        ResponseLinePrefix::Done(v, c, r, nx, cr) => (v, c, r, nx, cr, true),
        ResponseLinePrefix::Reason(v, c, rs) => match scan_reason(buf, rs) {
            Some((r, nx, cr)) => (v, c, r, nx, cr, true),
            None => {
                let (r, nx, cr) = scan_reason_line(buf, rs, rs, None)?;
                (v, c, r, nx, cr, false)
            }
        },
    };
    Ok((v, c, r, nx, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, lc & cr, 0), asc))
}
#[cold]
#[inline(never)]
fn parse_response_line_meta_slow(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    let (st, lc) = skip_leading_empty_lines_with(buf, pos, None)?;
    finish_resp_line_prefix(buf, response_line_prefix_after_empty_lines(buf, st)?, lc, crate::simd::scan_reason_fast)
}
#[inline]
pub(crate) fn parse_response_line_meta_with(buf: &[u8], pos: usize, scan_reason: impl FnOnce(&[u8], usize) -> Option<(Span, usize, bool)>) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    if let Some(r) = try_resp_prefix_17(buf, pos) {
        return finish_resp_line_prefix(buf, r?, true, scan_reason);
    }
    parse_response_line_meta_slow(buf, pos)
}
#[inline(always)]
pub(crate) fn secure_native_prefix<'a>(b: &'a [u8], g: &SecureConfig) -> (&'a [u8], usize) {
    let mh = g.max_head.min(crate::simd::MAX_TOTAL);
    (if b.len() > mh { &b[..(mh + 1).min(crate::simd::MAX_TOTAL)] } else { b }, mh)
}
#[inline(always)]
fn prepare_secure_prefix<'a>(b: &'a [u8], cfg: &SecureConfig) -> Result<(&'a [u8], usize, usize, bool), SecureError> {
    let (lead, lead_crlf) = if !b.is_empty() && matches!(b[0], b'\r' | b'\n') { scan_leading_empty_lines(b, cfg.effective_max_leading_empty_lines(), cfg.strict_crlf)? } else { (0, true) };
    let (pre, mh) = secure_native_prefix(b, cfg);
    Ok((pre, mh, lead, lead_crlf))
}
#[cold]
#[inline(never)]
fn apply_lead_shift(init: &mut [Header], packed: &mut u64, lead: usize, lead_crlf: bool) {
    let d = lead as u32;
    for hdr in init {
        (hdr.name.off, hdr.value.off) = (hdr.name.off + d, hdr.value.off + d);
    }
    *packed = (*packed + lead as u64) & !(u64::from(!lead_crlf) << 41);
}
#[cold]
#[inline(never)]
fn map_secure_err<S>(e: Error, len: usize, mh: usize, partial: S) -> Result<S, SecureError> {
    match e {
        Error::Incomplete if len > mh => Err(SecureError::TooLarge),
        Error::Incomplete => Ok(partial),
        Error::TooManyHeaders => Err(SecureError::TooLarge),
        Error::Invalid => Err(SecureError::Parse(ParseError::Invalid)),
    }
}
#[cold]
#[inline(never)]
fn try_lenient_resp(b: &[u8], pre: &[u8], h: &mut ResponseHead, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, cfg: &SecureConfig, mh: usize) -> Result<SecureResponseStatus, SecureError> {
    match parse_resp_cfg_inner(pre, h, hs, c, &SpanConfig::from_secure_response(cfg)) {
        Ok(n) => {
            ensure!(n <= mh && h.count <= cfg.max_headers, SecureError::TooLarge);
            ensure!((100..=599).contains(&h.code), SecureError::Parse(ParseError::Invalid));
            let m = marbhttp_header_secure::validate_preparsed_response_headers(b, hs.as_init(), cfg, h.version, Some(h.code))?;
            Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)))
        }
        Err(e) => map_secure_err(e, b.len(), mh, SecureResponseStatus::Partial),
    }
}
#[inline]
fn feed_sec_mask_headers(f: &mut FramingState, pre: &[u8], init: &[Header], mut mask: u64, ver: u8) {
    while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        f.header_no_underscores(pre, init[i].name, init[i].value, ver, true);
    }
}
#[cold]
#[inline(never)]
fn finish_secure_masked_rem<const IS_RESP: bool>(
    b: &[u8], pre: &[u8], init: &[Header], rem_mask: u64, seed: impl FnOnce(&mut FramingState), (ver_crlf, code): (u8, u16), g: &SecureConfig,
) -> Result<SecureMetadata, SecureError> {
    let ver = ver_crlf & 0x7f;
    let mut f = if IS_RESP { FramingState::new_response(g) } else { FramingState::new(g) };
    seed(&mut f);
    f.record_crlf((ver_crlf & 0x80) != 0);
    feed_sec_mask_headers(&mut f, pre, init, rem_mask, ver);
    f.finish(b, None, None, ver, IS_RESP.then_some(code))
}
#[cold]
#[inline(never)]
fn finish_secure_slow_core<const IS_RESP: bool>(pre: &[u8], init: &[Header], (packed, sec_mask): (u64, u64), ver: u8, g: &SecureConfig) -> (FramingState, usize, HeadMeta, bool) {
    let (n, us_idx, path_ok, meta) = crate::simd::unpack_fused(packed);
    let mut f = if IS_RESP { FramingState::new_response(g) } else { FramingState::new(g) };
    f.record_crlf(meta.strict_crlf);
    if (packed & crate::simd::FUSED_SEC_MASK_BIT) != 0 && ((pre.len() <= g.max_name && pre.len() <= g.max_value) || init.iter().all(|hdr| (hdr.name.len as usize) <= g.max_name && (hdr.value.len as usize) <= g.max_value))
    {
        feed_sec_mask_headers(&mut f, pre, init, sec_mask, ver);
    } else {
        if us_idx > 0 {
            f.headers_no_underscores(pre, &init[..us_idx], ver);
        }
        for &h in &init[us_idx..] {
            f.header(pre, h.name, h.value, ver, meta.strict_crlf);
        }
    }
    (f, n, meta, path_ok)
}
#[inline]
fn split_two_sec_slots(sec_mask: u64, init: &[Header], primary_len: u32) -> (usize, usize) {
    let (i0, rest) = (sec_mask.trailing_zeros() as usize, sec_mask & (sec_mask - 1));
    match rest {
        0 => (i0, usize::MAX),
        r if r.is_power_of_two() => {
            let i1 = r.trailing_zeros() as usize;
            if init.get(i0).is_some_and(|hk| hk.name.len == primary_len) {
                (i0, i1)
            } else {
                (i1, i0)
            }
        }
        _ => (usize::MAX, usize::MAX),
    }
}
#[inline]
fn fast_connection_signal(pre_n: &[u8], init: &[Header], ci: usize) -> Option<ConnectionSignals> {
    if ci == usize::MAX {
        return Some(ConnectionSignals::default());
    }
    let hc = init.get(ci).filter(|h| h.name.len == 10)?;
    let cn = hc.name.get(pre_n)?;
    if !marbhttp_header_secure::_swar::eq_ascii_8(cn, 0, b"connecti") || (crate::simd::read_le_u16(cn, 8) | 0x2020) != u16::from_le_bytes(*b"on") {
        return None;
    }
    let cv = hc.value.get(pre_n)?;
    match cv.len() {
        10 if marbhttp_header_secure::_swar::eq_ascii_8(cv, 0, b"keep-ali") && (crate::simd::read_le_u16(cv, 8) | 0x2020) == u16::from_le_bytes(*b"ve") => Some(ConnectionSignals::_from_bits(1)),
        5 if marbhttp_header_secure::_swar::eq_ascii_4(cv, 0, b"clos") && (cv[4] | 0x20) == b'e' => Some(ConnectionSignals::_from_bits(2)),
        7 if marbhttp_header_secure::_swar::eq_ascii_4(cv, 0, b"upgr") && marbhttp_header_secure::_swar::eq_ascii_4(cv, 3, b"rade") => Some(ConnectionSignals::_from_bits(4)),
        _ => None,
    }
}
#[inline]
fn fast_parse_transfer_encoding_chunked(pre_n: &[u8], init: &[Header], tei: usize, ver: u8) -> bool {
    ver == 1
        && init.get(tei).is_some_and(|ht| {
            ht.name.len == 17
                && ht.name.get(pre_n).is_some_and(marbhttp_header_secure::_swar::is_transfer_encoding_17)
                && ht.value.get(pre_n).is_some_and(|tv| tv.len() == 7 && marbhttp_header_secure::_swar::eq_ascii_4(tv, 0, b"chun") && marbhttp_header_secure::_swar::eq_ascii_4(tv, 3, b"nked"))
        })
}
#[inline(never)]
fn finish_secure_scan_meta<const IS_RESP: bool>(
    b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, code, strict_crlf): (u8, u16, bool), g: &SecureConfig,
) -> Option<Result<SecureMetadata, SecureError>> {
    let scan = if !IS_RESP && sec_mask == 0 { Some(FramingState::_empty_fused()) } else { FramingState::_scan_fused_masked::<IS_RESP>(pre_n, init, sec_mask, ver, code, g) }?;
    let host = if !IS_RESP {
        let (simple, host) = (scan.is_simple(), scan.host_span());
        if ver == 1 && host.is_none() {
            return simple.then_some(Err(SecureError::MissingHost));
        }
        if let Some(hs) = host
            && !crate::simd::host_valid_fast(pre, hs)
        {
            return simple.then_some(Err(SecureError::MalformedHost));
        }
        host
    } else {
        None
    };
    if !scan.has_rem() {
        Some(Ok(SecureMetadata::_new(scan.content_length(), scan.is_chunked(), host, None, false, scan.connection_signals())))
    } else {
        Some(finish_secure_masked_rem::<IS_RESP>(b, pre, init, scan.rem_mask(), |f| f._seed_fused(scan, host), ((ver & 0x7f) | (u8::from(strict_crlf) << 7), code), g))
    }
}
#[inline]
fn fast_parse_content_length(pre_n: &[u8], init: &[Header], cli: usize, max_cl: u64) -> Option<u64> {
    let hk = init.get(cli).filter(|h| h.name.len == 14)?;
    let kn = hk.name.get(pre_n)?;
    if !marbhttp_header_secure::_swar::eq_ascii_8(kn, 0, b"content-") || !marbhttp_header_secure::_swar::eq_ascii_4(kn, 8, b"leng") || (crate::simd::read_le_u16(kn, 12) | 0x2020) != u16::from_le_bytes(*b"th") {
        return None;
    }
    let kv = hk.value.get(pre_n).filter(|v| !v.is_empty() && v.len() <= 10)?;
    kv.iter().try_fold(0u64, |cl, &c| (c.wrapping_sub(b'0') <= 9).then(|| cl * 10 + (c - b'0') as u64)).filter(|&cl| cl <= max_cl)
}
#[inline(always)]
fn finish_host_meta(pre: &[u8], host: Span, host_prevalidated: bool, cl: Option<u64>, chunked: bool, conn: ConnectionSignals) -> Option<Result<SecureMetadata, SecureError>> {
    if !host_prevalidated && !crate::simd::host_valid_fast(pre, host) {
        return Some(Err(SecureError::MalformedHost));
    }
    Some(Ok(SecureMetadata::_new(cl, chunked, Some(host), None, false, conn)))
}
#[inline(always)]
fn is_host_hdr_name(pre_n: &[u8], h: &Header) -> bool {
    h.name.len == 4 && (h.name.off as usize) + 4 <= pre_n.len() && marbhttp_header_secure::_swar::is_host_w4(crate::simd::read_le_u32(pre_n, h.name.off as usize) | 0x2020_2020)
}
#[inline]
fn fast_cl_or_te(pre_n: &[u8], init: &[Header], cli: usize, tei: usize, ver: u8, max_cl: u64) -> Option<(Option<u64>, bool)> {
    if cli != usize::MAX
        && let Some(cl) = fast_parse_content_length(pre_n, init, cli, max_cl)
    {
        return Some((Some(cl), false));
    }
    (tei != usize::MAX && fast_parse_transfer_encoding_chunked(pre_n, init, tei, ver)).then_some((None, true))
}
#[inline]
fn finish_secure_req_fast_meta(b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, strict_crlf, host0_valid): (u8, bool, bool), g: &SecureConfig) -> Option<Result<SecureMetadata, SecureError>> {
    if sec_mask != 0 {
        let (hi, ci) = split_two_sec_slots(sec_mask, init, 4);
        if let Some(h0) = init.get(hi)
            && ((host0_valid && hi == 0) || is_host_hdr_name(pre_n, h0))
        {
            let prevalid = host0_valid && hi == 0;
            if let Some(conn) = fast_connection_signal(pre_n, init, ci) {
                return finish_host_meta(pre, h0.value, prevalid, None, false, conn);
            }
            if let Some((cl, chunked)) = fast_cl_or_te(pre_n, init, ci, ci, ver, g.max_content_length) {
                return finish_host_meta(pre, h0.value, prevalid, cl, chunked, ConnectionSignals::default());
            }
        } else {
            let r1 = sec_mask & (sec_mask - 1);
            let r2 = r1 & (r1.wrapping_sub(1));
            if r2 != 0 && (r2 & (r2 - 1)) == 0 {
                let (mut hi, mut cli, mut tei, mut ci, mut ok) = (usize::MAX, usize::MAX, usize::MAX, usize::MAX, true);
                for m in [sec_mask, r1, r2] {
                    let s = m.trailing_zeros() as usize;
                    match init.get(s).map(|h| h.name.len) {
                        Some(4) if hi == usize::MAX => hi = s,
                        Some(14) if (cli & tei) == usize::MAX => cli = s,
                        Some(17) if (cli & tei) == usize::MAX => tei = s,
                        Some(10) if ci == usize::MAX => ci = s,
                        _ => ok = false,
                    }
                }
                if ok
                    && let Some(h0) = init.get(hi)
                    && is_host_hdr_name(pre_n, h0)
                    && let Some(conn) = fast_connection_signal(pre_n, init, ci)
                    && let Some((cl, chunked)) = fast_cl_or_te(pre_n, init, cli, tei, ver, g.max_content_length)
                {
                    return finish_host_meta(pre, h0.value, false, cl, chunked, conn);
                }
            }
        }
    }
    finish_secure_scan_meta::<false>(b, pre, pre_n, init, sec_mask, (ver, 0, strict_crlf), g)
}
#[inline]
fn finish_secure_resp_fast_meta(b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, code, strict_crlf): (u8, u16, bool), g: &SecureConfig) -> Option<Result<SecureMetadata, SecureError>> {
    let ok_meta = |cl, chunked, conn| Some(Ok(SecureMetadata::_new(cl, chunked, None, None, false, conn)));
    if sec_mask == 0 {
        return ok_meta(None, false, ConnectionSignals::default());
    }
    if (sec_mask & (sec_mask - 1)) == 0
        && let Some(conn) = fast_connection_signal(pre_n, init, sec_mask.trailing_zeros() as usize)
    {
        return ok_meta(None, false, conn);
    }
    if code >= 200 && code != 204 {
        let (cli, ci) = split_two_sec_slots(sec_mask, init, 14);
        if let Some(cl) = fast_parse_content_length(pre_n, init, cli, g.max_content_length)
            && let Some(conn) = fast_connection_signal(pre_n, init, ci)
        {
            return ok_meta(Some(cl), false, conn);
        }
        if code != 304 {
            let (tei, ci) = split_two_sec_slots(sec_mask, init, 17);
            if fast_parse_transfer_encoding_chunked(pre_n, init, tei, ver)
                && let Some(conn) = fast_connection_signal(pre_n, init, ci)
            {
                return ok_meta(None, true, conn);
            }
        }
    }
    finish_secure_scan_meta::<true>(b, pre, pre_n, init, sec_mask, (ver, code, strict_crlf), g)
}
#[inline(always)]
fn secure_fused_bounds_ok((n, us_idx, count): (usize, usize, usize), init: &[Header], packed: u64, mh: usize, strict_crlf: bool, g: &SecureConfig) -> bool {
    us_idx == init.len() && (packed & crate::simd::FUSED_SEC_MASK_BIT) != 0 && secure_native_bounds_ok(n, count, init, mh, g) && !(g.strict_crlf && !strict_crlf) && init.len() <= 64
}
#[inline]
fn finish_secure_req(b: &[u8], pre: &[u8], h: &RequestHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let (n, us_idx, path_ok, meta) = crate::simd::unpack_fused(packed);
    if secure_fused_bounds_ok((n, us_idx, h.count), init, packed, mh, meta.strict_crlf, g)
        && meta.is_known_method()
        && !meta.is_connect()
        && (h.path.len as usize) <= g.max_target
        && (path_ok || marbhttp_header_secure::uri::_origin_target_fast(pre, h.path.off as usize, h.path.len as usize))
        && let Some(pre_n) = pre.get(..n)
        && let Some(res) = finish_secure_req_fast_meta(b, pre, pre_n, init, sec_mask, (h.version, meta.strict_crlf, false), g)
    {
        return res.map(|m| SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m)));
    }
    secure_complete(b, pre, h, init, (packed, sec_mask), mh, g)
}
#[inline(always)]
fn resp_missing_reason_sp(b: &[u8], reason: Span) -> bool {
    reason.len == 0 && b.get((reason.off as usize).wrapping_sub(1)) != Some(&b' ')
}
#[inline]
fn finish_secure_resp(b: &[u8], pre: &[u8], h: &ResponseHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let (n, us_idx, _, meta) = crate::simd::unpack_fused(packed);
    if secure_fused_bounds_ok((n, us_idx, h.count), init, packed, mh, meta.strict_crlf, g)
        && h.code.wrapping_sub(100) < 500
        && (g.allow_missing_reason_sp || !resp_missing_reason_sp(b, h.reason))
        && let Some(pre_n) = pre.get(..n)
        && let Some(res) = finish_secure_resp_fast_meta(b, pre, pre_n, init, sec_mask, (h.version, h.code, meta.strict_crlf), g)
    {
        return res.map(|m| SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)));
    }
    secure_complete_response(b, pre, h, init, (packed, sec_mask), mh, g)
}
#[inline(always)]
fn secure_native_bounds_ok(end: usize, cnt: usize, init: &[Header], mh: usize, g: &SecureConfig) -> bool {
    end <= mh && (end <= g.max_value || init.iter().all(|hdr| (hdr.value.len as usize) <= g.max_value)) && g.max_name >= 63 && cnt <= g.max_headers
}
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn finish_secure_req_native_packed(b: &[u8], pre: &[u8], mh: usize, h: &mut RequestHead, init: &[Header], (packed, sec_mask): (u64, u64), g: &SecureConfig) -> Option<Result<SecureStatus, SecureError>> {
    if packed == 0 {
        return None;
    }
    let (end, cnt, mlen, pe, ver) = ((packed & 0x1_ffff) as usize, ((packed >> 17) & 0xff) as usize, ((packed >> 25) & 7) as usize, ((packed >> 28) & 0xffff) as usize, ((packed >> 44) & 1) as u8);
    let (host0_valid, ps, plen) = ((packed & crate::simd::SEC_NATIVE_HOST0_VALID_BIT) != 0, mlen + 1, pe - (mlen + 1));
    let (method, path) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: plen as u32 });
    *h = RequestHead { count: cnt, method, path, version: ver };
    let init = &init[..cnt];
    if secure_native_bounds_ok(end, cnt, init, mh, g) && plen <= g.max_target {
        let pre_n = &pre[..end];
        if host0_valid {
            let conn = match sec_mask & !1 {
                0 => Some(ConnectionSignals::default()),
                r if r.is_power_of_two() => fast_connection_signal(pre_n, init, r.trailing_zeros() as usize),
                _ => None,
            };
            if let Some(c) = conn {
                return Some(Ok(SecureStatus::Complete(SecureOutcome::_from_meta(end, method, path, ver, cnt, SecureMetadata::_new(None, false, Some(init[0].value), None, false, c)))));
            }
        }
        if let Some(r) = finish_secure_req_fast_meta(b, pre, pre_n, init, sec_mask, (ver, true, host0_valid), g) {
            return Some(r.map(|m| SecureStatus::Complete(SecureOutcome::_from_meta(end, method, path, ver, cnt, m))));
        }
    }
    let p = crate::simd::pack_fused(end, cnt, true, HeadMeta::new(HeadMeta::METHOD_GET, true, 0)) | crate::simd::FUSED_SEC_MASK_BIT;
    Some(secure_complete(b, pre, h, init, (p, sec_mask), mh, g))
}
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn finish_secure_resp_native_packed(
    b: &[u8], pre: &[u8], mh: usize, h: &mut ResponseHead, init: &[Header], (packed, sec_mask): (u64, u64), g: &SecureConfig,
) -> Option<Result<SecureResponseStatus, SecureError>> {
    if packed == 0 {
        return None;
    }
    let (end, cnt, code, ver, reason) =
        ((packed & 0x1_ffff) as usize, ((packed >> 17) & 0xff) as usize, ((packed >> 25) & 0x3ff) as u16, ((packed >> 35) & 1) as u8, Span { off: ((packed >> 36) & 0x1f) as u32, len: ((packed >> 41) & 0xffff) as u32 });
    *h = ResponseHead { count: cnt, reason, code, version: ver };
    let init = &init[..cnt];
    if secure_native_bounds_ok(end, cnt, init, mh, g)
        && let Some(r) = finish_secure_resp_fast_meta(b, pre, &pre[..end], init, sec_mask, (ver, code, true), g)
    {
        return Some(r.map(|m| SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(end, ver, code, reason, cnt, m))));
    }
    let p = crate::simd::pack_fused(end, cnt, false, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0)) | crate::simd::FUSED_SEC_MASK_BIT;
    Some(secure_complete_response(b, pre, h, init, (p, sec_mask), mh, g))
}
#[cold]
#[inline(never)]
fn secure_complete_core<const IS_RESP: bool>(
    (b, pre): (&[u8], &[u8]), init: &[Header], raw: (u64, u64), (ver, cnt, mh): (u8, usize, usize), (sp0, sp1, code): (Span, Span, u16), cfg: &SecureConfig,
) -> Result<(usize, SecureMetadata), SecureError> {
    let (f, n, meta, path_ok) = finish_secure_slow_core::<IS_RESP>(pre, init, raw, ver, cfg);
    ensure!(n <= mh, SecureError::TooLarge);
    if IS_RESP {
        ensure!(cnt <= cfg.max_headers, SecureError::TooLarge);
        ensure!((100..=599).contains(&code), SecureError::Parse(ParseError::Invalid));
        ensure!(!cfg.strict_crlf || f.crlf_ok(), SecureError::BareLineEnding);
        ensure!(cfg.allow_missing_reason_sp || !resp_missing_reason_sp(b, sp1), SecureError::Parse(ParseError::Invalid));
        return Ok((n, f.finish(b, None, None, ver, Some(code))?));
    }
    ensure!(!cfg.strict_crlf || f.crlf_ok(), SecureError::BareLineEnding);
    if !meta.is_known_method() {
        marbhttp_header_secure::validate_method(b, sp0, cfg)?;
    }
    ensure!(cnt <= cfg.max_headers, SecureError::TooLarge);
    let skip = path_ok && meta.is_known_method() && !meta.is_connect() && (sp1.len as usize) <= cfg.max_target;
    Ok((n, f.finish(b, (!skip).then_some(sp0), (!skip).then_some(sp1), ver, None)?))
}
#[cold]
#[inline(never)]
fn secure_complete(b: &[u8], pre: &[u8], h: &RequestHead, init: &[Header], raw: (u64, u64), mh: usize, cfg: &SecureConfig) -> Result<SecureStatus, SecureError> {
    secure_complete_core::<false>((b, pre), init, raw, (h.version, h.count, mh), (h.method, h.path, 0), cfg).map(|(n, m)| SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m)))
}
#[cold]
#[inline(never)]
fn secure_complete_response(b: &[u8], pre: &[u8], h: &ResponseHead, init: &[Header], raw: (u64, u64), mh: usize, cfg: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    secure_complete_core::<true>((b, pre), init, raw, (h.version, h.count, mh), (Span::default(), h.reason, h.code), cfg)
        .map(|(n, m)| SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)))
}
#[inline(always)]
fn ends_with_head_term(b: &[u8]) -> bool {
    let n = b.len();
    n >= 4 && !matches!(b[0], b'\r' | b'\n') && crate::simd::read_le_u32(b, n - 4) == u32::from_le_bytes(*b"\r\n\r\n")
}
#[inline(always)]
fn clear_tail_if(h: &mut [Header], from: usize, to: usize) {
    if to > from {
        clear_headers_tail(&mut h[from..to]);
    }
}
#[inline]
fn finish_inline_slice<H>(hdrs: &mut [Header], h: &mut H, prev: usize, new_cnt: usize, is_fatal: bool, reset: fn(&mut H)) {
    if is_fatal {
        clear_tail_if(hdrs, 0, prev);
        reset(h);
    } else {
        clear_tail_if(hdrs, new_cnt, prev);
    }
}
macro_rules! def_batch_fns {
    ($kind:literal; $msg:ident, $err:ty, ($($pre_arg:ident : $pre_ty:ty),*), ($($post_arg:ident : $post_ty:ty),*), $fn:ident, $off_fn:ident, $u_fn:ident, $u_off_fn:ident, $simd:ident, $u_simd:ident) => {
        #[doc = concat!("Parses pipelined HTTP/1.x ", $kind, " heads into `out`, returning `(parsed_count, bytes_consumed)` and stopping cleanly on an incomplete trailing head.")]
        #[inline]
        pub fn $fn<const N: usize>(buf: &[u8], out: &mut [$msg<N>], $($pre_arg: $pre_ty,)* $($post_arg: $post_ty),*) -> Result<(usize, usize), $err> {
            crate::simd::$simd(buf, out, $($pre_arg,)* None, $($post_arg),*)
        }
        #[doc = concat!("Parses pipelined HTTP/1.x ", $kind, " heads into `out`, recording each message's starting byte offset in `offsets` and returning `(parsed_count, bytes_consumed)`.")]
        #[inline]
        pub fn $off_fn<const N: usize>(buf: &[u8], out: &mut [$msg<N>], $($pre_arg: $pre_ty,)* offsets: &mut [usize], $($post_arg: $post_ty),*) -> Result<(usize, usize), $err> {
            crate::simd::$simd(buf, out, $($pre_arg,)* Some(offsets), $($post_arg),*)
        }
        #[doc = concat!("Parses pipelined HTTP/1.x ", $kind, " heads into uninitialized `out` storage without upfront zero-initialization, returning `(initialized_slice, bytes_consumed)`.")]
        #[inline]
        pub fn $u_fn<'a, const N: usize>(buf: &[u8], out: &'a mut [MaybeUninit<$msg<N>>], $($pre_arg: $pre_ty,)* $($post_arg: $post_ty),*) -> Result<(&'a mut [$msg<N>], usize), $err> {
            crate::simd::$u_simd(buf, out, $($pre_arg,)* None, $($post_arg),*)
        }
        #[doc = concat!("Parses pipelined HTTP/1.x ", $kind, " heads into uninitialized `out` storage, recording each message's starting byte offset in `offsets` and returning `(initialized_slice, bytes_consumed)`.")]
        #[inline]
        pub fn $u_off_fn<'a, const N: usize>(buf: &[u8], out: &'a mut [MaybeUninit<$msg<N>>], $($pre_arg: $pre_ty,)* offsets: &mut [usize], $($post_arg: $post_ty),*) -> Result<(&'a mut [$msg<N>], usize), $err> {
            crate::simd::$u_simd(buf, out, $($pre_arg,)* Some(offsets), $($post_arg),*)
        }
    };
}
def_batch_fns!(
    "request"; RequestN, Error, (), (),
    parse_requests_batch, parse_requests_batch_with_offsets, parse_requests_batch_uninit, parse_requests_batch_uninit_with_offsets, parse_requests_batch_simd, parse_requests_batch_uninit_simd
);
def_batch_fns!(
    "response"; ResponseN, Error, (), (),
    parse_responses_batch, parse_responses_batch_with_offsets, parse_responses_batch_uninit, parse_responses_batch_uninit_with_offsets, parse_responses_batch_simd, parse_responses_batch_uninit_simd
);
def_batch_fns!(
    "request"; RequestN, SecureError, (outcomes: &mut [Option<SecureOutcome>]), (cfg: &SecureConfig),
    parse_requests_secure_batch, parse_requests_secure_batch_with_offsets, parse_requests_secure_batch_uninit, parse_requests_secure_batch_uninit_with_offsets,
    parse_requests_secure_batch_simd, parse_requests_secure_batch_uninit_simd
);
def_batch_fns!(
    "response"; ResponseN, SecureError, (outcomes: &mut [Option<SecureResponseOutcome>]), (cfg: &SecureConfig),
    parse_responses_secure_batch, parse_responses_secure_batch_with_offsets, parse_responses_secure_batch_uninit, parse_responses_secure_batch_uninit_with_offsets,
    parse_responses_secure_batch_simd, parse_responses_secure_batch_uninit_simd
);
#[inline]
fn prepare_secure_resume_prefix<'a>(b: &'a [u8], c: &ParseCursor, g: &SecureConfig) -> Result<(&'a [u8], usize), SecureError> {
    if c.offset == 0 {
        prepare_secure_prefix(b, g).map(|(p, m, _, _)| (p, m))
    } else {
        Ok(secure_native_prefix(b, g))
    }
}
#[inline]
fn pack_resume_fused(n: usize, init_len: usize, flags: u8) -> u64 {
    let crlf = (flags & CUR_NON_CRLF) == 0;
    let us_idx = if (flags & CUR_US) == 0 { init_len } else { 0 };
    let sec_ok = (flags & (CUR_US | CUR_LONG_NAME)) == 0 && init_len <= 64;
    let km = if (flags & (CUR_KNOWN_METHOD | CUR_PATH_OK)) == (CUR_KNOWN_METHOD | CUR_PATH_OK) { HeadMeta::METHOD_GET } else { HeadMeta::METHOD_UNKNOWN };
    crate::simd::pack_fused(n, us_idx, (flags & CUR_PATH_OK) != 0, HeadMeta::new(km, crlf, 0)) | if sec_ok { crate::simd::FUSED_SEC_MASK_BIT } else { 0 }
}
trait MsgKind: Default + Copy {
    type Status;
    const HAS_RESP_LENIENCY: bool;
    fn count(&self) -> usize;
    fn set_count(&mut self, n: usize);
    fn is_complete(s: &Self::Status) -> bool;
    fn partial() -> Self::Status;
    fn dispatch_plain(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> Result<usize, Error>;
    fn dispatch_fused(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> (u64, u64);
    #[cfg(target_arch = "x86_64")]
    fn try_native_or(b: &[u8], h: &mut Self, hdrs: &mut [Header]) -> Result<usize, Error>;
    #[cfg(target_arch = "x86_64")]
    fn try_secure_native(pre: &[u8], hdrs: &mut [Header], count: &mut usize) -> (u64, u64);
    #[cfg(target_arch = "x86_64")]
    fn finish_secure_native(b: &[u8], pre: &[u8], mh: usize, h: &mut Self, hdrs: &[Header], raw: (u64, u64), g: &SecureConfig) -> Option<Result<Self::Status, SecureError>>;
    fn finish_secure(b: &[u8], pre: &[u8], h: &Self, init: &[Header], raw: (u64, u64), mh: usize, g: &SecureConfig) -> Result<Self::Status, SecureError>;
    fn try_resume_fresh(b: &[u8], h: &mut Self, hdrs: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>>;
    fn scalar_resume<const FUSED: bool>(b: &[u8], h: &mut Self, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error>;
    fn shift_head(&mut self, d: u32);
    fn try_lenient(b: &[u8], pre: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SecureConfig, mh: usize) -> Result<Self::Status, SecureError>;
    fn parse_cfg(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<usize, Error>;

    #[inline(always)]
    fn reset_head(h: &mut Self) {
        *h = Self::default();
    }
    #[inline(always)]
    fn parse_inline_core(b: &[u8], h: &mut Self, hdrs: &mut [Header]) -> Result<usize, Error> {
        #[cfg(target_arch = "x86_64")]
        return Self::try_native_or(b, h, hdrs);
        #[cfg(not(target_arch = "x86_64"))]
        {
            let prev = h.count().min(hdrs.len());
            *h = Self::default();
            let r = parse_capped(b, h, |x, ho| Self::dispatch_plain(x, ho, &mut crate::simd::InitBuf::from_slice(hdrs)), Self::reset_head);
            clear_tail_if(hdrs, if r.is_err() { 0 } else { h.count() }, prev);
            r
        }
    }
    fn resume_inline_core(b: &[u8], h: &mut Self, hdrs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        let prev = h.count().min(hdrs.len());
        if c.is_fresh() {
            if b.len() >= 32 {
                let mut nh = Self::default();
                nh.set_count(prev);
                let r = Self::try_resume_fresh(b, &mut nh, hdrs, c);
                if r.is_some() || c.offset != 0 {
                    *h = nh;
                }
                if let Some(res) = r {
                    return res;
                }
            }
            if c.is_fresh() && ends_with_head_term(b) {
                let mut nh = Self::default();
                nh.set_count(prev);
                if let r @ (Ok(_) | Err(Error::Invalid | Error::TooManyHeaders)) = Self::parse_inline_core(b, &mut nh, hdrs) {
                    *h = nh;
                    return r;
                }
            }
        } else if c.phase == 0
            && b.len() >= 32
            && let Some(end) = crate::simd::try_parse_headers_resume_ctl(b, hdrs, c)
        {
            let cnt = c.count as usize;
            h.set_count(cnt);
            clear_tail_if(hdrs, cnt, prev);
            *c = ParseCursor::default();
            return Ok(end);
        }
        let r = run_capped_resume(b, h, c, Self::reset_head, |x, ho, k| Self::scalar_resume::<false>(x, ho, hdrs, k)).map(|(n, _, _)| n);
        finish_inline_slice(hdrs, h, prev, h.count(), !matches!(r, Ok(_) | Err(Error::Incomplete)), Self::reset_head);
        r
    }
    #[inline]
    fn parse_secure_with_fused_core(
        b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig, fused: impl FnOnce(&[u8], &mut Self, &mut crate::simd::InitBuf<'_, Header>) -> (u64, u64),
    ) -> Result<Self::Status, SecureError> {
        let (pre, mh, lead, lead_crlf) = prepare_secure_prefix(b, g)?;
        if Self::HAS_RESP_LENIENCY && g.has_response_leniency() {
            return Self::try_lenient(b, pre, h, hs, None, g, mh);
        }
        if lead >= pre.len() {
            return map_secure_err(Error::Incomplete, b.len(), mh, Self::partial());
        }
        let (mut packed, sec_mask) = fused(&pre[lead..], h, hs);
        if (packed & crate::simd::FUSED_ERR_BIT) == 0 {
            let init = hs.as_init_mut();
            if lead > 0 {
                h.shift_head(lead as u32);
                apply_lead_shift(init, &mut packed, lead, lead_crlf);
            }
            Self::finish_secure(b, pre, h, init, (packed, sec_mask), mh, g)
        } else {
            map_secure_err(crate::simd::unpack_fused_err(packed), b.len(), mh, Self::partial())
        }
    }
    #[inline(never)]
    fn parse_secure_raw_core(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig) -> Result<Self::Status, SecureError> {
        Self::parse_secure_with_fused_core(b, h, hs, g, Self::dispatch_fused)
    }
    #[inline]
    fn sec_inline_core(b: &[u8], h: &mut Self, hdrs: &mut [Header], g: &SecureConfig) -> Result<Self::Status, SecureError> {
        let mut prev = h.count().min(hdrs.len());
        #[cfg(target_arch = "x86_64")]
        if b.len() >= 32 && !(Self::HAS_RESP_LENIENCY && g.has_response_leniency()) {
            let (pre, mh) = secure_native_prefix(b, g);
            let mut count = prev;
            let raw = Self::try_secure_native(pre, hdrs, &mut count);
            let mut nh = Self::default();
            if let Some(r) = Self::finish_secure_native(b, pre, mh, &mut nh, hdrs, raw, g) {
                *h = nh;
                finish_inline_slice(hdrs, h, if r.is_err() { prev.max(nh.count()) } else { prev }, nh.count(), r.is_err(), Self::reset_head);
                return r;
            }
            prev = prev.max(count);
        }
        let mut nh = Self::default();
        let r = Self::parse_secure_raw_core(b, &mut nh, &mut crate::simd::InitBuf::from_slice(hdrs), g);
        *h = nh;
        finish_inline_slice(hdrs, h, prev, nh.count(), r.is_err(), Self::reset_head);
        r
    }
    #[inline(never)]
    fn sec_resume_with_headers_core(b: &[u8], h: &mut Self, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<Self::Status, SecureError> {
        (|| {
            let (pre, mh) = prepare_secure_resume_prefix(b, c, g)?;
            if Self::HAS_RESP_LENIENCY && g.has_response_leniency() {
                return Self::try_lenient(b, pre, h, &mut crate::simd::InitBuf::from_slice(hs), Some(c), g, mh);
            }
            match run_capped_resume(pre, h, c, Self::reset_head, |x, o, k| Self::scalar_resume::<true>(x, o, hs, k)) {
                Ok((n, flags, sec_mask)) => Self::finish_secure(b, pre, h, &hs[..h.count()], (pack_resume_fused(n, h.count(), flags), sec_mask), mh, g),
                Err(e) => map_secure_err(e, b.len(), mh, Self::partial()),
            }
        })()
        .inspect_err(|_| {
            Self::reset_head(h);
            *c = ParseCursor::default();
        })
    }
    fn sec_resume_inline_core(b: &[u8], h: &mut Self, hdrs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<Self::Status, SecureError> {
        let prev = h.count().min(hdrs.len());
        if c.is_fresh() && ends_with_head_term(b) {
            let r = Self::sec_inline_core(b, h, hdrs, g);
            if r.as_ref().is_ok_and(Self::is_complete) || r.is_err() {
                return r;
            }
        }
        let r = Self::sec_resume_with_headers_core(b, h, hdrs, c, g);
        finish_inline_slice(hdrs, h, prev, h.count(), r.is_err(), Self::reset_head);
        r
    }
}
impl MsgKind for RequestHead {
    type Status = SecureStatus;
    const HAS_RESP_LENIENCY: bool = false;
    #[inline(always)]
    fn count(&self) -> usize {
        self.count
    }
    #[inline(always)]
    fn set_count(&mut self, n: usize) {
        self.count = n;
    }
    #[inline(always)]
    fn is_complete(s: &Self::Status) -> bool {
        matches!(s, SecureStatus::Complete(_))
    }
    #[inline(always)]
    fn partial() -> Self::Status {
        SecureStatus::Partial
    }
    #[inline(always)]
    fn dispatch_plain(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> Result<usize, Error> {
        dispatch_parse(b, h, hs)
    }
    #[inline(always)]
    fn dispatch_fused(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> (u64, u64) {
        crate::simd::dispatch_parse_fused(b, h, hs)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn try_native_or(b: &[u8], h: &mut Self, hdrs: &mut [Header]) -> Result<usize, Error> {
        crate::simd::try_parse_request_native_or(b, h, hdrs)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn try_secure_native(pre: &[u8], hdrs: &mut [Header], count: &mut usize) -> (u64, u64) {
        crate::simd::try_parse_request_secure_native(pre, hdrs, count)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn finish_secure_native(b: &[u8], pre: &[u8], mh: usize, h: &mut Self, hdrs: &[Header], raw: (u64, u64), g: &SecureConfig) -> Option<Result<Self::Status, SecureError>> {
        finish_secure_req_native_packed(b, pre, mh, h, hdrs, raw, g)
    }
    #[inline(always)]
    fn finish_secure(b: &[u8], pre: &[u8], h: &Self, init: &[Header], raw: (u64, u64), mh: usize, g: &SecureConfig) -> Result<Self::Status, SecureError> {
        finish_secure_req(b, pre, h, init, raw, mh, g)
    }
    #[inline(always)]
    fn try_resume_fresh(b: &[u8], h: &mut Self, hdrs: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
        crate::simd::try_parse_request_resume_fresh(b, h, hdrs, c)
    }
    #[inline(always)]
    fn scalar_resume<const FUSED: bool>(b: &[u8], h: &mut Self, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        scalar_parse_request_resume::<FUSED>(b, h, hs, c)
    }
    #[inline(always)]
    fn shift_head(&mut self, d: u32) {
        self.method.off += d;
        self.path.off += d;
    }
    #[inline(always)]
    fn try_lenient(_: &[u8], _: &[u8], _: &mut Self, _: &mut crate::simd::InitBuf<'_, Header>, _: Option<&mut ParseCursor>, _: &SecureConfig, _: usize) -> Result<Self::Status, SecureError> {
        Ok(SecureStatus::Partial)
    }
    #[inline(always)]
    fn parse_cfg(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<usize, Error> {
        parse_req_cfg_inner(b, h, hs, c, g)
    }
}
impl MsgKind for ResponseHead {
    type Status = SecureResponseStatus;
    const HAS_RESP_LENIENCY: bool = true;
    #[inline(always)]
    fn count(&self) -> usize {
        self.count
    }
    #[inline(always)]
    fn set_count(&mut self, n: usize) {
        self.count = n;
    }
    #[inline(always)]
    fn is_complete(s: &Self::Status) -> bool {
        matches!(s, SecureResponseStatus::Complete(_))
    }
    #[inline(always)]
    fn partial() -> Self::Status {
        SecureResponseStatus::Partial
    }
    #[inline(always)]
    fn dispatch_plain(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> Result<usize, Error> {
        dispatch_parse_response(b, h, hs)
    }
    #[inline(always)]
    fn dispatch_fused(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>) -> (u64, u64) {
        crate::simd::dispatch_parse_response_fused(b, h, hs)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn try_native_or(b: &[u8], h: &mut Self, hdrs: &mut [Header]) -> Result<usize, Error> {
        crate::simd::try_parse_response_native_or(b, h, hdrs)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn try_secure_native(pre: &[u8], hdrs: &mut [Header], count: &mut usize) -> (u64, u64) {
        crate::simd::try_parse_response_secure_native(pre, hdrs, count)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn finish_secure_native(b: &[u8], pre: &[u8], mh: usize, h: &mut Self, hdrs: &[Header], raw: (u64, u64), g: &SecureConfig) -> Option<Result<Self::Status, SecureError>> {
        finish_secure_resp_native_packed(b, pre, mh, h, hdrs, raw, g)
    }
    #[inline(always)]
    fn finish_secure(b: &[u8], pre: &[u8], h: &Self, init: &[Header], raw: (u64, u64), mh: usize, g: &SecureConfig) -> Result<Self::Status, SecureError> {
        finish_secure_resp(b, pre, h, init, raw, mh, g)
    }
    #[inline(always)]
    fn try_resume_fresh(_: &[u8], _: &mut Self, _: &mut [Header], _: &mut ParseCursor) -> Option<Result<usize, Error>> {
        None
    }
    #[inline(always)]
    fn scalar_resume<const FUSED: bool>(b: &[u8], h: &mut Self, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        scalar_parse_response_resume::<FUSED>(b, h, hs, c)
    }
    #[inline(always)]
    fn shift_head(&mut self, d: u32) {
        self.reason.off += d;
    }
    #[inline(always)]
    fn try_lenient(b: &[u8], pre: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SecureConfig, mh: usize) -> Result<Self::Status, SecureError> {
        try_lenient_resp(b, pre, h, hs, c, g, mh)
    }
    #[inline(always)]
    fn parse_cfg(b: &[u8], h: &mut Self, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<usize, Error> {
        parse_resp_cfg_inner(b, h, hs, c, g)
    }
}
macro_rules! define_msg_pipeline {
    (
        $H:ty, $C:ident, $St:ident,
        $parse:ident, $wh:ident, $wu:ident, $res:ident, $rwh:ident, $cf:ident, $cfwh:ident, $cfwu:ident, $cr:ident, $crwh:ident,
        $sraw:ident, $sraw_fused:ident, $sec:ident, $swh:ident, $swu:ident, $sdef:ident, $sres:ident, $srwh:ident, $sdres:ident
    ) => {
        #[doc = "Parses an HTTP/1.x message head into inline storage `o`."]
        #[inline]
        pub fn $parse<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<usize, Error> {
            let mut h = <$H>::default();
            h.set_count(o.count.min(N));
            let r = <$H>::parse_inline_core(b, &mut h, &mut o.headers);
            o.set_head(h);
            r
        }
        #[doc = "Parses an HTTP/1.x message head into `h` and caller-provided header slice `hs`."]
        #[inline]
        pub fn $wh(b: &[u8], h: &mut $H, hs: &mut [Header]) -> Result<usize, Error> {
            parse_capped(b, h, |x, o| <$H>::dispatch_plain(x, o, &mut crate::simd::InitBuf::from_slice(hs)), <$H>::reset_head)
        }
        #[doc = "Parses an HTTP/1.x message head into `h` and uninitialized header storage `hs`."]
        #[inline]
        pub fn $wu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> {
            parse_uninit_headers(hs, |x| parse_capped(b, h, |bx, o| <$H>::dispatch_plain(bx, o, x), <$H>::reset_head))
        }
        #[doc = "Incrementally parses an HTTP/1.x message head into `h` and `hs` across fragmented reads without rescanning completed lines."]
        pub fn $rwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
            if c.is_fresh()
                && ends_with_head_term(b)
                && let r @ (Ok(_) | Err(Error::Invalid | Error::TooManyHeaders)) = $wh(b, h, hs)
            {
                return r;
            }
            run_capped_resume(b, h, c, <$H>::reset_head, |x, o, k| <$H>::scalar_resume::<false>(x, o, hs, k)).map(|(n, _, _)| n)
        }
        #[doc = "Incrementally parses an HTTP/1.x message head into inline storage `o` without rescanning completed lines."]
        #[inline]
        pub fn $res<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<usize, Error> {
            let mut h = o.head();
            let r = <$H>::resume_inline_core(b, &mut h, &mut o.headers, c);
            o.set_head(h);
            r
        }
        #[doc = "Parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency."]
        #[inline]
        pub fn $cf<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SpanConfig) -> Result<usize, Error> {
            run_inline::<true, _, _, _>(o, Result::is_err, |h, hdrs| <$H>::parse_cfg(b, h, &mut crate::simd::InitBuf::from_slice(hdrs), None, g))
        }
        #[doc = "Parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency."]
        #[inline]
        pub fn $cfwh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SpanConfig) -> Result<usize, Error> {
            <$H>::parse_cfg(b, h, &mut crate::simd::InitBuf::from_slice(hs), None, g)
        }
        #[doc = "Parses an HTTP/1.x message head into `h` and uninitialized `hs` with `SpanConfig` leniency."]
        #[inline]
        pub fn $cfwu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> {
            parse_uninit_headers(hs, |x| <$H>::parse_cfg(b, h, x, None, g))
        }
        #[doc = "Incrementally parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency."]
        pub fn $crwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> {
            <$H>::parse_cfg(b, h, &mut crate::simd::InitBuf::from_slice(hs), Some(c), g)
        }
        #[doc = "Incrementally parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency."]
        #[inline]
        pub fn $cr<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> {
            run_inline::<false, _, _, _>(o, |r| matches!(r, Err(Error::Invalid | Error::TooManyHeaders)), |h, hdrs| <$H>::parse_cfg(b, h, &mut crate::simd::InitBuf::from_slice(hdrs), Some(c), g))
        }
        #[inline]
        pub(crate) fn $sraw_fused(
            b: &[u8], h: &mut $H, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig, fused: impl FnOnce(&[u8], &mut $H, &mut crate::simd::InitBuf<'_, Header>) -> (u64, u64),
        ) -> Result<$St, SecureError> {
            <$H>::parse_secure_with_fused_core(b, h, hs, g, fused)
        }
        #[inline(never)]
        pub(crate) fn $sraw(b: &[u8], h: &mut $H, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig) -> Result<$St, SecureError> {
            $sraw_fused(b, h, hs, g, <$H>::dispatch_fused)
        }
        #[doc = "Parses and security-validates an HTTP/1.x message head into inline storage `o`."]
        #[inline]
        pub fn $sec<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SecureConfig) -> Result<$St, SecureError> {
            let mut h = <$H>::default();
            h.set_count(o.count.min(N));
            let r = <$H>::sec_inline_core(b, &mut h, &mut o.headers, g);
            o.set_head(h);
            r
        }
        #[doc = "Parses and security-validates an HTTP/1.x message head into `h` and `hs`."]
        #[inline(never)]
        pub fn $swh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SecureConfig) -> Result<$St, SecureError> {
            let r = $sraw(b, h, &mut crate::simd::InitBuf::from_slice(hs), g);
            if !r.as_ref().is_ok_and(<$H>::is_complete) {
                <$H>::reset_head(h);
            }
            r
        }
        #[doc = "Parses and security-validates an HTTP/1.x message head into `h` and uninitialized `hs`."]
        #[inline]
        pub fn $swu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<($St, &'h [Header]), SecureError> {
            let mut u = crate::simd::InitBuf::new(hs);
            let r = $sraw(b, h, &mut u, g);
            if !r.as_ref().is_ok_and(<$H>::is_complete) {
                <$H>::reset_head(h);
                u.clear();
            }
            Ok((r?, u.into_init()))
        }
        #[doc = "Parses and security-validates an HTTP/1.x message head using default `SecureConfig` settings."]
        #[inline]
        pub fn $sdef<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<$St, SecureError> {
            $sec(b, o, &const { SecureConfig::new().with_max_headers(N) })
        }
        #[doc = "Incrementally parses and security-validates an HTTP/1.x message head into `h` and `hs` without rescanning completed lines."]
        #[inline(never)]
        pub fn $srwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
            <$H>::sec_resume_with_headers_core(b, h, hs, c, g)
        }
        #[doc = "Incrementally parses and security-validates an HTTP/1.x message head into inline storage `o` without rescanning completed lines."]
        #[inline]
        pub fn $sres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
            let mut h = o.head();
            let r = <$H>::sec_resume_inline_core(b, &mut h, &mut o.headers, c, g);
            o.set_head(h);
            r
        }
        #[doc = "Incrementally parses and security-validates an HTTP/1.x message head using default `SecureConfig`."]
        #[inline]
        pub fn $sdres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<$St, SecureError> {
            $sres(b, o, c, &const { SecureConfig::new().with_max_headers(N) })
        }
    };
}
define_msg_pipeline! {
    RequestHead, RequestN, SecureStatus, parse_request, parse_request_with_headers, parse_request_with_uninit_headers,
    parse_request_resume, parse_request_resume_with_headers, parse_request_with_config, parse_request_with_headers_config,
    parse_request_with_uninit_headers_config, parse_request_resume_with_config, parse_request_resume_with_headers_config,
    secure_req_raw, parse_req_secure_with_fused, parse_request_secure, parse_request_secure_with_headers,
    parse_request_secure_with_uninit_headers, parse_request_secure_default, parse_request_secure_resume,
    parse_request_secure_resume_with_headers, parse_request_secure_default_resume
}
define_msg_pipeline! {
    ResponseHead, ResponseN, SecureResponseStatus, parse_response,
    parse_response_with_headers, parse_response_with_uninit_headers, parse_response_resume, parse_response_resume_with_headers,
    parse_response_with_config, parse_response_with_headers_config, parse_response_with_uninit_headers_config,
    parse_response_resume_with_config, parse_response_resume_with_headers_config, secure_resp_raw,
    parse_resp_secure_with_fused, parse_response_secure, parse_response_secure_with_headers, parse_response_secure_with_uninit_headers,
    parse_response_secure_default, parse_response_secure_resume, parse_response_secure_resume_with_headers,
    parse_response_secure_default_resume
}
pub use marbhttp_header_secure::{validate_preparsed_response_headers, validate_response_headers};

/// Parses and validates a complete serialized HTTP/1.1 request head against `cfg`.
///
/// Thin wrapper over [`parse_request_secure`] that treats an incomplete head as
/// [`SecureError::Parse`] (`ParseError::Invalid`).
#[inline]
pub fn verify_http1_request_head(raw: &[u8], cfg: &SecureConfig) -> Result<SecureOutcome, SecureError> {
    let status = match cfg.max_headers {
        ..=64 => parse_request_secure(raw, &mut RequestN::<64>::default(), cfg)?,
        #[cfg(feature = "alloc")]
        129.. => parse_request_secure_with_headers(raw, &mut RequestHead::default(), &mut alloc::vec![Header::default(); cfg.max_headers.min(raw.len() / 4 + 1)], cfg)?,
        _ => parse_request_secure(raw, &mut RequestN::<128>::default(), cfg)?,
    };
    match status {
        SecureStatus::Complete(outcome) => Ok(outcome),
        SecureStatus::Partial => Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)),
    }
}
#[cfg(any())]
pub use {is_200_ok_17, parse_requests_secure_batch as parse_secure_batch_core, parse_response_line_meta_scalar, scan_method_token_end as method_token_len_slow, try_secure_req_native, ShiftHeadSpans};
