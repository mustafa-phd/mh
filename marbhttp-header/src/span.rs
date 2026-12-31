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
macro_rules! def_msg_types { ($H:ident, $C:ident, $Alias:ident, $reset:ident, $reset_h:ident, ($($fdoc:literal, $f:ident : $ty:ty = $def:expr),*), ($($sl:ident : $sf:ident),*)) => {
            #[doc = "Parsed HTTP/1.x start-line metadata and header count without inline header storage."]
            #[repr(C)] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct $H { #[doc = "Number of parsed headers stored in the accompanying header buffer."] pub count: usize, $(#[doc = $fdoc] pub $f: $ty,)* }
            impl $H { $(#[doc = "Returns the corresponding byte slice from `b`."] #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })* } #[doc = "Parsed HTTP/1.x message head with inline storage for up to `N` header spans."]
            #[repr(C)] #[derive(Clone, Debug, PartialEq, Eq)] pub struct $C<const N: usize> { #[doc = "Number of active parsed headers in `headers[..count]`."] pub count: usize, $(#[doc = $fdoc] pub $f: $ty,)* #[doc = "Inline fixed-capacity array of parsed header spans."] pub headers: [Header; N] }
            #[doc = "Convenience alias with the default inline header capacity (`48`)."] pub type $Alias = $C<MAX_HEADERS>; impl<const N: usize> Default for $C<N> { fn default() -> Self { Self { count: 0, $($f: $def,)* headers: [Header::default(); N] } } }
            impl<const N: usize> $C<N> { #[doc = "Returns the active parsed header spans (`&self.headers[..self.count.min(N)]`)."] pub fn headers_slice(&self) -> &[Header] { &self.headers[..self.count.min(N)] }
                #[doc = "Iterates over `(name, value)` byte slices for all parsed headers."] #[inline] pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> { HeadersIter { headers: self.headers_slice().iter(), buf } }
                #[doc = "Finds the first header value matching `name` (ASCII case-insensitive), returning `None` if absent or spans are out of bounds."] #[inline] pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> { get_header_in(self.headers_slice(), buf, name) }
                #[doc = "Iterates over all header values matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers."] #[inline] pub fn get_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> { get_headers_in(self.headers_slice(), buf, name) }
                #[doc = "Alias for [`Self::get_all`] iterating over all header values matching `name` (ASCII case-insensitive)."] #[inline] pub fn headers_all<'a, 'n>(&'a self, buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> { self.get_all(buf, name) }
                #[doc = "Builds a stack-allocated O(1) [`HeaderIndex`] over the parsed headers referencing `buf`."] #[inline] pub fn header_index(&self, buf: &[u8]) -> HeaderIndex { HeaderIndex::from_headers(buf, self.headers_slice()) }
                #[doc = "Looks up the first value of `header` in O(1) using a prebuilt [`HeaderIndex`] from [`Self::header_index`]."] #[inline] pub fn get_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, header: KnownHeader) -> Option<&'a [u8]> { index.get(header, buf, self.headers_slice()) }
                #[doc = "Iterates over all values of `header` in O(1) using a prebuilt [`HeaderIndex`] from [`Self::header_index`]."] #[inline] pub fn get_all_indexed<'a>(&'a self, buf: &'a [u8], index: &HeaderIndex, header: KnownHeader) -> IndexedHeaderValuesIter<'a> { index.get_all(header, buf, self.headers_slice()) }
                #[doc = "Returns `(name, value)` byte slices for active header `i`, panicking if `i >= self.count`."] pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) { let h = self.headers[..self.count][i]; (h.name.as_slice(buf), h.value.as_slice(buf)) }
                #[doc = "Checked variant of [`Self::header_slice`] returning `None` if `i >= self.count` or spans are out of bounds."] pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> { let h = self.headers.get(..self.count)?.get(i)?; Some((h.name.get(buf)?, h.value.get(buf)?)) }
                #[inline(always)] fn head(&self) -> $H { $H { count: self.count, $($f: self.$f,)* } } #[inline(always)] fn apply_head(&mut self, h: $H) { self.count = h.count; $(self.$f = h.$f;)* }
                #[inline(always)] fn apply_head_clear(&mut self, h: $H) { let old = self.count.min(N); self.apply_head(h); if h.count < old { clear_headers_tail(&mut self.headers[h.count..old]); } }
                $(#[doc = "Returns the corresponding byte slice from `b`."] #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })* } #[inline(always)] pub(crate) fn $reset_h(out: &mut $H) { *out = $H::default(); }
            pub(crate) fn $reset<const N: usize>(out: &mut $C<N>) { out.apply_head_clear($H::default()); } }; }
#[cold]
#[inline(never)]
pub(crate) fn clear_headers_tail(s: &mut [Header]) {
    s.fill(Header::default());
}
def_msg_types!(RequestHead, RequestN, Request, reset_request, reset_request_head, ("Span of the HTTP request method.", method: Span = Span::default(), "Span of the HTTP request target/path.", path: Span = Span::default(), "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0), (method_slice: method, path_slice: path));
impl RequestHead {
    crate::impl_req_target_methods!();
}
impl<const N: usize> RequestN<N> {
    crate::impl_req_target_methods!();
    /// Finds the first `Host` header span and parses it into a zero-copy [`uri::Authority`].
    #[inline]
    pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
        let h = self.headers_slice().iter().find(|h| h.name.len == 4 && h.name.get(buf).is_some_and(|n| marbhttp_header_secure::_swar::is_host_w4(crate::simd::read_le_u32(n, 0) | 0x2020_2020)))?;
        Some(uri::parse_authority(buf, h.value))
    }
}
def_msg_types!(ResponseHead, ResponseN, Response, reset_response, reset_response_head, ("Span of the HTTP response reason phrase.", reason: Span = Span::default(), "Three-digit HTTP status code.", code: u16 = 0, "HTTP/1.x minor version (`0` or `1`).", version: u8 = 0), (reason_slice: reason));
impl ResponseHead {
    #[doc = "Returns the validated [`StatusCode`](crate::StatusCode) if `self.code` is in `100..=599`."]
    #[inline]
    pub const fn status_code(&self) -> Option<crate::StatusCode> {
        crate::StatusCode::from_u16(self.code)
    }
}
impl<const N: usize> ResponseN<N> {
    #[doc = "Returns the validated [`StatusCode`](crate::StatusCode) if `self.code` is in `100..=599`."]
    #[inline]
    pub const fn status_code(&self) -> Option<crate::StatusCode> {
        crate::StatusCode::from_u16(self.code)
    }
}
#[doc = "Returns `true` if `name` is an RFC 9110 §7.6.1 standard hop-by-hop header (including `Proxy-Connection`)."]
#[inline]
pub fn is_hop_by_hop_header(name: &[u8]) -> bool {
    marbhttp_header_secure::is_hop_by_hop_header(name)
}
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
        match nx {
            Some(r) => connection_header = r,
            None => return false,
        }
    }
}
#[doc = "Returns `true` if `name` is a proxy forwarding header (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, or `X-Forwarded-Proto`) that must be protected from client `Connection` header stripping (ASCII case-insensitive)."]
#[inline]
pub fn is_protected_forwarding_header(name: &[u8]) -> bool {
    marbhttp_header_secure::is_protected_forwarding_header(name)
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
#[inline(always)]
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
#[doc = "Iterates over all header values matching `name` (ASCII case-insensitive) in a dynamic header slice."]
#[inline]
pub fn get_headers_in<'a, 'n>(headers: &'a [Header], buf: &'a [u8], name: &'n [u8]) -> HeaderValuesIter<'a, 'n> {
    let (lf, lt) = if name.is_empty() { (0, 0) } else { crate::simd::fold_byte(name[name.len() - 1]) };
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
}
#[doc = "Finds the first header value matching `name` (ASCII case-insensitive) in a dynamic header slice, returning `None` if absent or spans are out of bounds."]
#[inline]
pub fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (lf, lt) = if name.is_empty() { (0, 0) } else { crate::simd::fold_byte(name[name.len() - 1]) };
    headers.iter().find_map(|h| match_header_span(h, buf, name, lf, lt))
}
use crate::simd::{dispatch_parse, dispatch_parse_headers, dispatch_parse_response};
pub use marbhttp_header_secure::{ConnectionSignals, ParseError, RequestMethod, ResponseFraming, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus};
use marbhttp_header_secure::{FramingState, HeadMeta};
#[inline(always)]
fn capped_head(b: &[u8]) -> &[u8] {
    &b[..b.len().min(crate::simd::MAX_TOTAL)]
}
#[inline(always)]
fn cap_inc(e: Error, over: bool) -> Error {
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
    dispatch_parse_headers(capped_head(b), h).map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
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
macro_rules! define_span_config { ($($fdoc:literal, $f:ident / $s:ident / $_g:ident),* $(,)?) => { #[doc = "Opt-in leniency flags for the span HTTP/1.x parser APIs."]
            #[non_exhaustive] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)] pub struct SpanConfig { $(#[doc = $fdoc] pub $f: bool,)* #[doc = "Allow non-NUL/non-CR/non-LF control bytes in header values."] pub allow_relaxed_header_values: bool } impl SpanConfig {
                #[doc = "Creates a strict `SpanConfig` with all leniency flags disabled."] #[inline(always)] pub const fn new() -> Self { Self { $($f: false,)* allow_relaxed_header_values: false } }
                $(#[doc = "Builder setter for the corresponding leniency flag."] #[inline(always)] pub const fn $s(mut self, v: bool) -> Self { self.$f = v; self })*
                #[doc = "Builder setter for `allow_relaxed_header_values`."] #[inline(always)] pub const fn with_allow_relaxed_header_values(mut self, v: bool) -> Self { self.allow_relaxed_header_values = v; self }
                #[inline(always)] const fn has_resp_hdr_flags(&self) -> bool { self.allow_spaces_after_header_name_in_responses || self.allow_obsolete_multiline_headers_in_responses || self.ignore_invalid_headers_in_responses }
                #[inline(always)] const fn has_non_relaxed_header_leniency(&self, r: bool) -> bool { if r { self.has_resp_hdr_flags() } else { self.ignore_invalid_headers_in_requests } }
                #[inline(always)] const fn has_header_body_leniency(&self, r: bool) -> bool { self.allow_relaxed_header_values || self.has_non_relaxed_header_leniency(r) }
                #[inline(always)] const fn is_strict(&self) -> bool { !self.allow_spaces_after_header_name_in_responses && !self.allow_obsolete_multiline_headers_in_responses && !self.allow_multiple_spaces_in_request_line_delimiters && !self.allow_multiple_spaces_in_response_status_delimiters && !self.allow_space_before_first_header_name && !self.ignore_invalid_headers_in_responses && !self.ignore_invalid_headers_in_requests && !self.allow_relaxed_header_values }
                #[inline(always)] const fn ignores_invalid_headers(&self, r: bool) -> bool { if r { self.ignore_invalid_headers_in_responses } else { self.ignore_invalid_headers_in_requests } }
                #[inline(always)] const fn from_secure_response(c: &SecureConfig) -> Self { Self::new().with_allow_spaces_after_header_name_in_responses(c.allow_spaces_after_header_name_in_responses).with_allow_multiple_spaces_in_response_status_delimiters(c.allow_multiple_spaces_in_response_status_delimiters).with_allow_relaxed_header_values(c.allow_relaxed_header_values) }
            } impl From<&crate::ParserConfig> for SpanConfig { #[inline] fn from(c: &crate::ParserConfig) -> Self { Self { $($f: c.$f,)* allow_relaxed_header_values: false } } } }; }
crate::for_each_compat_leniency_flag!(define_span_config);
#[inline(always)]
fn is_val_byte(b: u8, relaxed: bool) -> bool {
    marbhttp_header_secure::_swar::is_val_byte(b, relaxed)
}
#[inline(always)]
fn consume_eol_scalar_meta(buf: &[u8], pos: usize) -> Result<(usize, bool), Error> {
    match buf.get(pos) {
        None => Err(Error::Incomplete),
        Some(b'\r') => match buf.get(pos + 1) {
            None => Err(Error::Incomplete),
            Some(b'\n') => Ok((pos + 2, true)),
            Some(_) => Err(Error::Invalid),
        },
        Some(b'\n') => Ok((pos + 1, false)),
        Some(_) => Err(Error::Invalid),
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
    use super::{is_val_byte, Error, Header, ParseCursor, Span, SpanConfig};
    use crate::ensure;
    use core::fmt;

    macro_rules! def_syntax_errors { ($($v:ident => ($m:literal, $c:ident)),* $(,)?) => {
                crate::def_err_enum!(#[doc = "Classification of an HTTP/1.x syntax error reported by [`SyntaxDiagnostic`]."] pub enum SyntaxErrorKind { $($v => $m,)* });
                impl DiagOutcome {
                    pub(crate) fn into_compat<T>(res: Result<T, Self>) -> crate::Result<T> { static MAP: [crate::Error; 10] = [$(crate::Error::$c,)*];
                        match res { Ok(v) => Ok(crate::Status::Complete(v)), Err(Self::Incomplete) => Ok(crate::Status::Partial), Err(Self::Invalid(d)) => Err(MAP[d.kind as usize]) } } } }; }
    def_syntax_errors!(
            Method => ("invalid HTTP method", Token), Path => ("invalid HTTP request path", Token), Version => ("invalid HTTP version", Version),
            Status => ("invalid HTTP status code", Status), Reason => ("invalid HTTP reason phrase", Status), HeaderName => ("invalid HTTP header name", HeaderName),
            HeaderValue => ("invalid HTTP header value", HeaderValue), NewLine => ("invalid HTTP line ending", NewLine), TooManyHeaders => ("too many HTTP headers", TooManyHeaders), HeadTooLarge => ("HTTP head too large", HeaderName), );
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
        fn parse_strict_headers(&mut self, _b: &'b [u8], _pos: usize) -> Option<Result<(usize, usize), Error>> {
            None
        }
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
    pub(super) struct SpanSink<'a, 'h>(pub &'a mut crate::simd::InitBuf<'h, Header>);
    impl<'b> HeaderSink<'b> for SpanSink<'_, '_> {
        fn cap(&self) -> usize {
            self.0.cap()
        }
        fn push(&mut self, _: &'b [u8], i: usize, name: Span, value: Span) {
            self.0.push(i, Header { name, value });
        }
        fn fold(&mut self, b: &'b [u8], i: usize, mut p: usize, ve: usize) {
            let Some(prev) = self.0.get_mut(i).map(|h| &mut h.value) else {
                return;
            };
            if prev.len == 0 {
                p = crate::skip_ows(&b[..ve], p);
                *prev = Span { off: p as u32, len: (ve - p) as u32 };
            } else if ve > prev.off as usize {
                prev.len = (ve - prev.off as usize) as u32;
            }
        }
        fn parse_strict_headers(&mut self, b: &'b [u8], pos: usize) -> Option<Result<(usize, usize), Error>> {
            Some(crate::simd::dispatch_parse_headers_from(b, pos, self.0))
        }
    }
    #[inline]
    fn err(kind: SyntaxErrorKind, offset: usize) -> DiagOutcome {
        DiagOutcome::Invalid(SyntaxDiagnostic { kind, offset })
    }
    fn expect_eol(b: &[u8], p: usize, non_eol: SyntaxErrorKind, bare_cr: SyntaxErrorKind) -> Result<usize, DiagOutcome> {
        match *b.get(p).ok_or(DiagOutcome::Incomplete)? {
            b'\n' => Ok(p + 1),
            b'\r' => match b.get(p + 1) {
                None => Err(DiagOutcome::Incomplete),
                Some(b'\n') => Ok(p + 2),
                Some(_) => Err(err(bare_cr, p + 1)),
            },
            _ => Err(err(non_eol, p)),
        }
    }
    fn leading_empty(b: &[u8]) -> Result<usize, DiagOutcome> {
        let mut p = 0;
        while matches!(b.get(p), Some(b'\r' | b'\n')) {
            p = expect_eol(b, p, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?;
        }
        if p < b.len() {
            Ok(p)
        } else {
            Err(DiagOutcome::Incomplete)
        }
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
    pub(super) enum StepOutcome {
        Done(usize, usize),
        Continue(usize, usize),
    }
    pub(super) fn scalar_header_one<'b, S: HeaderSink<'b>>(b: &'b [u8], pos: usize, mut cnt: usize, sink: &mut S, cfg: &SpanConfig, is_resp: bool) -> Result<StepOutcome, DiagOutcome> {
        let (tot, cap) = (b.len(), sink.cap());
        let skip_ows = |q: usize| crate::skip_ows(b, q);
        let trim_r = |s: usize, mut e: usize| {
            while e > s && matches!(b[e - 1], b' ' | b'\t') {
                e -= 1;
            }
            e
        };
        let (sp_a, fold, ign, rel, bcr) = (
            is_resp && cfg.allow_spaces_after_header_name_in_responses,
            is_resp && cfg.allow_obsolete_multiline_headers_in_responses,
            cfg.ignores_invalid_headers(is_resp),
            cfg.allow_relaxed_header_values,
            if S::IS_DIAG { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::HeaderValue },
        );
        let skip_ln = |p, k| scan_until(b, p, k, SyntaxErrorKind::NewLine, |c| c != 0).map(|(_, nx)| nx);
        let scan_v = |p| match scan_until(b, p, SyntaxErrorKind::HeaderValue, bcr, |c| is_val_byte(c, rel)) {
            Ok((ve, nx)) => Ok((Some(trim_r(p, ve)), nx)),
            Err(DiagOutcome::Invalid(_)) if ign => Ok((None, skip_ln(p, SyntaxErrorKind::HeaderValue)?)),
            Err(e) => Err(e),
        };
        let bad = |p, ep, k| if ign { skip_ln(p, k) } else { Err(err(k, ep)) };
        let &b0 = b.get(pos).ok_or(DiagOutcome::Incomplete)?;
        if matches!(b0, b'\r' | b'\n') {
            return Ok(StepOutcome::Done(expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, cnt));
        }
        if fold && matches!(b0, b' ' | b'\t') && cnt > 0 {
            let (ve, nx) = scan_v(pos)?;
            if let Some(ve) = ve {
                sink.fold(b, cnt - 1, pos, ve);
            }
            return Ok(StepOutcome::Continue(nx, cnt));
        }
        if b0 <= 32 {
            return Ok(StepOutcome::Continue(bad(pos, pos, SyntaxErrorKind::HeaderName)?, cnt));
        }
        if S::IS_DIAG && !ign && cnt >= cap {
            return Err(err(SyntaxErrorKind::TooManyHeaders, pos));
        }
        let (ns, mut p) = (pos, pos);
        while p < tot && crate::is_tchar_byte(b[p]) {
            p += 1;
        }
        let ne = p;
        if sp_a {
            p = skip_ows(p);
        }
        let &sep = b.get(p).ok_or(DiagOutcome::Incomplete)?;
        if sep != b':' || ne == ns {
            return Ok(StepOutcome::Continue(bad(p, if sep == b':' { ns } else { p }, SyntaxErrorKind::HeaderName)?, cnt));
        }
        let vs = skip_ows(p + 1);
        let (ve, nx) = scan_v(vs)?;
        if let Some(ve) = ve {
            if cnt >= cap {
                return Err(err(SyntaxErrorKind::TooManyHeaders, ns));
            }
            sink.push(b, cnt, Span { off: ns as u32, len: (ne - ns) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            cnt += 1;
        }
        Ok(StepOutcome::Continue(nx, cnt))
    }
    pub(crate) fn scalar_headers<'b, S: HeaderSink<'b>>(
        b: &'b [u8], (mut pos, mut cnt): (usize, usize), sink: &mut S, cfg: &SpanConfig, is_resp: bool, mut cursor: Option<&mut ParseCursor>,
    ) -> Result<(usize, usize), DiagOutcome> {
        if cnt == 0 && cfg.allow_space_before_first_header_name {
            pos = crate::skip_ows(b, pos);
            if matches!(*b.get(pos).ok_or(DiagOutcome::Incomplete)?, b'\r' | b'\n') {
                return Ok((expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, 0));
            }
        }
        if !cfg.has_header_body_leniency(is_resp)
            && cursor.is_none()
            && cnt == 0
            && let Some(res) = sink.parse_strict_headers(b, pos)
        {
            return res.map_err(|e| match e {
                Error::Incomplete => DiagOutcome::Incomplete,
                Error::TooManyHeaders => err(SyntaxErrorKind::TooManyHeaders, pos),
                Error::Invalid => err(SyntaxErrorKind::HeaderName, pos),
            });
        }
        loop {
            if let Some(c) = cursor.as_deref_mut() {
                *c = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: 0, phase: 1, flags: 0 };
            }
            match scalar_header_one(b, pos, cnt, sink, cfg, is_resp)? {
                StepOutcome::Done(end, total_cnt) => return Ok((end, total_cnt)),
                StepOutcome::Continue(next_pos, next_cnt) => {
                    pos = next_pos;
                    cnt = next_cnt;
                }
            }
        }
    }
    fn diagnose_run(b: &[u8], cap: usize, cfg: &SpanConfig, mode: u8) -> Option<SyntaxDiagnostic> {
        let (head, mut sink) = (super::capped_head(b), DiagSink(cap));
        let res = match mode {
            0 => scalar_req_line(head, cfg.allow_multiple_spaces_in_request_line_delimiters, false).and_then(|x| scalar_headers(head, (x.3, 0), &mut sink, cfg, false, None)),
            1 => scalar_resp_line(head, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).and_then(|x| scalar_headers(head, (x.3, 0), &mut sink, cfg, true, None)),
            _ => scalar_headers(head, (0, 0), &mut sink, cfg, cfg.has_resp_hdr_flags(), None),
        };
        match res {
            Ok(_) => None,
            Err(DiagOutcome::Incomplete) => (b.len() > crate::simd::MAX_TOTAL).then_some(SyntaxDiagnostic { kind: SyntaxErrorKind::HeadTooLarge, offset: crate::simd::MAX_TOTAL }),
            Err(DiagOutcome::Invalid(d)) => Some(d),
        }
    }
    macro_rules! def_diag_api { ($($base:ident, $cap:ident, $cfg:ident, $m:literal);* $(;)?) => { $(
                #[doc = "Diagnoses an HTTP/1.x input with default header capacity, returning `None` if valid or incomplete."] #[cold] #[inline(never)] pub fn $base(b: &[u8]) -> Option<SyntaxDiagnostic> { $cap(b, super::MAX_HEADERS) }
                #[doc = "Diagnoses an HTTP/1.x input with custom header capacity `c`."] #[cold] #[inline(never)] pub fn $cap(b: &[u8], c: usize) -> Option<SyntaxDiagnostic> { diagnose_run(b, c, &SpanConfig::new(), $m) }
                #[doc = "Diagnoses an HTTP/1.x input with custom header capacity `c` and `SpanConfig` leniency `g`."] #[cold] #[inline(never)] pub fn $cfg(b: &[u8], c: usize, g: &SpanConfig) -> Option<SyntaxDiagnostic> { diagnose_run(b, c, g, $m) } )* }; }
    def_diag_api!(diagnose_request, diagnose_request_with_cap, diagnose_request_with_config, 0; diagnose_response, diagnose_response_with_cap, diagnose_response_with_config, 1; diagnose_headers, diagnose_headers_with_cap, diagnose_headers_with_config, 2);
}

fn parse_headers_cfg_simd(head: &[u8], mut pos: usize, mut cnt: usize, dst: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool) -> Result<(usize, usize), Error> {
    if cnt == 0 && cfg.allow_space_before_first_header_name {
        pos = crate::skip_ows(head, pos);
        let Some(&b0) = head.get(pos) else {
            if let Some(k) = c.as_deref_mut() {
                *k = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, sec_mask: 0, phase: 1, flags: 0 };
            }
            return Err(Error::Incomplete);
        };
        if matches!(b0, b'\r' | b'\n') {
            return match consume_eol_scalar_meta(head, pos) {
                Ok((end, _)) => Ok((end, 0)),
                Err(Error::Incomplete) => {
                    if let Some(k) = c.as_deref_mut() {
                        *k = ParseCursor { offset: pos as u32, count: 0, scan: 0, aux: 0, sec_mask: 0, phase: 1, flags: 0 };
                    }
                    Err(Error::Incomplete)
                }
                Err(e) => Err(e),
            };
        }
    }
    let non_rel = cfg.has_non_relaxed_header_leniency(is_resp);
    let ign = cfg.ignores_invalid_headers(is_resp);
    loop {
        match crate::simd::dispatch_parse_headers_partial(head, pos, dst, cnt, cfg.allow_relaxed_header_values) {
            crate::simd::PartialHeaders::Done(end, total_cnt) => return Ok((end, total_cnt)),
            crate::simd::PartialHeaders::Incomplete(p, cur_cnt) => {
                if let Some(k) = c.as_deref_mut() {
                    *k = ParseCursor { offset: p as u32, count: cur_cnt as u32, scan: 0, aux: 0, sec_mask: 0, phase: 1, flags: 0 };
                }
                return Err(Error::Incomplete);
            }
            crate::simd::PartialHeaders::TooManyHeaders(p, cur_cnt) => {
                if !ign {
                    return Err(Error::TooManyHeaders);
                }
                (pos, cnt) = (p, cur_cnt);
            }
            crate::simd::PartialHeaders::Stop(p, cur_cnt) => {
                if !non_rel {
                    return Err(Error::Invalid);
                }
                (pos, cnt) = (p, cur_cnt);
            }
        }
        if let Some(k) = c.as_deref_mut() {
            *k = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: 0, phase: 1, flags: 0 };
        }
        let mut sink = diagnostic::SpanSink(dst);
        match diagnostic::scalar_header_one(head, pos, cnt, &mut sink, cfg, is_resp).map_err(diagnostic::DiagOutcome::into_err)? {
            diagnostic::StepOutcome::Done(end, total_cnt) => return Ok((end, total_cnt)),
            diagnostic::StepOutcome::Continue(next_pos, next_cnt) => {
                pos = next_pos;
                cnt = next_cnt;
            }
        }
    }
}
fn parse_head_cfg_core(
    b: &[u8], dst: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool, line: impl FnOnce(&[u8]) -> Result<usize, Error>,
) -> Result<(usize, usize), Error> {
    let head = capped_head(b);
    let r = (|| {
        let (p, cnt) = match c.as_deref() {
            None => (line(head)?, 0),
            Some(k) if k.is_fresh() => (line(head)?, 0),
            Some(k) if k.phase == 1 && (k.count as usize) <= dst.cap() && (k.offset as usize) <= head.len() => (k.offset as usize, k.count as usize),
            Some(_) => return Err(Error::Invalid),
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
    b: &[u8], head: &mut H, hs: &mut crate::simd::InitBuf<'_, Header>, mut c: Option<&mut ParseCursor>, (cfg, is_resp): (&SpanConfig, bool), set_c: fn(&mut H, usize),
    line: impl FnOnce(&[u8], &mut H) -> Result<usize, Error>,
) -> Result<usize, Error> {
    let (mut h, is_res) = (if c.as_deref().is_none_or(|k| k.is_fresh()) { H::default() } else { *head }, c.is_some());
    match parse_head_cfg_core(b, hs, c.as_deref_mut(), cfg, is_resp, |x| line(x, &mut h)) {
        Ok((end, cnt)) => {
            set_c(&mut h, cnt);
            *head = h;
            Ok(end)
        }
        Err(Error::Incomplete) if is_res => {
            if let Some(k) = c {
                set_c(&mut h, k.count as usize);
            }
            *head = h;
            Err(Error::Incomplete)
        }
        Err(e) => {
            *head = H::default();
            Err(e)
        }
    }
}
#[inline]
fn parse_resp_cfg_inner(b: &[u8], head: &mut ResponseHead, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
    if c.is_none() && cfg.is_strict() {
        return parse_capped(b, head, |cap, h| dispatch_parse_response(cap, h, hs), reset_response_head);
    }
    parse_msg_cfg(
        b,
        head,
        hs,
        c,
        (cfg, true),
        |h, n| h.count = n,
        |x, h| {
            let (v, co, mut r, p) = if cfg.allow_multiple_spaces_in_response_status_delimiters || cfg.allow_relaxed_header_values {
                diagnostic::scalar_resp_line(x, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).map_err(diagnostic::DiagOutcome::into_err)?
            } else {
                let (v, co, r, p, _, _) = parse_response_line_meta_scalar(x, 0)?;
                (v, co, r, p)
            };
            if cfg.allow_multiple_spaces_in_response_status_delimiters {
                while r.len > 0 && x[r.off as usize] == b' ' {
                    r.off += 1;
                    r.len -= 1;
                }
            }
            (h.version, h.code, h.reason) = (v, co, r);
            Ok(p)
        },
    )
}
#[inline]
fn parse_req_cfg_inner(b: &[u8], head: &mut RequestHead, hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
    if c.is_none() && cfg.is_strict() {
        return parse_capped(b, head, |cap, h| dispatch_parse(cap, h, hs), reset_request_head);
    }
    parse_msg_cfg(
        b,
        head,
        hs,
        c,
        (cfg, false),
        |h, n| h.count = n,
        |x, h| {
            let (m, pa, v, p) = if cfg.allow_multiple_spaces_in_request_line_delimiters { diagnostic::scalar_req_line(x, true, false).map_err(diagnostic::DiagOutcome::into_err)? } else { parse_request_line(x, 0)? };
            (h.method, h.path, h.version) = (m, pa, v);
            Ok(p)
        },
    )
}
#[inline]
fn parse_headers_cfg_raw(b: &[u8], hs: &mut crate::simd::InitBuf<'_, Header>, c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<(usize, usize), Error> {
    if c.is_none() && g.is_strict() {
        return parse_headers_raw(b, hs);
    }
    let is_resp = g.has_resp_hdr_flags();
    parse_head_cfg_core(b, hs, c, g, is_resp, |_| Ok(0))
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
        *oc = 0;
        *c = ParseCursor { offset: p as u32, count: 0, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: fl };
    }
    let slm = if FUSED {
        if IS_RESP {
            marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP
        } else {
            marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ
        }
    } else {
        0
    };
    match crate::simd::dispatch_parse_headers_resume::<FUSED>(b, p, hs, c, cnt, slm) {
        Ok((e, n)) => {
            *oc = n;
            Ok(e)
        }
        Err(Error::Incomplete) => {
            *oc = c.count as usize;
            Err(Error::Incomplete)
        }
        Err(e) => Err(e),
    }
}
fn skip_lead_resume(b: &[u8], c: &mut ParseCursor, on_fresh: impl FnOnce()) -> Result<(usize, bool), Error> {
    if c.phase == 5 {
        let sc = c.scan as usize;
        ensure!(c.count == 0 && c.offset == 0 && c.aux == 0 && sc != 0 && sc <= b.len() && b[sc - 1] == b'\n', Error::Invalid);
        let prev_crlf = (c.flags & CUR_NON_CRLF) == 0;
        let (p, crlf) = skip_crlf_loop_meta(b, sc, Some(c))?;
        Ok((p, prev_crlf & crlf))
    } else {
        ensure!(c.is_fresh(), Error::Invalid);
        on_fresh();
        if b.first().is_some_and(|&ch| ch != b'\r' && ch != b'\n') {
            Ok((0, true))
        } else {
            skip_crlf_loop_meta(b, 0, Some(c))
        }
    }
}
fn request_line_method_from(b: &[u8], ms: usize, sc: usize, c: &mut ParseCursor) -> Result<(Span, usize, bool), Error> {
    let tot = b.len();
    if sc == ms {
        if ms >= tot {
            if ms > 0 {
                *c = ParseCursor { offset: 0, count: 0, scan: ms as u32, aux: 0, sec_mask: 0, phase: 5, flags: c.flags };
            }
            return Err(Error::Incomplete);
        }
        if let Some((ml, mw, _)) = match_known_method(b, ms) {
            return Ok((Span { off: ms as u32, len: ml as u32 }, ms + mw, true));
        }
    }
    let mut e = sc;
    while e < tot && b[e] != b' ' {
        ensure!(crate::is_tchar_byte(b[e]), Error::Invalid);
        e += 1;
    }
    if e >= tot {
        if e > ms {
            *c = ParseCursor { offset: ms as u32, count: 0, scan: e as u32, aux: 0, sec_mask: 0, phase: 6, flags: c.flags };
        } else if ms > 0 {
            *c = ParseCursor { offset: 0, count: 0, scan: ms as u32, aux: 0, sec_mask: 0, phase: 5, flags: c.flags };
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
            let (ms, ps, lead_crlf, known) = if c.phase == 6 {
                let (tot, ms, sc, lc) = (b.len(), c.offset as usize, c.scan as usize, (c.flags & CUR_NON_CRLF) == 0);
                ensure!(c.count == 0 && c.aux == 0 && ms < tot && sc > ms && sc <= tot && (ms == 0 || b[ms - 1] == b'\n') && crate::is_tchar_byte(b[ms]) && crate::is_tchar_byte(b[sc - 1]), Error::Invalid);
                let (mspan, ps, km) = request_line_method_from(b, ms, sc, c)?;
                (mspan, ps, lc, km)
            } else {
                let (m, lc) = skip_lead_resume(b, c, || reset_request_head(o))?;
                if !lc {
                    c.flags |= CUR_NON_CRLF;
                }
                let (ms, ps, km) = request_line_method_from(b, m, m, c)?;
                (ms, ps, lc, km)
            };
            let init_pok = FUSED && known && b[ms.off as usize] != b'C';
            *c = ParseCursor {
                offset: ps as u32,
                count: 0,
                scan: ps as u32,
                aux: ms.off,
                sec_mask: 0,
                phase: 3,
                flags: (u8::from(!lead_crlf) * CUR_NON_CRLF) | (u8::from(known) * CUR_KNOWN_METHOD) | (u8::from(init_pok) * CUR_PATH_OK),
            };
        }
        let (total, pstart, moff, scan) = (b.len(), c.offset as usize, c.aux as usize, c.scan as usize);
        ensure!(c.count == 0 && pstart > moff && pstart <= total && scan >= pstart && scan <= total, Error::Invalid);
        let mut pok = FUSED && (c.flags & CUR_PATH_OK) != 0;
        let pos = if FUSED {
            match crate::simd::path_scan_resume_fused(b, scan, &mut pok) {
                crate::simd::PathScan::Space(p) if p > pstart => p,
                crate::simd::PathScan::Eof => {
                    c.scan = total as u32;
                    if !pok {
                        c.flags &= !CUR_PATH_OK;
                    }
                    return Err(Error::Incomplete);
                }
                _ => return Err(Error::Invalid),
            }
        } else {
            match crate::simd::path_scan_resume(b, scan) {
                crate::simd::PathScan::Space(p) if p > pstart => p,
                crate::simd::PathScan::Eof => {
                    c.scan = total as u32;
                    return Err(Error::Incomplete);
                }
                _ => return Err(Error::Invalid),
            }
        };
        if FUSED {
            pok &= b[pstart] == b'/' && (pos - pstart == 1 || b[pstart + 1] != b'/');
            if !pok {
                c.flags &= !CUR_PATH_OK;
            }
        }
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
            let (lc, (v, co, r, pos, rc)) = ((c.flags & CUR_NON_CRLF) == 0, response_line_reason_resume(b, c)?);
            (v, co, r, pos, u8::from(!(lc & rc)) * CUR_NON_CRLF)
        } else {
            let (st, lc) = skip_lead_resume(b, c, || reset_response_head(o))?;
            let lfl = u8::from(!lc) * CUR_NON_CRLF;
            if st > 0 {
                *c = ParseCursor { offset: 0, count: 0, scan: st as u32, aux: 0, sec_mask: 0, phase: 5, flags: lfl };
            }
            let pref = if let Some(r) = try_resp_prefix_17(b, st) { r? } else { response_line_prefix_after_empty_lines(b, st)? };
            match pref {
                ResponseLinePrefix::Done(v, co, r, p, cr) => (v, co, r, p, lfl | (u8::from(!cr) * CUR_NON_CRLF)),
                ResponseLinePrefix::Reason(v, co, rs) => {
                    if let Some((r, p, rc)) = crate::simd::scan_reason_fast(b, rs) {
                        (v, co, r, p, lfl | (u8::from(!rc) * CUR_NON_CRLF))
                    } else {
                        *c = ParseCursor { offset: rs as u32, count: 0, scan: rs as u32, aux: (((v as usize) << 16) | co as usize) as u32, sec_mask: 0, phase: 4, flags: lfl };
                        let (v, co, r, p, rc) = response_line_reason_resume(b, c)?;
                        (v, co, r, p, lfl | (u8::from(!rc) * CUR_NON_CRLF))
                    }
                }
            }
        };
        (o.version, o.code, o.reason) = (v, co, r);
        return finish_resume_headers::<FUSED, true>(b, pos, hs, c, 0, &mut o.count, Some(fl));
    }
    finish_resume_headers::<FUSED, true>(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, None)
}
fn response_line_reason_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<(u8, u16, Span, usize, bool), Error> {
    let (total, rs, scan, ver, code) = (buf.len(), cursor.offset as usize, cursor.scan as usize, (cursor.aux >> 16) as u8, (cursor.aux & 0xFFFF) as u16);
    ensure!(cursor.count == 0 && (cursor.aux >> 17) == 0 && code <= 999 && rs >= 13 && rs <= total && scan >= rs && scan <= total && buf[rs - 1] == b' ', Error::Invalid);
    let (reason, next, cr) = scan_reason_line(buf, rs, scan, Some(cursor))?;
    Ok((ver, code, reason, next, cr))
}
#[cold]
#[inline(never)]
fn scan_leading_empty_lines(buf: &[u8], limit: usize, strict_crlf: bool) -> Result<(usize, bool), SecureError> {
    let (mut pos, mut n, mut all_crlf) = (0usize, 0usize, true);
    while pos < buf.len() {
        match buf[pos] {
            b'\r' if buf.get(pos + 1) == Some(&b'\n') => {
                n += 1;
                ensure!(n <= limit, SecureError::TooManyLeadingEmptyLines);
                pos += 2;
            }
            b'\n' => {
                n += 1;
                if n > limit {
                    return Err(if strict_crlf { SecureError::BareLineEnding } else { SecureError::TooManyLeadingEmptyLines });
                }
                all_crlf = false;
                pos += 1;
            }
            _ => break,
        }
    }
    Ok((pos, all_crlf))
}
const M4_GET: u32 = u32::from_le_bytes(*b"GET ");
const M4_PUT: u32 = u32::from_le_bytes(*b"PUT ");
const M4_POST: u32 = u32::from_le_bytes(*b"POST");
const M4_HEAD: u32 = u32::from_le_bytes(*b"HEAD");
const M4_DELE: u32 = u32::from_le_bytes(*b"DELE");
const M4_PATC: u32 = u32::from_le_bytes(*b"PATC");
const M4_TRAC: u32 = u32::from_le_bytes(*b"TRAC");
const M4_OPTI: u32 = u32::from_le_bytes(*b"OPTI");
const M4_CONN: u32 = u32::from_le_bytes(*b"CONN");
#[inline(always)]
pub(crate) fn match_known_method_u64(w8: u64) -> Option<(usize, usize, u8)> {
    match w8 as u32 {
        M4_GET => Some((3, 4, HeadMeta::METHOD_GET)),
        M4_PUT => Some((3, 4, HeadMeta::METHOD_PUT)),
        M4_POST if (w8 & 0xFF_FFFF_FFFF) == u64::from_le_bytes(*b"POST \0\0\0") => Some((4, 5, HeadMeta::METHOD_POST)),
        M4_HEAD if (w8 & 0xFF_FFFF_FFFF) == u64::from_le_bytes(*b"HEAD \0\0\0") => Some((4, 5, HeadMeta::METHOD_HEAD)),
        M4_DELE if (w8 & 0xFF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") => Some((6, 7, HeadMeta::METHOD_DELETE)),
        M4_PATC if (w8 & 0xFFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") => Some((5, 6, HeadMeta::METHOD_PATCH)),
        M4_TRAC if (w8 & 0xFFFF_FFFF_FFFF) == u64::from_le_bytes(*b"TRACE \0\0") => Some((5, 6, HeadMeta::METHOD_TRACE)),
        M4_OPTI if w8 == u64::from_le_bytes(*b"OPTIONS ") => Some((7, 8, HeadMeta::METHOD_OPTIONS)),
        M4_CONN if w8 == u64::from_le_bytes(*b"CONNECT ") => Some((7, 8, HeadMeta::METHOD_CONNECT)),
        _ => None,
    }
}
#[inline(always)]
fn match_known_method_from_w4(buf: &[u8], pos: usize, w4: u32) -> Option<(usize, usize, u8)> {
    if w4 == M4_PUT {
        return Some((3, 4, HeadMeta::METHOD_PUT));
    }
    let rem = buf.len() - pos;
    if rem >= 8 {
        return match_known_method_u64(crate::simd::read_le_u64(buf, pos));
    }
    match w4 {
        M4_POST if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5, HeadMeta::METHOD_POST)),
        M4_HEAD if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5, HeadMeta::METHOD_HEAD)),
        M4_PATC if rem >= 6 && buf[pos + 4..pos + 6] == *b"H " => Some((5, 6, HeadMeta::METHOD_PATCH)),
        M4_TRAC if rem >= 6 && buf[pos + 4..pos + 6] == *b"E " => Some((5, 6, HeadMeta::METHOD_TRACE)),
        M4_DELE if rem >= 7 && buf[pos + 4..pos + 7] == *b"TE " => Some((6, 7, HeadMeta::METHOD_DELETE)),
        _ => None,
    }
}
#[inline(always)]
fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize, u8)> {
    if buf.len() - pos < 4 {
        return None;
    }
    let w4 = crate::simd::read_le_u32(buf, pos);
    if w4 == u32::from_le_bytes(*b"GET ") {
        Some((3, 4, HeadMeta::METHOD_GET))
    } else {
        match_known_method_from_w4(buf, pos, w4)
    }
}
#[cold]
#[inline(never)]
fn method_token_len_slow(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let mut e = pos;
    while e < buf.len() && buf[e] != b' ' {
        ensure!(crate::is_tchar_byte(buf[e]), Error::Invalid);
        e += 1;
    }
    if e >= buf.len() {
        return Err(Error::Incomplete);
    }
    ensure!(e != pos, Error::Invalid);
    Ok((e - pos, e - pos + 1))
}
#[inline(always)]
fn method_token_len_meta(buf: &[u8], pos: usize) -> Result<(usize, usize, u8), Error> {
    if pos >= buf.len() {
        return Err(Error::Incomplete);
    }
    match_known_method(buf, pos).map_or_else(|| method_token_len_slow(buf, pos).map(|(l, w)| (l, w, HeadMeta::METHOD_UNKNOWN)), Ok)
}
#[cold]
#[inline(never)]
fn skip_crlf_loop_meta(b: &[u8], mut p: usize, mut c: Option<&mut ParseCursor>) -> Result<(usize, bool), Error> {
    let (tot, mut all_crlf) = (b.len(), true);
    loop {
        if p >= tot || (b[p] == b'\r' && p + 1 >= tot) {
            if p > 0
                && let Some(k) = c.as_deref_mut()
            {
                *k = ParseCursor { offset: 0, count: 0, scan: p as u32, aux: 0, sec_mask: 0, phase: 5, flags: k.flags | (u8::from(!all_crlf) * CUR_NON_CRLF) };
            }
            return Err(Error::Incomplete);
        }
        match b[p] {
            b'\r' if b[p + 1] != b'\n' => return Err(Error::Invalid),
            b'\r' => {
                p += 2;
            }
            b'\n' => {
                all_crlf = false;
                p += 1;
            }
            _ => return Ok((p, all_crlf)),
        }
    }
}
#[inline(always)]
fn skip_leading_empty_lines_meta(b: &[u8], p: usize) -> Result<(usize, bool), Error> {
    let &f = b.get(p).ok_or(Error::Incomplete)?;
    if f != b'\r' && f != b'\n' {
        Ok((p, true))
    } else {
        skip_crlf_loop_meta(b, p, None)
    }
}
#[inline(always)]
fn parse_request_line_impl<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize, HeadMeta), Error> {
    let (ms, ps, mut meta) = request_line_prefix_meta::<FUSED>(buf, pos)?;
    let p = match crate::simd::path_scan(buf, ps) {
        crate::simd::PathScan::Space(p) if p > ps => p,
        crate::simd::PathScan::Eof => return Err(Error::Incomplete),
        _ => return Err(Error::Invalid),
    };
    let (ver, next, lc) = version_and_crlf_meta(buf, p + 1)?;
    if FUSED {
        meta.strict_crlf &= lc;
    }
    Ok((ms, Span { off: ps as u32, len: (p - ps) as u32 }, ver, next, meta))
}
#[inline(always)]
pub(crate) fn parse_request_line_meta(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize, HeadMeta), Error> {
    parse_request_line_impl::<true>(buf, pos)
}
#[inline(always)]
pub(crate) fn parse_request_line(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize), Error> {
    parse_request_line_impl::<false>(buf, pos).map(|(m, p, v, n, _)| (m, p, v, n))
}
#[cold]
#[inline(never)]
fn request_line_prefix_slow<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
    const EMPTY_META: HeadMeta = HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0);
    if buf.len().saturating_sub(pos) >= 4 {
        let w4 = crate::simd::read_le_u32(buf, pos);
        if !matches!(w4 as u8, b'\r' | b'\n') {
            let (ml, mw, tag) = match_known_method_from_w4(buf, pos, w4).map_or_else(|| method_token_len_slow(buf, pos).map(|(l, w)| (l, w, HeadMeta::METHOD_UNKNOWN)), Ok)?;
            return Ok((Span { off: pos as u32, len: ml as u32 }, pos + mw, if FUSED { HeadMeta::new(tag, true, 0) } else { EMPTY_META }));
        }
    }
    let (pos, lc) = skip_leading_empty_lines_meta(buf, pos)?;
    let (ml, mw, tag) = method_token_len_meta(buf, pos)?;
    Ok((Span { off: pos as u32, len: ml as u32 }, pos + mw, if FUSED { HeadMeta::new(tag, lc, 0) } else { EMPTY_META }))
}
#[inline(always)]
pub(crate) fn request_line_prefix_meta<const FUSED: bool>(buf: &[u8], pos: usize) -> Result<(Span, usize, HeadMeta), Error> {
    const EMPTY_META: HeadMeta = HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0);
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
#[cold]
#[inline(never)]
fn version_and_crlf_slow(buf: &[u8], pos: usize) -> Result<(u8, usize, bool), Error> {
    let (v, (n, c)) = (parse_http_version(buf, pos)?, consume_eol_scalar_meta(buf, pos + 8)?);
    Ok((v, n, c))
}
#[inline(always)]
pub(crate) fn version_and_crlf_meta(buf: &[u8], pos: usize) -> Result<(u8, usize, bool), Error> {
    if let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<10>) {
        let ver = parse_http_version_u64(crate::simd::read_le_u64(c, 0))?;
        let nl = crate::simd::read_le_u16(c, 8);
        return if nl == u16::from_le_bytes(*b"\r\n") {
            Ok((ver, pos + 10, true))
        } else if c[8] == b'\n' {
            Ok((ver, pos + 9, false))
        } else {
            Err(Error::Invalid)
        };
    }
    version_and_crlf_slow(buf, pos)
}
#[inline(always)]
pub(crate) fn parse_status_code_3(b0: u8, b1: u8, b2: u8) -> Option<u16> {
    let (d0, d1, d2) = (b0.wrapping_sub(b'0'), b1.wrapping_sub(b'0'), b2.wrapping_sub(b'0'));
    ((d0 <= 9) & (d1 <= 9) & (d2 <= 9)).then(|| (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}
enum ResponseLinePrefix {
    Done(u8, u16, Span, usize, bool),
    Reason(u8, u16, usize),
}
#[inline(always)]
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
#[inline(always)]
fn is_200_ok_17(buf: &[u8], pos: usize) -> bool {
    buf.len().saturating_sub(pos) >= 17 && crate::simd::read_le_u64(buf, pos) == u64::from_le_bytes(*b"HTTP/1.1") && crate::simd::read_le_u64(buf, pos + 8) == u64::from_le_bytes(*b" 200 OK\r") && buf[pos + 16] == b'\n'
}
#[inline(always)]
fn try_resp_prefix_17(buf: &[u8], pos: usize) -> Option<Result<ResponseLinePrefix, Error>> {
    if is_200_ok_17(buf, pos) {
        return Some(Ok(ResponseLinePrefix::Done(1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17, true)));
    }
    if buf.len().saturating_sub(pos) < 17 {
        return None;
    }
    let (lo, hi) = (crate::simd::read_le_u64(buf, pos), crate::simd::read_le_u64(buf, pos + 8));
    (!matches!(lo as u8, b'\r' | b'\n')).then(|| parse_status_prefix_w16(pos, lo, hi))
}
#[cold]
#[inline(never)]
fn response_line_prefix_slow(buf: &[u8], pos: usize) -> Result<(ResponseLinePrefix, bool), Error> {
    let (st, lc) = skip_leading_empty_lines_meta(buf, pos)?;
    Ok((response_line_prefix_after_empty_lines(buf, st)?, lc))
}
#[inline(always)]
fn response_line_prefix_meta(buf: &[u8], pos: usize) -> Result<(ResponseLinePrefix, bool), Error> {
    if let Some(r) = try_resp_prefix_17(buf, pos) {
        Ok((r?, true))
    } else {
        response_line_prefix_slow(buf, pos)
    }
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
fn scan_reason_line(buf: &[u8], rs: usize, scan: usize, cursor: Option<&mut ParseCursor>) -> Result<(Span, usize, bool), Error> {
    let (tot, (ep, cr)) = (
        buf.len(),
        match crate::simd::swar_value_scan(buf, scan) {
            crate::simd::SwarValueScan::Eol(e, cr) => (e, cr),
            crate::simd::SwarValueScan::Invalid => return Err(Error::Invalid),
            crate::simd::SwarValueScan::Eof => {
                if let Some(c) = cursor {
                    c.scan = buf.len() as u32;
                }
                return Err(Error::Incomplete);
            }
        },
    );
    let nx = if cr {
        if ep + 1 >= tot {
            if let Some(c) = cursor {
                c.scan = ep as u32;
            }
            return Err(Error::Incomplete);
        }
        ensure!(buf[ep + 1] == b'\n', Error::Invalid);
        ep + 2
    } else {
        ep + 1
    };
    Ok((Span { off: rs as u32, len: (ep - rs) as u32 }, nx, cr))
}
#[cold]
#[inline(never)]
fn parse_response_line_meta_slow(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    let (pref, lc) = response_line_prefix_meta(buf, pos)?;
    let (v, c, r, nx, cr, asc) = match pref {
        ResponseLinePrefix::Done(v, c, r, nx, cr) => (v, c, r, nx, cr, true),
        ResponseLinePrefix::Reason(v, c, rs) => {
            if let Some((r, nx, cr)) = crate::simd::scan_reason_fast(buf, rs) {
                (v, c, r, nx, cr, true)
            } else {
                let (r, nx, cr) = scan_reason_line(buf, rs, rs, None)?;
                (v, c, r, nx, cr, false)
            }
        }
    };
    Ok((v, c, r, nx, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, lc & cr, 0), asc))
}
#[inline(always)]
pub(crate) fn parse_response_line_meta_with(buf: &[u8], pos: usize, scan_reason: impl FnOnce(&[u8], usize) -> Option<(Span, usize, bool)>) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    if is_200_ok_17(buf, pos) {
        return Ok((1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, true, 0), true));
    }
    if buf.len().saturating_sub(pos) >= 17 {
        let (lo, hi) = (crate::simd::read_le_u64(buf, pos), crate::simd::read_le_u64(buf, pos + 8));
        if !matches!(lo as u8, b'\r' | b'\n') {
            return match parse_status_prefix_w16(pos, lo, hi)? {
                ResponseLinePrefix::Done(v, c, r, nx, cr) => Ok((v, c, r, nx, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, cr, 0), true)),
                ResponseLinePrefix::Reason(v, c, rs) => {
                    let (r, nx, cr, asc) = if let Some((r, nx, cr)) = scan_reason(buf, rs) {
                        (r, nx, cr, true)
                    } else {
                        let (r, nx, cr) = scan_reason_line(buf, rs, rs, None)?;
                        (r, nx, cr, false)
                    };
                    Ok((v, c, r, nx, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, cr, 0), asc))
                }
            };
        }
    }
    parse_response_line_meta_slow(buf, pos)
}
#[inline(always)]
pub(crate) fn parse_response_line_meta_scalar(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize, HeadMeta, bool), Error> {
    parse_response_line_meta_with(buf, pos, crate::simd::scan_reason_fast_baseline)
}
#[inline(always)]
fn prepare_secure_prefix<'a>(b: &'a [u8], cfg: &SecureConfig) -> Result<(&'a [u8], usize, usize, bool), SecureError> {
    let (lead, lead_crlf) = if !b.is_empty() && matches!(b[0], b'\r' | b'\n') { scan_leading_empty_lines(b, cfg.effective_max_leading_empty_lines(), cfg.strict_crlf)? } else { (0, true) };
    let mh = cfg.max_head.min(crate::simd::MAX_TOTAL);
    Ok((&b[..if b.len() > mh { (mh + 1).min(crate::simd::MAX_TOTAL) } else { b.len() }], mh, lead, lead_crlf))
}
trait ShiftHeadSpans {
    fn shift_spans(&mut self, delta: u32);
}
impl ShiftHeadSpans for RequestHead {
    #[inline(always)]
    fn shift_spans(&mut self, d: u32) {
        self.method.off += d;
        self.path.off += d;
    }
}
impl ShiftHeadSpans for ResponseHead {
    #[inline(always)]
    fn shift_spans(&mut self, d: u32) {
        self.reason.off += d;
    }
}
#[cold]
#[inline(never)]
fn apply_lead_shift<H: ShiftHeadSpans>(h: &mut H, init: &mut [Header], packed: &mut u64, lead: usize, lead_crlf: bool) {
    let d = lead as u32;
    h.shift_spans(d);
    for hdr in init {
        hdr.name.off += d;
        hdr.value.off += d;
    }
    *packed += lead as u64;
    if !lead_crlf {
        *packed &= !(1u64 << 41);
    }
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
            let init = hs.as_init();
            ensure!(n <= mh && h.count <= cfg.max_headers, SecureError::TooLarge);
            ensure!((100..=599).contains(&h.code), SecureError::Parse(ParseError::Invalid));
            Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(
                n,
                h.version,
                h.code,
                h.reason,
                h.count,
                marbhttp_header_secure::validate_preparsed_response_headers(b, init, cfg, h.version, Some(h.code))?,
            )))
        }
        Err(e) => map_secure_err(e, b.len(), mh, SecureResponseStatus::Partial),
    }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn host_valid_short_slow(b: &[u8], hs: Span) -> bool {
    crate::simd::host_valid_fast(b, hs)
}
#[cold]
#[inline(never)]
fn origin_target_fast_fallback(pre: &[u8], off: usize, len: usize) -> bool {
    marbhttp_header_secure::uri::_origin_target_fast(pre, off, len)
}
#[cold]
#[inline(never)]
fn finish_secure_masked_rem<const IS_RESP: bool>(
    b: &[u8], pre: &[u8], init: &[Header], mut rem_mask: u64, seed: impl FnOnce(&mut FramingState), (ver_crlf, code): (u8, u16), g: &SecureConfig,
) -> Result<SecureMetadata, SecureError> {
    let ver = ver_crlf & 0x7f;
    let mut f = if IS_RESP { FramingState::new_response(g) } else { FramingState::new(g) };
    seed(&mut f);
    f.record_crlf((ver_crlf & 0x80) != 0);
    while rem_mask != 0 {
        let i = rem_mask.trailing_zeros() as usize;
        rem_mask &= rem_mask - 1;
        f.header_no_underscores(pre, init[i].name, init[i].value, ver, true);
    }
    f.finish(b, None, None, ver, IS_RESP.then_some(code))
}
#[cold]
#[inline(never)]
fn finish_secure_slow_core<const IS_RESP: bool>(pre: &[u8], init: &[Header], (packed, mut sec_mask): (u64, u64), ver: u8, g: &SecureConfig) -> (FramingState, usize, HeadMeta, bool) {
    let (n, us_idx, path_ok, meta) = crate::simd::unpack_fused(packed);
    let mut f = if IS_RESP { FramingState::new_response(g) } else { FramingState::new(g) };
    f.record_crlf(meta.strict_crlf);
    if (packed & crate::simd::FUSED_SEC_MASK_BIT) != 0 && ((pre.len() <= g.max_name && pre.len() <= g.max_value) || init.iter().all(|hdr| (hdr.name.len as usize) <= g.max_name && (hdr.value.len as usize) <= g.max_value))
    {
        while sec_mask != 0 {
            let i = sec_mask.trailing_zeros() as usize;
            sec_mask &= sec_mask - 1;
            f.header_no_underscores(pre, init[i].name, init[i].value, ver, true);
        }
    } else {
        feed_fused_headers(pre, init, us_idx, ver, meta.strict_crlf, &mut f);
    }
    (f, n, meta, path_ok)
}
#[cold]
#[inline(never)]
fn finish_secure_req_slow(b: &[u8], pre: &[u8], h: &RequestHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let (f, n, meta, path_ok) = finish_secure_slow_core::<false>(pre, init, (packed, sec_mask), h.version, g);
    secure_complete(b, h, n, g, mh, &f, (meta, path_ok))
}
#[cold]
#[inline(never)]
fn finish_secure_resp_slow(b: &[u8], pre: &[u8], h: &ResponseHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let (f, n, meta, path_ok) = finish_secure_slow_core::<true>(pre, init, (packed, sec_mask), h.version, g);
    secure_complete_response(b, h, n, g, mh, &f, (meta, path_ok))
}
#[inline(always)]
fn split_two_sec_slots(sec_mask: u64, init: &[Header], primary_len: u32) -> (usize, usize) {
    let i0 = sec_mask.trailing_zeros() as usize;
    let rest = sec_mask & (sec_mask - 1);
    if rest == 0 {
        (i0, usize::MAX)
    } else if rest.is_power_of_two() {
        let i1 = rest.trailing_zeros() as usize;
        if init.get(i0).is_some_and(|hk| hk.name.len == primary_len) {
            (i0, i1)
        } else {
            (i1, i0)
        }
    } else {
        (usize::MAX, usize::MAX)
    }
}
#[inline(always)]
fn fast_connection_signal(pre_n: &[u8], init: &[Header], ci: usize) -> Option<ConnectionSignals> {
    if ci == usize::MAX {
        return Some(ConnectionSignals::default());
    }
    let hc = init.get(ci)?;
    if hc.name.len != 10 {
        return None;
    }
    let cn = hc.name.get(pre_n)?;
    if !marbhttp_header_secure::_swar::eq_ascii_8(cn, 0, b"connecti") || (crate::simd::read_le_u16(cn, 8) | 0x2020) != u16::from_le_bytes(*b"on") {
        return None;
    }
    let cv = hc.value.get(pre_n)?;
    if cv.len() == 10 && marbhttp_header_secure::_swar::eq_ascii_8(cv, 0, b"keep-ali") && (crate::simd::read_le_u16(cv, 8) | 0x2020) == u16::from_le_bytes(*b"ve") {
        Some(ConnectionSignals::_from_bits(1))
    } else if cv.len() == 5 && marbhttp_header_secure::_swar::eq_ascii_4(cv, 0, b"clos") && (cv[4] | 0x20) == b'e' {
        Some(ConnectionSignals::_from_bits(2))
    } else if cv.len() == 7 && marbhttp_header_secure::_swar::eq_ascii_4(cv, 0, b"upgr") && marbhttp_header_secure::_swar::eq_ascii_4(cv, 3, b"rade") {
        Some(ConnectionSignals::_from_bits(4))
    } else {
        None
    }
}
#[inline(always)]
fn fast_parse_transfer_encoding_chunked(pre_n: &[u8], init: &[Header], tei: usize, ver: u8) -> bool {
    if ver != 1 {
        return false;
    }
    let Some(ht) = init.get(tei) else {
        return false;
    };
    if ht.name.len != 17 {
        return false;
    }
    let Some(tn) = ht.name.get(pre_n) else {
        return false;
    };
    if !marbhttp_header_secure::_swar::is_transfer_encoding_17(tn) {
        return false;
    }
    let Some(tv) = ht.value.get(pre_n) else {
        return false;
    };
    tv.len() == 7 && marbhttp_header_secure::_swar::eq_ascii_4(tv, 0, b"chun") && marbhttp_header_secure::_swar::eq_ascii_4(tv, 3, b"nked")
}
#[inline(never)]
fn finish_secure_req_scan_meta(b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, strict_crlf): (u8, bool), g: &SecureConfig) -> Option<Result<SecureMetadata, SecureError>> {
    let scan = if sec_mask == 0 { Some(FramingState::_empty_fused()) } else { FramingState::_scan_fused_masked::<false>(pre_n, init, sec_mask, ver, 0, g) }?;
    let (simple, host) = (scan.is_simple(), scan.host_span());
    if ver == 1 && host.is_none() {
        return simple.then_some(Err(SecureError::MissingHost));
    }
    if let Some(hs) = host
        && !crate::simd::host_valid_fast(pre, hs)
    {
        return simple.then_some(Err(SecureError::MalformedHost));
    }
    if !scan.has_rem() {
        Some(Ok(SecureMetadata::_new(scan.content_length(), scan.is_chunked(), host, None, false, scan.connection_signals())))
    } else {
        Some(finish_secure_masked_rem::<false>(b, pre, init, scan.rem_mask(), |f| f._seed_fused(scan, host), ((ver & 0x7f) | (u8::from(strict_crlf) << 7), 0), g))
    }
}
#[inline(always)]
fn fast_parse_content_length(pre_n: &[u8], init: &[Header], cli: usize, max_cl: u64) -> Option<u64> {
    let hk = init.get(cli)?;
    if hk.name.len != 14 {
        return None;
    }
    let kn = hk.name.get(pre_n)?;
    if !marbhttp_header_secure::_swar::eq_ascii_8(kn, 0, b"content-") || !marbhttp_header_secure::_swar::eq_ascii_4(kn, 8, b"leng") || (crate::simd::read_le_u16(kn, 12) | 0x2020) != u16::from_le_bytes(*b"th") {
        return None;
    }
    let kv = hk.value.get(pre_n)?;
    if kv.is_empty() || kv.len() > 10 {
        return None;
    }
    let mut cl = 0u64;
    for &c in kv {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        cl = cl * 10 + d as u64;
    }
    (cl <= max_cl).then_some(cl)
}
#[inline(always)]
fn finish_secure_req_fast_meta(b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, strict_crlf): (u8, bool), g: &SecureConfig) -> Option<Result<SecureMetadata, SecureError>> {
    if sec_mask != 0 {
        let (hi, ci) = split_two_sec_slots(sec_mask, init, 4);
        if let Some(h0) = init.get(hi)
            && h0.name.len == 4
            && (h0.name.off as usize) + 4 <= pre_n.len()
            && marbhttp_header_secure::_swar::is_host_w4(crate::simd::read_le_u32(pre_n, h0.name.off as usize) | 0x2020_2020)
        {
            if let Some(conn) = fast_connection_signal(pre_n, init, ci) {
                if !crate::simd::host_valid_fast(pre, h0.value) {
                    return Some(Err(SecureError::MalformedHost));
                }
                return Some(Ok(SecureMetadata::_new(None, false, Some(h0.value), None, false, conn)));
            }
            if let Some(cl) = fast_parse_content_length(pre_n, init, ci, g.max_content_length) {
                if !crate::simd::host_valid_fast(pre, h0.value) {
                    return Some(Err(SecureError::MalformedHost));
                }
                return Some(Ok(SecureMetadata::_new(Some(cl), false, Some(h0.value), None, false, ConnectionSignals::default())));
            }
            if fast_parse_transfer_encoding_chunked(pre_n, init, ci, ver) {
                if !crate::simd::host_valid_fast(pre, h0.value) {
                    return Some(Err(SecureError::MalformedHost));
                }
                return Some(Ok(SecureMetadata::_new(None, true, Some(h0.value), None, false, ConnectionSignals::default())));
            }
        } else {
            let r1 = sec_mask & (sec_mask - 1);
            let r2 = r1 & (r1.wrapping_sub(1));
            if r2 != 0 && (r2 & (r2 - 1)) == 0 {
                let (s0, s1, s2) = (sec_mask.trailing_zeros() as usize, r1.trailing_zeros() as usize, r2.trailing_zeros() as usize);
                let (mut hi, mut cli, mut tei, mut ci) = (usize::MAX, usize::MAX, usize::MAX, usize::MAX);
                let mut ok = true;
                for s in [s0, s1, s2] {
                    match init.get(s).map(|h| h.name.len) {
                        Some(4) if hi == usize::MAX => hi = s,
                        Some(14) if cli == usize::MAX && tei == usize::MAX => cli = s,
                        Some(17) if tei == usize::MAX && cli == usize::MAX => tei = s,
                        Some(10) if ci == usize::MAX => ci = s,
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok
                    && let Some(h0) = init.get(hi)
                    && (h0.name.off as usize) + 4 <= pre_n.len()
                    && marbhttp_header_secure::_swar::is_host_w4(crate::simd::read_le_u32(pre_n, h0.name.off as usize) | 0x2020_2020)
                    && let Some(conn) = fast_connection_signal(pre_n, init, ci)
                {
                    if cli != usize::MAX
                        && let Some(cl) = fast_parse_content_length(pre_n, init, cli, g.max_content_length)
                    {
                        if !crate::simd::host_valid_fast(pre, h0.value) {
                            return Some(Err(SecureError::MalformedHost));
                        }
                        return Some(Ok(SecureMetadata::_new(Some(cl), false, Some(h0.value), None, false, conn)));
                    }
                    if tei != usize::MAX && fast_parse_transfer_encoding_chunked(pre_n, init, tei, ver) {
                        if !crate::simd::host_valid_fast(pre, h0.value) {
                            return Some(Err(SecureError::MalformedHost));
                        }
                        return Some(Ok(SecureMetadata::_new(None, true, Some(h0.value), None, false, conn)));
                    }
                }
            }
        }
    }
    finish_secure_req_scan_meta(b, pre, pre_n, init, sec_mask, (ver, strict_crlf), g)
}
#[inline(always)]
fn finish_secure_resp_fast_meta(b: &[u8], pre: &[u8], pre_n: &[u8], init: &[Header], sec_mask: u64, (ver, code, strict_crlf): (u8, u16, bool), g: &SecureConfig) -> Option<Result<SecureMetadata, SecureError>> {
    if sec_mask == 0 {
        return Some(Ok(SecureMetadata::_new(None, false, None, None, false, ConnectionSignals::default())));
    }
    if (sec_mask & (sec_mask - 1)) == 0 {
        let s0 = sec_mask.trailing_zeros() as usize;
        if let Some(conn) = fast_connection_signal(pre_n, init, s0) {
            return Some(Ok(SecureMetadata::_new(None, false, None, None, false, conn)));
        }
    }
    if code >= 200 && code != 204 {
        let (cli, ci) = split_two_sec_slots(sec_mask, init, 14);
        if let Some(cl) = fast_parse_content_length(pre_n, init, cli, g.max_content_length)
            && let Some(conn) = fast_connection_signal(pre_n, init, ci)
        {
            return Some(Ok(SecureMetadata::_new(Some(cl), false, None, None, false, conn)));
        }
        if code != 304 {
            let (tei, ci) = split_two_sec_slots(sec_mask, init, 17);
            if fast_parse_transfer_encoding_chunked(pre_n, init, tei, ver)
                && let Some(conn) = fast_connection_signal(pre_n, init, ci)
            {
                return Some(Ok(SecureMetadata::_new(None, true, None, None, false, conn)));
            }
        }
    }
    let scan = FramingState::_scan_fused_masked::<true>(pre_n, init, sec_mask, ver, code, g)?;
    if !scan.has_rem() {
        Some(Ok(SecureMetadata::_new(scan.content_length(), scan.is_chunked(), None, None, false, scan.connection_signals())))
    } else {
        Some(finish_secure_masked_rem::<true>(b, pre, init, scan.rem_mask(), |f| f._seed_fused(scan, None), ((ver & 0x7f) | (u8::from(strict_crlf) << 7), code), g))
    }
}
#[inline(always)]
fn finish_secure_req(b: &[u8], pre: &[u8], h: &RequestHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let (n, us_idx, path_ok, meta) = crate::simd::unpack_fused(packed);
    if us_idx == init.len()
        && (packed & crate::simd::FUSED_SEC_MASK_BIT) != 0
        && n <= mh
        && n <= g.max_value
        && g.max_name >= 63
        && h.count <= g.max_headers
        && !(g.strict_crlf && !meta.strict_crlf)
        && meta.is_known_method()
        && !meta.is_connect()
        && (h.path.len as usize) <= g.max_target
        && init.len() <= 64
        && (path_ok || origin_target_fast_fallback(pre, h.path.off as usize, h.path.len as usize))
        && let Some(pre_n) = pre.get(..n)
        && let Some(res) = finish_secure_req_fast_meta(b, pre, pre_n, init, sec_mask, (h.version, meta.strict_crlf), g)
    {
        return res.map(|m| SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m)));
    }
    finish_secure_req_slow(b, pre, h, init, (packed, sec_mask), mh, g)
}
#[inline(always)]
fn resp_missing_reason_sp(b: &[u8], reason: Span) -> bool {
    reason.len == 0 && b.get((reason.off as usize).wrapping_sub(1)) != Some(&b' ')
}
#[inline(always)]
fn finish_secure_resp(b: &[u8], pre: &[u8], h: &ResponseHead, init: &[Header], (packed, sec_mask): (u64, u64), mh: usize, g: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let (n, us_idx, _, meta) = crate::simd::unpack_fused(packed);
    if us_idx == init.len()
        && (packed & crate::simd::FUSED_SEC_MASK_BIT) != 0
        && n <= mh
        && n <= g.max_value
        && g.max_name >= 63
        && h.count <= g.max_headers
        && !(g.strict_crlf && !meta.strict_crlf)
        && h.code.wrapping_sub(100) < 500
        && (g.allow_missing_reason_sp || !resp_missing_reason_sp(b, h.reason))
        && init.len() <= 64
        && let Some(pre_n) = pre.get(..n)
        && let Some(res) = finish_secure_resp_fast_meta(b, pre, pre_n, init, sec_mask, (h.version, h.code, meta.strict_crlf), g)
    {
        return res.map(|m| SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)));
    }
    finish_secure_resp_slow(b, pre, h, init, (packed, sec_mask), mh, g)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn try_secure_req_native<const N: usize>(b: &[u8], o: &mut RequestN<N>, g: &SecureConfig) -> Option<Result<SecureStatus, SecureError>> {
    let mh = g.max_head.min(crate::simd::MAX_TOTAL);
    let pre = if b.len() > mh { &b[..(mh + 1).min(crate::simd::MAX_TOTAL)] } else { b };
    let prev = o.count.min(N);
    let (packed, sec_mask) = crate::simd::try_parse_request_secure_native(pre, o);
    if packed == 0 {
        return None;
    }
    let (end, cnt, mlen, pe, ver) = ((packed & 0x1_ffff) as usize, ((packed >> 17) & 0xff) as usize, ((packed >> 25) & 7) as usize, ((packed >> 28) & 0xffff) as usize, ((packed >> 44) & 1) as u8);
    let (ps, plen) = (mlen + 1, pe - (mlen + 1));
    if end <= mh && end <= g.max_value && g.max_name >= 63 && cnt <= g.max_headers && plen <= g.max_target {
        let pre_n = &pre[..end];
        if let Some(res) = finish_secure_req_fast_meta(b, pre, pre_n, &o.headers[..cnt], sec_mask, (ver, true), g) {
            return Some(match res {
                Ok(m) => {
                    let (method, path) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: plen as u32 });
                    (o.method, o.path, o.version, o.count) = (method, path, ver, cnt);
                    clear_tail_if(&mut o.headers, cnt, prev);
                    Ok(SecureStatus::Complete(SecureOutcome::_from_meta(end, method, path, ver, cnt, m)))
                }
                Err(e) => {
                    o.count = cnt.max(prev);
                    reset_request(o);
                    Err(e)
                }
            });
        }
    }
    if cnt > prev {
        o.count = cnt;
    }
    None
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn try_secure_resp_native<const N: usize>(b: &[u8], o: &mut ResponseN<N>, g: &SecureConfig) -> Option<Result<SecureResponseStatus, SecureError>> {
    if g.has_response_leniency() {
        return None;
    }
    let mh = g.max_head.min(crate::simd::MAX_TOTAL);
    let pre = if b.len() > mh { &b[..(mh + 1).min(crate::simd::MAX_TOTAL)] } else { b };
    let prev = o.count.min(N);
    let (packed, sec_mask) = crate::simd::try_parse_response_secure_native(pre, o);
    if packed == 0 {
        return None;
    }
    let (end, cnt, code, ver, reason) =
        ((packed & 0x1_ffff) as usize, ((packed >> 17) & 0xff) as usize, ((packed >> 25) & 0x3ff) as u16, ((packed >> 35) & 1) as u8, Span { off: ((packed >> 36) & 0x1f) as u32, len: ((packed >> 41) & 0xffff) as u32 });
    if end <= mh && end <= g.max_value && g.max_name >= 63 && cnt <= g.max_headers {
        let pre_n = &pre[..end];
        if let Some(res) = finish_secure_resp_fast_meta(b, pre, pre_n, &o.headers[..cnt], sec_mask, (ver, code, true), g) {
            return Some(match res {
                Ok(m) => {
                    (o.version, o.code, o.reason, o.count) = (ver, code, reason, cnt);
                    clear_tail_if(&mut o.headers, cnt, prev);
                    Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(end, ver, code, reason, cnt, m)))
                }
                Err(e) => {
                    o.count = cnt.max(prev);
                    reset_response(o);
                    Err(e)
                }
            });
        }
    }
    if cnt > prev {
        o.count = cnt;
    }
    None
}
#[cold]
#[inline(never)]
fn feed_us_tail(buf: &[u8], hdrs: &[Header], ver: u8, crlf: bool, f: &mut FramingState) {
    for &h in hdrs {
        f.header(buf, h.name, h.value, ver, crlf);
    }
}
#[inline(always)]
fn feed_fused_headers(buf: &[u8], init: &[Header], us_idx: usize, ver: u8, crlf: bool, f: &mut FramingState) {
    if us_idx > 0 {
        f.headers_no_underscores(buf, &init[..us_idx], ver);
    }
    if us_idx < init.len() {
        feed_us_tail(buf, &init[us_idx..], ver, crlf, f);
    }
}
#[cold]
#[inline(never)]
fn validate_method_cold(b: &[u8], method: Span, cfg: &SecureConfig) -> Result<(), SecureError> {
    marbhttp_header_secure::validate_method(b, method, cfg)
}
#[cold]
#[inline(never)]
fn finish_request_target_slow(b: &[u8], h: &RequestHead, f: &FramingState) -> Result<SecureMetadata, SecureError> {
    f.finish(b, Some(h.method), Some(h.path), h.version, None)
}
#[inline(always)]
fn secure_complete(b: &[u8], h: &RequestHead, n: usize, cfg: &SecureConfig, mh: usize, f: &FramingState, (meta, path_ok): (HeadMeta, bool)) -> Result<SecureStatus, SecureError> {
    ensure!(n <= mh, SecureError::TooLarge);
    if cfg.strict_crlf {
        ensure!(f.crlf_ok(), SecureError::BareLineEnding);
    }
    if !meta.is_known_method() {
        validate_method_cold(b, h.method, cfg)?;
    }
    ensure!(h.count <= cfg.max_headers, SecureError::TooLarge);
    let skip_target = path_ok && meta.is_known_method() && !meta.is_connect() && (h.path.len as usize) <= cfg.max_target;
    let m = if skip_target { f.finish(b, None, None, h.version, None)? } else { finish_request_target_slow(b, h, f)? };
    Ok(SecureStatus::Complete(SecureOutcome::_from_meta(n, h.method, h.path, h.version, h.count, m)))
}
#[inline(always)]
fn secure_complete_response(b: &[u8], h: &ResponseHead, n: usize, cfg: &SecureConfig, mh: usize, f: &FramingState, _: (HeadMeta, bool)) -> Result<SecureResponseStatus, SecureError> {
    ensure!(n <= mh && h.count <= cfg.max_headers, SecureError::TooLarge);
    ensure!((100..=599).contains(&h.code), SecureError::Parse(ParseError::Invalid));
    if cfg.strict_crlf {
        ensure!(f.crlf_ok(), SecureError::BareLineEnding);
    }
    ensure!(cfg.allow_missing_reason_sp || !resp_missing_reason_sp(b, h.reason), SecureError::Parse(ParseError::Invalid));
    let m = f.finish(b, None, None, h.version, Some(h.code))?;
    Ok(SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(n, h.version, h.code, h.reason, h.count, m)))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn short_partial_sec_mask<const IS_RESP: bool>(b: &[u8], hdrs: &[Header]) -> u64 {
    let slm = if IS_RESP { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ };
    let mut mask = 0u64;
    for (i, h) in hdrs.iter().enumerate() {
        let nlen = h.name.len as usize;
        let noff = h.name.off as usize;
        if i < 64 && nlen < 64 && ((slm >> nlen) & 1) != 0 && noff < b.len() && marbhttp_header_secure::_swar::maybe_security_header_first(nlen, b[noff]) {
            mask |= 1u64 << i;
        }
    }
    mask
}
#[inline(always)]
fn ends_with_head_term(b: &[u8]) -> bool {
    let n = b.len();
    n >= 4 && !matches!(b[0], b'\r' | b'\n') && crate::simd::read_le_u32(b, n - 4) == u32::from_le_bytes(*b"\r\n\r\n")
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn clear_tail_if(h: &mut [Header], from: usize, to: usize) {
    if to > from {
        clear_headers_tail(&mut h[from..to]);
    }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn continue_short_sec_tail<'a>(b: &[u8], hs_u: &'a mut crate::simd::InitBuf<'_, Header>, pos: usize, cnt: usize, is_complete: bool) -> Result<((usize, bool), &'a [Header]), Error> {
    let tail = if is_complete { (pos, true) } else { crate::simd::swar_parse_headers_tail(b, pos, hs_u, cnt)? };
    Ok((tail, hs_u.as_init()))
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn continue_short_sec_req(
    b: &[u8], head: &mut RequestHead, hs_u: &mut crate::simd::InitBuf<'_, Header>, (pos, cnt, mlen, plen, ver): (usize, usize, u32, u32, u8), is_complete: bool, g: &SecureConfig,
) -> (Result<SecureStatus, SecureError>, usize) {
    let mh = g.max_head.min(crate::simd::MAX_TOTAL);
    let ((end, tail_crlf), init) = match continue_short_sec_tail(b, hs_u, pos, cnt, is_complete) {
        Ok(v) => v,
        Err(e) => return (map_secure_err(e, b.len(), mh, SecureStatus::Partial), cnt),
    };
    let total_cnt = init.len();
    *head = RequestHead { method: Span { off: 0, len: mlen }, path: Span { off: mlen + 1, len: plen }, version: ver, count: total_cnt };
    let packed = crate::simd::pack_fused(end, cnt, true, HeadMeta::new(HeadMeta::METHOD_GET, tail_crlf, 0));
    (finish_secure_req(b, b, head, init, (packed, 0), mh, g), total_cnt)
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn continue_short_sec_resp(
    b: &[u8], head: &mut ResponseHead, hs_u: &mut crate::simd::InitBuf<'_, Header>, (pos, cnt, code, reason, ver): (usize, usize, u16, Span, u8), is_complete: bool, g: &SecureConfig,
) -> (Result<SecureResponseStatus, SecureError>, usize) {
    let mh = g.max_head.min(crate::simd::MAX_TOTAL);
    let ((end, tail_crlf), init) = match continue_short_sec_tail(b, hs_u, pos, cnt, is_complete) {
        Ok(v) => v,
        Err(e) => return (map_secure_err(e, b.len(), mh, SecureResponseStatus::Partial), cnt),
    };
    let total_cnt = init.len();
    *head = ResponseHead { version: ver, code, reason, count: total_cnt };
    let packed = crate::simd::pack_fused(end, cnt, false, HeadMeta::new(HeadMeta::METHOD_UNKNOWN, tail_crlf, 0));
    (finish_secure_resp(b, b, head, init, (packed, 0), mh, g), total_cnt)
}
#[doc = "Parses a contiguous buffer of pipelined HTTP/1.x request heads into `out`, returning `(parsed_count, bytes_consumed)`."]
#[doc = "Stops cleanly on an incomplete trailing head and hoists runtime SIMD dispatch once across the entire batch."]
#[inline]
pub fn parse_requests_batch<const N: usize>(buf: &[u8], out: &mut [RequestN<N>]) -> Result<(usize, usize), Error> {
    crate::simd::parse_requests_batch_simd(buf, out)
}
#[doc = "Parses a contiguous buffer of pipelined HTTP/1.x response heads into `out`, returning `(parsed_count, bytes_consumed)`."]
#[doc = "Stops cleanly on an incomplete trailing head and hoists runtime SIMD dispatch once across the entire batch."]
#[inline]
pub fn parse_responses_batch<const N: usize>(buf: &[u8], out: &mut [ResponseN<N>]) -> Result<(usize, usize), Error> {
    crate::simd::parse_responses_batch_simd(buf, out)
}
macro_rules! define_msg_pipeline { (@short_fast , $b:ident, $o:ident, $rc:ident) => {
            #[cfg(target_arch = "x86_64")] if $b.len() >= 16 { let (prev, pre) = ($o.count.min($o.headers.len()), if $b.len() > 80 { &$b[..80] } else { $b }); let (r, _) = crate::simd::parse_request_short_fast::<false>(pre, &mut crate::simd::InitBuf::from_slice(&mut $o.headers));
                if (r & crate::simd::SHORT_OK_BIT) != 0 { let (cnt, mlen) = (((r >> 24) & 0xff) as usize, ((r >> 17) & 7) as u32); ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, cnt); clear_tail_if(&mut $o.headers, cnt, prev); return Ok((r & 0xff) as usize); }
                if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 { let (pos, cnt, mlen) = ((r & 0xff) as usize, ((r >> 24) & 0xff) as usize, ((r >> 17) & 7) as u32);
                    match crate::simd::dispatch_parse_headers_from(capped_head($b), pos, &mut crate::simd::InitBuf::from_slice(&mut $o.headers[cnt..])) {
                        Ok((end, more)) => { let total = cnt + more; ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, total); clear_tail_if(&mut $o.headers, total, prev); return Ok(end); }
                        Err(e) => { $o.count = cnt.max(prev); $rc($o); return Err(cap_inc(e, $b.len() > crate::simd::MAX_TOTAL)); }
                    } } } }; (@short_fast $len:ident, $b:ident, $o:ident, $rc:ident) => { #[cfg(target_arch = "x86_64")] if $b.len() >= 16 {
                let (prev, pre) = ($o.count.min($o.headers.len()), if $b.len() > 80 { &$b[..80] } else { $b });
                let r = crate::simd::parse_response_short_fast::<false>(pre, &mut crate::simd::InitBuf::from_slice(&mut $o.headers));
                if (r & crate::simd::SHORT_OK_BIT) != 0 { let cnt = ((r >> 8) & 0xff) as usize; ($o.version, $o.code, $o.reason, $o.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, cnt); clear_tail_if(&mut $o.headers, cnt, prev); return Ok((r & 0xff) as usize); }
                if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 { let (pos, cnt) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize);
                    match crate::simd::dispatch_parse_headers_from(capped_head($b), pos, &mut crate::simd::InitBuf::from_slice(&mut $o.headers[cnt..])) {
                        Ok((end, more)) => { let total = cnt + more; ($o.version, $o.code, $o.reason, $o.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, total); clear_tail_if(&mut $o.headers, total, prev); return Ok(end); }
                        Err(e) => { $o.count = cnt.max(prev); $rc($o); return Err(cap_inc(e, $b.len() > crate::simd::MAX_TOTAL)); }
                    } } } };
        (@short_fast_resume , $b:ident, $o:ident, $c:ident) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) { let (prev, (r, _)) = ($o.count.min($o.headers.len()), crate::simd::parse_request_short_fast::<false>($b, &mut crate::simd::InitBuf::from_slice(&mut $o.headers)));
                if (r & crate::simd::SHORT_OK_BIT) != 0 { let (cnt, mlen) = (((r >> 24) & 0xff) as usize, ((r >> 17) & 7) as u32); ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, cnt); clear_tail_if(&mut $o.headers, cnt, prev); return Ok((r & 0xff) as usize); }
                if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 { let (pos, cnt, mlen) = ((r & 0xff) as usize, ((r >> 24) & 0xff) as usize, ((r >> 17) & 7) as u32);
                    ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, cnt);
                    clear_tail_if(&mut $o.headers, cnt, prev);
                    *$c = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 }; } } };
        (@short_fast_resume $len:ident, $b:ident, $o:ident, $c:ident) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) { let (prev, r) = ($o.count.min($o.headers.len()), crate::simd::parse_response_short_fast::<false>($b, &mut crate::simd::InitBuf::from_slice(&mut $o.headers)));
                if (r & crate::simd::SHORT_OK_BIT) != 0 { let cnt = ((r >> 8) & 0xff) as usize; ($o.version, $o.code, $o.reason, $o.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, cnt); clear_tail_if(&mut $o.headers, cnt, prev); return Ok((r & 0xff) as usize); }
                if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 { let (pos, cnt) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize);
                    ($o.version, $o.code, $o.reason, $o.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, cnt);
                    clear_tail_if(&mut $o.headers, cnt, prev);
                    *$c = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 }; } } };
        (@short_fast_sec_core , $b:ident, $hs:expr, $g:ident, |$cnt:ident, $st:ident, $m:ident, $p:ident, $ver:ident| $on_ok:expr, |$res:ident, $hd:ident, $w:ident| $on_cont:expr) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() {
                let hs_u = $hs; let (r, hp) = crate::simd::parse_request_short_fast::<true>($b, hs_u);
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, plen, $ver, mlen, $cnt, hok, has_sec, host) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 17) & 7) as u32, ((r >> 24) & 0xff) as usize, ((r >> 32) & 1) != 0, ((r >> 33) & 1) != 0, (hp != 0).then(|| Span { off: hp as u32, len: (hp >> 32) as u32 }));
                    if (plen as usize) <= $g.max_target && $cnt <= $g.max_headers && ($ver == 0 || hp != 0) && (hok || host.is_none_or(|hs_sp| host_valid_short_slow($b, hs_sp))) { let ($m, $p) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: plen });
                        let meta = if !has_sec { Some(SecureMetadata::_new(None, false, host, None, false, ConnectionSignals::default())) } else {
                            marbhttp_header_secure::_swar::finish_short_secure_headers($b, hs_u.as_init(), host, None, $g) };
                        if let Some(meta) = meta { let $st = SecureStatus::Complete(SecureOutcome::_from_meta(pos, $m, $p, $ver, $cnt, meta)); $on_ok } }
                    let mut $hd = RequestHead::default(); let ($res, $w) = continue_short_sec_req($b, &mut $hd, hs_u, (pos, $cnt, mlen, plen, $ver), true, $g); $on_cont
                } else if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 {
                    let (pos, plen, ver, mlen, cnt) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 17) & 7) as u32, ((r >> 24) & 0xff) as usize);
                    let mut $hd = RequestHead::default(); let ($res, $w) = continue_short_sec_req($b, &mut $hd, hs_u, (pos, cnt, mlen, plen, ver), false, $g); $on_cont
                } }
        }; (@short_fast_sec_core $len:ident, $b:ident, $hs:expr, $g:ident, |$cnt:ident, $st:ident, $code:ident, $reason:ident, $ver:ident| $on_ok:expr, |$res:ident, $hd:ident, $w:ident| $on_cont:expr) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) && !$g.has_response_leniency() && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() {
                let hs_u = $hs; let r = crate::simd::parse_response_short_fast::<true>($b, hs_u);
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, $cnt, $code, $ver, $reason, has_sec) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize, ((r >> 16) & 0x3ff) as u16, ((r >> 26) & 1) as u8, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, ((r >> 41) & 1) != 0);
                    if $cnt <= $g.max_headers {
                        let meta = if !has_sec { Some(SecureMetadata::_new(None, false, None, None, false, ConnectionSignals::default())) } else {
                            marbhttp_header_secure::_swar::finish_short_secure_headers($b, hs_u.as_init(), None, Some($code), $g) };
                        if let Some(meta) = meta { let $st = SecureResponseStatus::Complete(SecureResponseOutcome::_from_meta(pos, $ver, $code, $reason, $cnt, meta)); $on_ok } }
                    let mut $hd = ResponseHead::default(); let ($res, $w) = continue_short_sec_resp($b, &mut $hd, hs_u, (pos, $cnt, $code, $reason, $ver), true, $g); $on_cont
                } else if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 {
                    let (pos, cnt, code, ver, reason) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize, ((r >> 16) & 0x3ff) as u16, ((r >> 26) & 1) as u8, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 });
                    let mut $hd = ResponseHead::default(); let ($res, $w) = continue_short_sec_resp($b, &mut $hd, hs_u, (pos, cnt, code, reason, ver), false, $g); $on_cont
                } }
        }; (@apply_short_fields , $dst:expr, $a:ident, $b:ident, $v:ident, $c:ident) => { ($dst.method, $dst.path, $dst.version, $dst.count) = ($a, $b, $v, $c); };
        (@apply_short_fields $len:ident, $dst:expr, $a:ident, $b:ident, $v:ident, $c:ident) => { ($dst.code, $dst.reason, $dst.version, $dst.count) = ($a, $b, $v, $c); };
        (@native_secure_inline , $b:ident, $o:ident, $g:ident) => {
            #[cfg(target_arch = "x86_64")]
            if $b.len() >= 32 {
                if let Some(r) = try_secure_req_native($b, $o, $g) {
                    return r;
                }
            }
        };
        (@native_secure_inline $len:ident, $b:ident, $o:ident, $g:ident) => {
            #[cfg(target_arch = "x86_64")]
            if $b.len() >= 32 {
                if let Some(r) = try_secure_resp_native($b, $o, $g) {
                    return r;
                }
            }
        };
        (@short_fast_secure_inline $($len:ident)?, $b:ident, $o:ident, $g:ident, $H:ty, $St:ident, $rc:ident) => {
            define_msg_pipeline!(@native_secure_inline $($len)?, $b, $o, $g);
            #[cfg(target_arch = "x86_64")] { let prev = $o.count.min($o.headers.len()); define_msg_pipeline!(@short_fast_sec_core $($len)?, $b, &mut crate::simd::InitBuf::from_slice(&mut $o.headers), $g,
                    |cnt, st, a, bp, ver| { define_msg_pipeline!(@apply_short_fields $($len)?, $o, a, bp, ver, cnt); clear_tail_if(&mut $o.headers, cnt, prev); return Ok(st); },
                    |res, hd, w| { if matches!(res, Ok($St::Complete(_))) { $o.apply_head_clear(hd); clear_tail_if(&mut $o.headers, hd.count, prev); } else { $o.count = w.max(prev); $rc($o); } return res; }); }
        }; (@short_fast_secure_resume , $b:ident, $o:ident, $c:ident, $g:ident, $St:ident) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() {
                let prev = $o.count.min($o.headers.len());
                let (r, hp) = crate::simd::parse_request_short_fast::<true>($b, &mut crate::simd::InitBuf::from_slice(&mut $o.headers));
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, plen, ver, mlen, cnt, hok, has_sec, host) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 17) & 7) as u32, ((r >> 24) & 0xff) as usize, ((r >> 32) & 1) != 0, ((r >> 33) & 1) != 0, (hp != 0).then(|| Span { off: hp as u32, len: (hp >> 32) as u32 }));
                    if (plen as usize) <= $g.max_target && cnt <= $g.max_headers && (ver == 0 || hp != 0) && (hok || host.is_none_or(|hs_sp| host_valid_short_slow($b, hs_sp))) {
                        let (m, p) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: plen });
                        let meta = if !has_sec { Some(SecureMetadata::_new(None, false, host, None, false, ConnectionSignals::default())) } else {
                            marbhttp_header_secure::_swar::finish_short_secure_headers($b, &$o.headers[..cnt], host, None, $g)
                        };
                        if let Some(meta) = meta {
                            ($o.method, $o.path, $o.version, $o.count) = (m, p, ver, cnt);
                            clear_tail_if(&mut $o.headers, cnt, prev);
                            return Ok($St::Complete(SecureOutcome::_from_meta(pos, m, p, ver, cnt, meta)));
                        }
                    }
                } else if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 {
                    let (pos, plen, ver, mlen, cnt) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as u32, ((r >> 16) & 1) as u8, ((r >> 17) & 7) as u32, ((r >> 24) & 0xff) as usize);
                    ($o.method, $o.path, $o.version, $o.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: plen }, ver, cnt);
                    clear_tail_if(&mut $o.headers, cnt, prev);
                    let sm = short_partial_sec_mask::<false>($b, &$o.headers[..cnt]);
                    *$c = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: sm, phase: 0, flags: CUR_KNOWN_METHOD | CUR_PATH_OK };
                }
            }
        }; (@short_fast_secure_resume $len:ident, $b:ident, $o:ident, $c:ident, $g:ident, $St:ident) => {
            #[cfg(target_arch = "x86_64")] if (16..=80).contains(&$b.len()) && !$g.has_response_leniency() && $b.len() <= $g.max_head && $g.max_name >= $b.len() && $g.max_value >= $b.len() {
                let prev = $o.count.min($o.headers.len());
                let r = crate::simd::parse_response_short_fast::<true>($b, &mut crate::simd::InitBuf::from_slice(&mut $o.headers));
                if (r & crate::simd::SHORT_OK_BIT) != 0 {
                    let (pos, cnt, code, ver, reason, has_sec) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize, ((r >> 16) & 0x3ff) as u16, ((r >> 26) & 1) as u8, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, ((r >> 41) & 1) != 0);
                    if cnt <= $g.max_headers {
                        let meta = if !has_sec { Some(SecureMetadata::_new(None, false, None, None, false, ConnectionSignals::default())) } else {
                            marbhttp_header_secure::_swar::finish_short_secure_headers($b, &$o.headers[..cnt], None, Some(code), $g)
                        };
                        if let Some(meta) = meta {
                            ($o.code, $o.reason, $o.version, $o.count) = (code, reason, ver, cnt);
                            clear_tail_if(&mut $o.headers, cnt, prev);
                            return Ok($St::Complete(SecureResponseOutcome::_from_meta(pos, ver, code, reason, cnt, meta)));
                        }
                    }
                } else if (r & crate::simd::SHORT_PARTIAL_BIT) != 0 {
                    let (pos, cnt, code, ver, reason) = ((r & 0xff) as usize, ((r >> 8) & 0xff) as usize, ((r >> 16) & 0x3ff) as u16, ((r >> 26) & 1) as u8, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 });
                    ($o.code, $o.reason, $o.version, $o.count) = (code, reason, ver, cnt);
                    clear_tail_if(&mut $o.headers, cnt, prev);
                    let sm = short_partial_sec_mask::<true>($b, &$o.headers[..cnt]);
                    *$c = ParseCursor { offset: pos as u32, count: cnt as u32, scan: 0, aux: 0, sec_mask: sm, phase: 0, flags: 0 };
                }
            }
        }; (@short_fast_secure_raw $($len:ident)?, $b:ident, $h:ident, $hs:ident, $g:ident, $St:ident, $rh:ident) => { define_msg_pipeline!(@short_fast_sec_core $($len)?, $b, &mut $hs, $g,
                |cnt, st, a, bp, ver| { define_msg_pipeline!(@apply_short_fields $($len)?, $h, a, bp, ver, cnt); return Ok(st); },
                |res, hd, _w| { if matches!(res, Ok($St::Complete(_))) { *$h = hd; } else { $rh($h); } return res; }); }; (@dispatch_inline , $d:path) => { crate::simd::dispatch_parse_simd };
        (@dispatch_inline $len:ident, $d:path) => { crate::simd::dispatch_parse_response_simd };
        (@finish_secure_fused , $b:ident, $pre:ident, $h:ident, $init:ident, $packed:ident, $sec_mask:ident, $mh:ident, $g:ident) => { finish_secure_req($b, $pre, $h, $init, ($packed, $sec_mask), $mh, $g) };
        (@finish_secure_fused $len:ident, $b:ident, $pre:ident, $h:ident, $init:ident, $packed:ident, $sec_mask:ident, $mh:ident, $g:ident) => { finish_secure_resp($b, $pre, $h, $init, ($packed, $sec_mask), $mh, $g) };
        (@parse_body , $b:ident, $o:ident, $H:ty, $rh:ident, $rc:ident, $d:path) => {{
            #[cfg(target_arch = "x86_64")]
            if let Some(r) = crate::simd::try_parse_request_native($b, $o) {
                return r;
            }
            define_msg_pipeline!(@short_fast , $b, $o, $rc);
            let mut h = <$H>::default();
            let r = define_msg_pipeline!(@dispatch_inline , $d)(capped_head($b), &mut h, &mut crate::simd::InitBuf::from_slice(&mut $o.headers)).map_err(|e| { $rh(&mut h); cap_inc(e, $b.len() > crate::simd::MAX_TOTAL) });
            $o.apply_head_clear(h);
            r
        }};
        (@parse_body $len:ident, $b:ident, $o:ident, $H:ty, $rh:ident, $rc:ident, $d:path) => {{
            #[cfg(target_arch = "x86_64")]
            if let Some(r) = crate::simd::try_parse_response_native($b, $o) {
                return r;
            }
            define_msg_pipeline!(@short_fast $len, $b, $o, $rc);
            let mut h = <$H>::default();
            let r = define_msg_pipeline!(@dispatch_inline $len, $d)(capped_head($b), &mut h, &mut crate::simd::InitBuf::from_slice(&mut $o.headers)).map_err(|e| { $rh(&mut h); cap_inc(e, $b.len() > crate::simd::MAX_TOTAL) });
            $o.apply_head_clear(h);
            r
        }};
        (@resume_fresh_native , $b:ident, $o:ident, $c:ident) => {
            if $b.len() >= 32 {
                if let Some(r) = crate::simd::try_parse_request_resume_fresh($b, $o, $c) {
                    return r;
                }
            }
        };
        (@resume_fresh_native $len:ident, $b:ident, $o:ident, $c:ident) => {};
        ($H:ty, $C:ident, $St:ident, $rh:ident, $rc:ident, $d:path, $df:path, $scr:ident, $cfgin:ident,
         $parse:ident, $wh:ident, $wu:ident, $res:ident, $rwh:ident, $cf:ident, $cfwh:ident, $cfwu:ident, $cr:ident, $crwh:ident,
         $sraw_impl:ident, $sraw:ident, $sraw_def:ident, $sec:ident, $swh:ident, $swu:ident, $sdef:ident, $sres:ident, $srwh:ident, $srwh_in:ident, $sdres:ident $(, $len:ident)?) => {
            #[doc = "Parses an HTTP/1.x message head into inline storage `o`."] #[inline(always)] pub fn $parse<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<usize, Error> { define_msg_pipeline!(@parse_body $($len)?, b, o, $H, $rh, $rc, $d) }
            #[doc = "Parses an HTTP/1.x message head into `h` and caller-provided header slice `hs`."] #[inline] pub fn $wh(b: &[u8], h: &mut $H, hs: &mut [Header]) -> Result<usize, Error> { parse_capped(b, h, |x, o| $d(x, o, &mut crate::simd::InitBuf::from_slice(hs)), $rh) }
            #[doc = "Parses an HTTP/1.x message head into `h` and uninitialized header storage `hs`."] #[inline] pub fn $wu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(hs, |x| parse_capped(b, h, |bx, o| $d(bx, o, x), $rh)) }
            #[doc = "Incrementally parses an HTTP/1.x message head into `h` and `hs` across fragmented reads without rescanning completed lines."] pub fn $rwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
                if c.is_fresh() && ends_with_head_term(b) {
                    match $wh(b, h, hs) {
                        Ok(n) => return Ok(n),
                        Err(Error::Incomplete) => {}
                        Err(e) => return Err(e),
                    }
                }
                run_capped_resume(b, h, c, $rh, |x, o, k| $scr::<false>(x, o, hs, k)).map(|(n, _, _)| n) }
            #[doc = "Incrementally parses an HTTP/1.x message head into inline storage `o` without rescanning completed lines."] pub fn $res<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<usize, Error> {
                if c.is_fresh() {
                    define_msg_pipeline!(@resume_fresh_native $($len)?, b, o, c);
                    if c.is_fresh() {
                        if b.len() > 80 {
                            if ends_with_head_term(b) {
                                match $parse(b, o) {
                                    Ok(n) => return Ok(n),
                                    Err(Error::Incomplete) => {}
                                    Err(e) => return Err(e),
                                }
                            }
                        } else {
                            define_msg_pipeline!(@short_fast_resume $($len)?, b, o, c);
                        }
                    }
                } else if c.phase == 0 && b.len() >= 32 {
                    if let Some(end) = crate::simd::try_parse_headers_resume_ctl(b, &mut o.headers, c) {
                        let (prev, cnt) = (o.count.min(N), c.count as usize);
                        o.count = cnt;
                        if cnt < prev {
                            clear_headers_tail(&mut o.headers[cnt..prev]);
                        }
                        *c = ParseCursor::default();
                        return Ok(end);
                    }
                }
                let mut h = o.head(); let r = run_capped_resume(b, &mut h, c, $rh, |x, ho, k| $scr::<false>(x, ho, &mut o.headers, k)).map(|(n, _, _)| n); if matches!(r, Ok(_) | Err(Error::Incomplete)) { o.apply_head_clear(h); } else { $rc(o); } r }
            #[doc = "Parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency."] #[inline] pub fn $cf<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SpanConfig) -> Result<usize, Error> { let mut h = <$H>::default(); let r = $cfgin(b, &mut h, &mut crate::simd::InitBuf::from_slice(&mut o.headers), None, g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            #[doc = "Parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency."] #[inline] pub fn $cfwh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SpanConfig) -> Result<usize, Error> { $cfgin(b, h, &mut crate::simd::InitBuf::from_slice(hs), None, g) }
            #[doc = "Parses an HTTP/1.x message head into `h` and uninitialized `hs` with `SpanConfig` leniency."] #[inline] pub fn $cfwu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(hs, |x| $cfgin(b, h, x, None, g)) }
            #[doc = "Incrementally parses an HTTP/1.x message head into `h` and `hs` with `SpanConfig` leniency."] pub fn $crwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> { $cfgin(b, h, &mut crate::simd::InitBuf::from_slice(hs), Some(c), g) }
            #[doc = "Incrementally parses an HTTP/1.x message head into inline storage `o` with `SpanConfig` leniency."] pub fn $cr<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SpanConfig) -> Result<usize, Error> { let mut h = o.head(); let r = $cfgin(b, &mut h, &mut crate::simd::InitBuf::from_slice(&mut o.headers), Some(c), g); if matches!(r, Err(Error::Invalid | Error::TooManyHeaders)) { $rc(o); } else { o.apply_head_clear(h); } r }
            #[inline(always)] fn $sraw_impl(b: &[u8], h: &mut $H, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig) -> Result<$St, SecureError> {
                let (pre, mh, lead, lead_crlf) = prepare_secure_prefix(b, g)?; $( if g.has_response_leniency() { return $len(b, pre, h, hs, None, g, mh); } )? if lead >= pre.len() { return map_secure_err(Error::Incomplete, b.len(), mh, $St::Partial); }
                let (mut packed, sec_mask) = $df(&pre[lead..], h, hs); if (packed & crate::simd::FUSED_ERR_BIT) == 0 {
                    let init = hs.as_init_mut();
                    if lead > 0 { apply_lead_shift(h, init, &mut packed, lead, lead_crlf); }
                    define_msg_pipeline!(@finish_secure_fused $($len)?, b, pre, h, init, packed, sec_mask, mh, g)
                } else { map_secure_err(crate::simd::unpack_fused_err(packed), b.len(), mh, $St::Partial) } }
            #[inline(never)] fn $sraw(b: &[u8], h: &mut $H, hs: &mut crate::simd::InitBuf<'_, Header>, g: &SecureConfig) -> Result<$St, SecureError> { $sraw_impl(b, h, hs, g) }
            #[inline(never)] fn $sraw_def<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<$St, SecureError> {
                let g = &const { SecureConfig::new().with_max_headers(N) };
                #[cfg(target_arch = "x86_64")] { let prev = o.count.min(o.headers.len()); define_msg_pipeline!(@short_fast_sec_core $($len)?, b, &mut crate::simd::InitBuf::from_slice(&mut o.headers), g,
                        |cnt, st, a, bp, ver| { define_msg_pipeline!(@apply_short_fields $($len)?, o, a, bp, ver, cnt); clear_tail_if(&mut o.headers, cnt, prev); return Ok(st); },
                        |res, hd, w| { if matches!(res, Ok($St::Complete(_))) { o.apply_head_clear(hd); clear_tail_if(&mut o.headers, hd.count, prev); } else { o.count = w.max(prev); $rc(o); } return res; }); }
                let mut h = <$H>::default(); let r = $sraw_impl(b, &mut h, &mut crate::simd::InitBuf::from_slice(&mut o.headers), g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r
            }
            #[doc = "Parses and security-validates an HTTP/1.x message head into inline storage `o`."] #[inline] pub fn $sec<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SecureConfig) -> Result<$St, SecureError> { define_msg_pipeline!(@short_fast_secure_inline $($len)?, b, o, g, $H, $St, $rc); let mut h = <$H>::default(); let r = $sraw(b, &mut h, &mut crate::simd::InitBuf::from_slice(&mut o.headers), g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            #[doc = "Parses and security-validates an HTTP/1.x message head into `h` and `hs`."] #[inline(never)] pub fn $swh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SecureConfig) -> Result<$St, SecureError> { let mut u = crate::simd::InitBuf::from_slice(hs); define_msg_pipeline!(@short_fast_secure_raw $($len)?, b, h, u, g, $St, $rh); let r = $sraw(b, h, &mut u, g); if !matches!(r, Ok($St::Complete(_))) { $rh(h); } r }
            #[doc = "Parses and security-validates an HTTP/1.x message head into `h` and uninitialized `hs`."] #[inline] pub fn $swu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<($St, &'h [Header]), SecureError> {
                let mut u = crate::simd::InitBuf::new(hs);
                let st = (|| { define_msg_pipeline!(@short_fast_secure_raw $($len)?, b, h, u, g, $St, $rh); let r = $sraw(b, h, &mut u, g); if !matches!(r, Ok($St::Complete(_))) { $rh(h); u.clear(); } r })()?;
                if !matches!(st, $St::Complete(_)) { u.clear(); }
                Ok((st, u.into_init())) }
            #[doc = "Parses and security-validates an HTTP/1.x message head using default `SecureConfig` settings."] #[inline(always)] pub fn $sdef<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<$St, SecureError> { #[cfg(target_arch = "x86_64")] { let g = &const { SecureConfig::new().with_max_headers(N) }; define_msg_pipeline!(@native_secure_inline $($len)?, b, o, g); } $sraw_def(b, o) }
            #[inline(never)] fn $srwh_in(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
                let res = (|| {
                    let (pre, mh) = if c.offset == 0 { let (p, m, _, _) = prepare_secure_prefix(b, g)?; (p, m) } else { let m = g.max_head.min(crate::simd::MAX_TOTAL); (&b[..if b.len() > m { (m + 1).min(crate::simd::MAX_TOTAL) } else { b.len() }], m) }; $( if g.has_response_leniency() { return $len(b, pre, h, &mut crate::simd::InitBuf::from_slice(hs), Some(c), g, mh); } )?
                    match run_capped_resume(pre, h, c, $rh, |x, o, k| $scr::<true>(x, o, hs, k)) { Ok((n, flags, sec_mask)) => { let (crlf, init) = ((flags & CUR_NON_CRLF) == 0, &hs[..h.count]);
                            let (us_idx, sec_ok, km) = (if (flags & CUR_US) == 0 { init.len() } else { 0 }, (flags & (CUR_US | CUR_LONG_NAME)) == 0 && init.len() <= 64, if (flags & (CUR_KNOWN_METHOD | CUR_PATH_OK)) == (CUR_KNOWN_METHOD | CUR_PATH_OK) { HeadMeta::METHOD_GET } else { HeadMeta::METHOD_UNKNOWN });
                            let packed = crate::simd::pack_fused(n, us_idx, (flags & CUR_PATH_OK) != 0, HeadMeta::new(km, crlf, 0)) | if sec_ok { crate::simd::FUSED_SEC_MASK_BIT } else { 0 };
                            define_msg_pipeline!(@finish_secure_fused $($len)?, b, pre, h, init, packed, sec_mask, mh, g) }
                        Err(e) => map_secure_err(e, b.len(), mh, $St::Partial), } })(); if res.is_err() { $rh(h); *c = ParseCursor::default(); } res }
            #[doc = "Incrementally parses and security-validates an HTTP/1.x message head into `h` and `hs` without rescanning completed lines."] pub fn $srwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> { $srwh_in(b, h, hs, c, g) }
            #[doc = "Incrementally parses and security-validates an HTTP/1.x message head into inline storage `o` without rescanning completed lines."] #[inline] pub fn $sres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
                if c.is_fresh() {
                    if b.len() > 80 {
                        if ends_with_head_term(b) {
                            let mut h = <$H>::default();
                            match $sraw(b, &mut h, &mut crate::simd::InitBuf::from_slice(&mut o.headers), g) {
                                Ok($St::Complete(v)) => { o.apply_head_clear(h); return Ok($St::Complete(v)); }
                                Err(e) => { $rc(o); return Err(e); }
                                Ok($St::Partial) => {}
                            }
                        }
                    } else {
                        define_msg_pipeline!(@short_fast_secure_resume $($len)?, b, o, c, g, $St);
                    }
                }
                let mut h = o.head(); let r = $srwh_in(b, &mut h, &mut o.headers, c, g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            #[doc = "Incrementally parses and security-validates an HTTP/1.x message head using default `SecureConfig`."] #[inline] pub fn $sdres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<$St, SecureError> { $sres(b, o, c, &const { SecureConfig::new().with_max_headers(N) }) }
        }; }
define_msg_pipeline! { RequestHead, RequestN, SecureStatus, reset_request_head, reset_request, dispatch_parse, crate::simd::dispatch_parse_fused, scalar_parse_request_resume, parse_req_cfg_inner, parse_request, parse_request_with_headers, parse_request_with_uninit_headers, parse_request_resume, parse_request_resume_with_headers, parse_request_with_config, parse_request_with_headers_config, parse_request_with_uninit_headers_config, parse_request_resume_with_config, parse_request_resume_with_headers_config, secure_req_raw_impl, secure_req_raw, secure_req_raw_def, parse_request_secure, parse_request_secure_with_headers, parse_request_secure_with_uninit_headers, parse_request_secure_default, parse_request_secure_resume, parse_request_secure_resume_with_headers, secure_req_resume_inner, parse_request_secure_default_resume }
define_msg_pipeline! { ResponseHead, ResponseN, SecureResponseStatus, reset_response_head, reset_response, dispatch_parse_response, crate::simd::dispatch_parse_response_fused, scalar_parse_response_resume, parse_resp_cfg_inner, parse_response, parse_response_with_headers, parse_response_with_uninit_headers, parse_response_resume, parse_response_resume_with_headers, parse_response_with_config, parse_response_with_headers_config, parse_response_with_uninit_headers_config, parse_response_resume_with_config, parse_response_resume_with_headers_config, secure_resp_raw_impl, secure_resp_raw, secure_resp_raw_def, parse_response_secure, parse_response_secure_with_headers, parse_response_secure_with_uninit_headers, parse_response_secure_default, parse_response_secure_resume, parse_response_secure_resume_with_headers, secure_resp_resume_inner, parse_response_secure_default_resume, try_lenient_resp }
pub use marbhttp_header_secure::{validate_preparsed_response_headers, validate_response_headers};
