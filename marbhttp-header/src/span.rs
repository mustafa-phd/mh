//! marbhttp-header span API: strict-level syntax validation with offset headers.
//!
//! # Normal span request & response parsing
//! ```
//! use marbhttp_header::span::{parse_request, parse_response, Request, Response};
//! let (req_raw, mut req) = (b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n", Request::default());
//! assert_eq!(parse_request(req_raw, &mut req), Ok(req_raw.len()));
//! assert_eq!((req.method_slice(req_raw), req.path_slice(req_raw)), (b"GET".as_slice(), b"/health".as_slice()));
//! let (resp_raw, mut resp) = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Response::default());
//! assert_eq!(parse_response(resp_raw, &mut resp), Ok(resp_raw.len() - 2));
//! assert_eq!((resp.code, resp.reason_slice(resp_raw)), (200, b"OK".as_slice()));
//! ```
//! # Opt-in leniency with `SpanConfig`
//! ```
//! use marbhttp_header::span::{parse_response_with_config, Response, SpanConfig};
//! let (raw, mut resp) = (b"HTTP/1.1 200 OK\r\nServer : upstream\r\n\r\n", Response::default());
//! let cfg = SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true);
//! assert_eq!(parse_response_with_config(raw, &mut resp, &cfg), Ok(raw.len()));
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
//! assert_eq!(parse_request_resume(&raw[..14], &mut req, &mut cur), Err(Error::Incomplete));
//! assert_eq!(parse_request_resume(raw, &mut req, &mut cur), Ok(raw.len()));
//! let (mut sreq, mut scur) = (Request::default(), ParseCursor::default());
//! assert_eq!(parse_request_secure_default_resume(&raw[..14], &mut sreq, &mut scur), Ok(SecureStatus::Partial));
//! assert!(matches!(parse_request_secure_default_resume(raw, &mut sreq, &mut scur), Ok(SecureStatus::Complete(_))));
//! ```

use crate::def_items;
def_items! {
    use crate::{def_err_enum, ensure};
    use core::{fmt, mem::MaybeUninit};
    pub use marbhttp_header_secure::{Header, Span};
    pub(crate) const MAX_HEADERS: usize = 48;
    macro_rules! def_msg_types {
        ($H:ident, $C:ident, $Alias:ident, $reset:ident, $reset_h:ident, ($($f:ident : $ty:ty = $def:expr),*), ($($sl:ident : $sf:ident),*)) => {
            /// Parsed HTTP/1.x start-line metadata and header count without inline header storage.
            #[repr(C)] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct $H { pub count: usize, $(pub $f: $ty,)* }
            impl $H { $(/// Returns the corresponding byte slice from `b`.
            #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })* }
            /// Parsed HTTP/1.x message head with inline storage for up to `N` header spans.
            #[repr(C)] #[derive(Clone, Debug, PartialEq, Eq)] pub struct $C<const N: usize> { pub count: usize, $(pub $f: $ty,)* pub headers: [Header; N] }
            /// Convenience alias with the default inline header capacity (`48`).
            pub type $Alias = $C<MAX_HEADERS>;
            impl<const N: usize> Default for $C<N> { fn default() -> Self { Self { count: 0, $($f: $def,)* headers: [Header::default(); N] } } }
            impl<const N: usize> $C<N> {
                /// Returns the active parsed header spans (`&self.headers[..self.count]`).
                pub fn headers_slice(&self) -> &[Header] { &self.headers[..self.count] }
                /// Iterates over `(name, value)` byte slices for all parsed headers.
                #[inline] pub fn headers_iter<'a>(&'a self, buf: &'a [u8]) -> HeadersIter<'a> { HeadersIter { headers: self.headers[..self.count].iter(), buf } }
                /// Finds the first header value matching `name` (ASCII case-insensitive).
                #[inline] pub fn get_header<'a>(&self, buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> { get_header_in(&self.headers[..self.count], buf, name) }
                /// Returns `(name, value)` byte slices for active header `i`, panicking if `i >= self.count`.
                pub fn header_slice<'a>(&self, buf: &'a [u8], i: usize) -> (&'a [u8], &'a [u8]) { let h = self.headers[..self.count][i]; (h.name.as_slice(buf), h.value.as_slice(buf)) }
                /// Checked variant of [`Self::header_slice`] returning `None` if `i >= self.count` or spans are out of bounds.
                pub fn header_slice_checked<'a>(&self, buf: &'a [u8], i: usize) -> Option<(&'a [u8], &'a [u8])> { let h = self.headers.get(..self.count)?.get(i)?; Some((h.name.get(buf)?, h.value.get(buf)?)) }
                #[inline(always)] pub(crate) fn head(&self) -> $H { $H { count: self.count, $($f: self.$f,)* } }
                #[inline(always)] pub(crate) fn apply_head(&mut self, h: $H) { self.count = h.count; $(self.$f = h.$f;)* }
                #[inline(always)] pub(crate) fn apply_head_clear(&mut self, h: $H) { let old = self.count; self.apply_head(h); if h.count < old { self.headers[h.count..old].fill(Header::default()); } }
                $(/// Returns the corresponding byte slice from `b`.
                #[inline] pub fn $sl<'a>(&self, b: &'a [u8]) -> &'a [u8] { self.$sf.as_slice(b) })*
            }
            #[inline(always)] pub(crate) fn $reset_h(out: &mut $H) { *out = $H::default(); }
            pub(crate) fn $reset<const N: usize>(out: &mut $C<N>) { out.apply_head_clear($H::default()); }
        };
    }
    def_msg_types!(RequestHead, RequestN, Request, reset_request, reset_request_head, (method: Span = Span::default(), path: Span = Span::default(), version: u8 = 0), (method_slice: method, path_slice: path));
    def_msg_types!(ResponseHead, ResponseN, Response, reset_response, reset_response_head, (reason: Span = Span::default(), code: u16 = 0, version: u8 = 0), (reason_slice: reason));
    /// Double-ended iterator over `(name, value)` byte slices of parsed headers.
    #[derive(Clone, Debug)] pub struct HeadersIter<'a> { headers: core::slice::Iter<'a, Header>, buf: &'a [u8] }
    impl<'a> Iterator for HeadersIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> { self.headers.next().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf))) }
        #[inline] fn size_hint(&self) -> (usize, Option<usize>) { self.headers.size_hint() }
    }
    impl DoubleEndedIterator for HeadersIter<'_> { #[inline] fn next_back(&mut self) -> Option<Self::Item> { self.headers.next_back().map(|h| (h.name.as_slice(self.buf), h.value.as_slice(self.buf))) } }
    impl ExactSizeIterator for HeadersIter<'_> { #[inline] fn len(&self) -> usize { self.headers.len() } }
    impl core::iter::FusedIterator for HeadersIter<'_> {}
    def_err_enum!(
        /// Syntax error returned by the span HTTP/1.x parser APIs.
        pub enum Error { Incomplete => "incomplete HTTP message", Invalid => "invalid HTTP syntax", TooManyHeaders => "too many HTTP headers" }
    );
    /// Opaque resumable parser cursor for incremental HTTP/1.x head parsing.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ParseCursor { pub(crate) offset: u32, pub(crate) count: u32, pub(crate) scan: u32, pub(crate) aux: u32, pub(crate) phase: u8 }
    impl ParseCursor {
        /// Creates a fresh cursor at the start of an HTTP message.
        #[inline(always)] pub const fn new() -> Self { Self { offset: 0, count: 0, scan: 0, aux: 0, phase: 0 } }
        /// Resets this cursor back to its initial state.
        #[inline(always)] pub fn reset(&mut self) { *self = Self::new(); }
        /// Returns `true` if no partial parse progress is stored in this cursor.
        #[inline(always)] pub const fn is_fresh(&self) -> bool { self.offset == 0 && self.count == 0 && self.scan == 0 && self.aux == 0 && self.phase == 0 }
    }
    #[inline(always)] fn cur(offset: usize, count: usize, scan: usize, aux: usize, phase: u8) -> ParseCursor { ParseCursor { offset: offset as u32, count: count as u32, scan: scan as u32, aux: aux as u32, phase } }
    #[inline(always)] pub(crate) fn headers_as_uninit_mut(headers: &mut [Header]) -> &mut [MaybeUninit<Header>] {
        // SAFETY: `Header` is `Copy` and `MaybeUninit<Header>` has identical layout; callers only write valid `Header`s.
        unsafe { core::slice::from_raw_parts_mut(headers.as_mut_ptr().cast(), headers.len()) }
    }
    #[inline] fn get_header_in<'a>(headers: &[Header], buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> { headers.iter().find(|h| h.name.len as usize == name.len() && crate::lazy::name_eq_ci_unchecked(h.name.as_slice(buf), name)).map(|h| h.value.as_slice(buf)) }
    pub(crate) use crate::simd::{dispatch_parse, dispatch_parse_headers, dispatch_parse_response};
    #[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))] pub(crate) use crate::simd::{has_avx2, has_sse42};
    #[cfg(all(test, target_arch = "x86_64"))] pub(crate) use crate::simd::has_avx512;
    pub(crate) use marbhttp_header_secure::FramingState;
    pub use marbhttp_header_secure::{ConnectionSignals, ParseError, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus};
    #[inline(always)] fn capped_head(b: &[u8]) -> &[u8] { &b[..b.len().min(crate::simd::MAX_TOTAL)] }
    #[inline(always)] fn cap_inc(e: Error, over: bool) -> Error { if e == Error::Incomplete && over { Error::Invalid } else { e } }
    #[inline(always)] fn parse_capped<T>(b: &[u8], o: &mut T, f: impl FnOnce(&[u8], &mut T) -> Result<usize, Error>, r: fn(&mut T)) -> Result<usize, Error> { f(capped_head(b), o).map_err(|e| { r(o); cap_inc(e, b.len() > crate::simd::MAX_TOTAL) }) }
    #[inline(always)] fn parse_uninit_headers<T>(h: &mut [MaybeUninit<Header>], f: impl FnOnce(&mut [MaybeUninit<Header>]) -> Result<(T, usize), Error>) -> Result<(T, &[Header]), Error> {
        let cap = h.len();
        // SAFETY: `f` initializes the first `n <= cap` elements of `h`.
        f(h).map(|(v, n)| { assert!(n <= cap); (v, unsafe { core::slice::from_raw_parts(h.as_ptr().cast::<Header>(), n) }) })
    }
    fn run_capped_resume<T>(b: &[u8], h: &mut T, c: &mut ParseCursor, r: fn(&mut T), f: impl FnOnce(&[u8], &mut T, &mut ParseCursor) -> Result<usize, Error>) -> Result<usize, Error> {
        match f(capped_head(b), h, c) { Ok(n) => { *c = ParseCursor::default(); Ok(n) } Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete), Err(e) => { r(h); *c = ParseCursor::default(); Err(cap_inc(e, true)) } }
    }
    #[inline(always)] fn parse_headers_raw(b: &[u8], h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { unsafe { dispatch_parse_headers(capped_head(b), h) }.map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL)) }
    /// Parses a standalone HTTP/1.x header or trailer block into `o`, returning `(consumed, count)`.
    #[inline] pub fn parse_headers(b: &[u8], o: &mut [Header]) -> Result<(usize, usize), Error> { parse_headers_raw(b, headers_as_uninit_mut(o)) }
    /// Parses a standalone HTTP/1.x header block into uninitialized storage `o`.
    #[inline] pub fn parse_headers_uninit<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(o, |h| parse_headers_raw(b, h)) }
    /// Incrementally parses a standalone HTTP/1.x header block across fragmented reads.
    pub fn parse_headers_resume(b: &[u8], o: &mut [Header], c: &mut ParseCursor) -> Result<(usize, usize), Error> {
        let head = capped_head(b);
        if c.is_fresh() && head.len() >= 32 {
            match unsafe { dispatch_parse_headers(head, headers_as_uninit_mut(o)) } { Ok(r) => { *c = ParseCursor::default(); return Ok(r); } Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => {} Err(e) => { *c = ParseCursor::default(); return Err(cap_inc(e, true)); } }
        }
        match crate::simd::swar_parse_headers_resume(head, c.offset as usize, o, c, c.count as usize) { Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => Err(Error::Incomplete), r => { *c = ParseCursor::default(); r.map_err(|e| cap_inc(e, true)) } }
    }
    macro_rules! define_span_config {
        ($($f:ident / $s:ident),*; $e:ident / $es:ident) => {
            /// Opt-in leniency flags for the span HTTP/1.x parser APIs.
            #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SpanConfig { $(pub $f: bool,)* pub $e: bool }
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
                #[inline(always)] const fn from_secure_response(c: &SecureConfig) -> Self { Self::new().with_allow_spaces_after_header_name_in_responses(c.allow_spaces_after_response_header_name).with_allow_multiple_spaces_in_response_status_delimiters(c.allow_multiple_spaces_in_response_status).with_allow_relaxed_header_values(c.allow_relaxed_response_header_values) }
            }
            impl From<&crate::ParserConfig> for SpanConfig { #[inline] fn from(c: &crate::ParserConfig) -> Self { Self { $($f: c.$f,)* $e: false } } }
        };
    }
    define_span_config!(allow_spaces_after_header_name_in_responses / with_allow_spaces_after_header_name_in_responses, allow_obsolete_multiline_headers_in_responses / with_allow_obsolete_multiline_headers_in_responses, allow_multiple_spaces_in_request_line_delimiters / with_allow_multiple_spaces_in_request_line_delimiters, allow_multiple_spaces_in_response_status_delimiters / with_allow_multiple_spaces_in_response_status_delimiters, allow_space_before_first_header_name / with_allow_space_before_first_header_name, ignore_invalid_headers_in_responses / with_ignore_invalid_headers_in_responses, ignore_invalid_headers_in_requests / with_ignore_invalid_headers_in_requests; allow_relaxed_header_values / with_allow_relaxed_header_values);
    #[inline(always)] fn is_val_byte(b: u8, relaxed: bool) -> bool { if relaxed { b != 0 && b != b'\r' && b != b'\n' } else { b == b'\t' || (b >= 0x20 && b != 0x7f) } }
    #[inline(always)] fn consume_eol_scalar(buf: &[u8], pos: usize) -> Result<usize, Error> { match buf.get(pos) { None => Err(Error::Incomplete), Some(b'\r') => match buf.get(pos + 1) { None => Err(Error::Incomplete), Some(b'\n') => Ok(pos + 2), Some(_) => Err(Error::Invalid) }, Some(b'\n') => Ok(pos + 1), Some(_) => Err(Error::Invalid) } }
}

/// Cold-path syntax diagnostics reporting the exact error kind and byte offset.
pub mod diagnostic {
    use super::{cur, is_val_byte, Error, Header, ParseCursor, Span, SpanConfig};
    use crate::{def_items, ensure};
    use core::{fmt, mem::MaybeUninit};
    def_items! {
        macro_rules! def_syntax_errors {
            ($($v:ident => ($m:literal, $c:ident)),* $(,)?) => {
                #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SyntaxErrorKind { $($v,)* }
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
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SyntaxDiagnostic { pub kind: SyntaxErrorKind, pub offset: usize }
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
            let (v, vp) = version(b, p)?;
            Ok((sp[0], sp[1], v, expect_eol(b, vp, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?))
        }
        pub(crate) fn scalar_resp_line(b: &[u8], multi: bool, rel: bool, diag_cr: bool) -> Result<(u8, u16, Span, usize), DiagOutcome> {
            let (v, mut p) = version(b, leading_empty(b)?)?;
            ensure!(*b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ', err(SyntaxErrorKind::Version, p));
            p = skip_sp(b, p + 1, multi);
            let mut code = 0u16;
            for i in 0..3 { let &c = b.get(p + i).ok_or(DiagOutcome::Incomplete)?; ensure!(c.is_ascii_digit(), err(SyntaxErrorKind::Status, p + i)); code = code * 10 + (c - b'0') as u16; }
            p += 3;
            let bcr = if diag_cr { SyntaxErrorKind::NewLine } else { SyntaxErrorKind::Reason };
            if *b.get(p).ok_or(DiagOutcome::Incomplete)? == b' ' {
                p = skip_sp(b, p + 1, multi); let (re, nx) = scan_until(b, p, SyntaxErrorKind::Reason, bcr, |c| is_val_byte(c, rel))?;
                Ok((v, code, Span { off: p as u32, len: (re - p) as u32 }, nx))
            } else { Ok((v, code, Span { off: p as u32, len: 0 }, expect_eol(b, p, SyntaxErrorKind::Status, bcr)?)) }
        }
        pub(crate) fn scalar_headers<'b, S: HeaderSink<'b>>(b: &'b [u8], (mut pos, mut cnt): (usize, usize), sink: &mut S, cfg: &SpanConfig, is_resp: bool, mut cursor: Option<&mut ParseCursor>) -> Result<(usize, usize), DiagOutcome> {
            let (tot, cap) = (b.len(), sink.cap());
            let (skip_ows, trim_r) = (|mut q: usize| { while q < tot && matches!(b[q], b' ' | b'\t') { q += 1; } q }, |s: usize, mut e: usize| { while e > s && matches!(b[e - 1], b' ' | b'\t') { e -= 1; } e });
            if cnt == 0 && cfg.allow_space_before_first_header_name {
                pos = skip_ows(pos);
                if matches!(*b.get(pos).ok_or(DiagOutcome::Incomplete)?, b'\r' | b'\n') { return Ok((expect_eol(b, pos, SyntaxErrorKind::NewLine, SyntaxErrorKind::NewLine)?, 0)); }
            }
            if !cfg.has_header_body_leniency(is_resp) && cursor.is_none() && cnt == 0 {
                if let Some(d) = sink.span_dst() {
                    let (se, n) = unsafe { super::dispatch_parse_headers(&b[pos..], d) }.map_err(|e| match e { Error::Incomplete => DiagOutcome::Incomplete, Error::TooManyHeaders => err(SyntaxErrorKind::TooManyHeaders, pos), Error::Invalid => err(SyntaxErrorKind::HeaderName, pos) })?;
                    if pos > 0 { for h in unsafe { core::slice::from_raw_parts_mut(d.as_mut_ptr().cast::<Header>(), n) } { h.name.off += pos as u32; h.value.off += pos as u32; } }
                    return Ok((pos + se, n));
                }
            }
            let (sp_a, fold, ign, rel) = (is_resp && cfg.allow_spaces_after_header_name_in_responses, is_resp && cfg.allow_obsolete_multiline_headers_in_responses, if is_resp { cfg.ignore_invalid_headers_in_responses } else { cfg.ignore_invalid_headers_in_requests }, cfg.allow_relaxed_header_values);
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
                #[cold] #[inline(never)] pub fn $base(b: &[u8]) -> Option<SyntaxDiagnostic> { $cap(b, super::MAX_HEADERS) }
                #[cold] #[inline(never)] pub fn $cap(b: &[u8], c: usize) -> Option<SyntaxDiagnostic> { diagnose_head(b, c, &SpanConfig::new(), $r) }
                #[cold] #[inline(never)] pub fn $cfg(b: &[u8], c: usize, g: &SpanConfig) -> Option<SyntaxDiagnostic> { diagnose_head(b, c, g, $r) }
            )* };
        }
        def_diag_api!(diagnose_request, diagnose_request_with_cap, diagnose_request_with_config, false; diagnose_response, diagnose_response_with_cap, diagnose_response_with_config, true);
    }
}

def_items! {
    #[cold] #[inline(never)]
    fn parse_head_cfg_core(b: &[u8], dst: &mut [MaybeUninit<Header>], mut c: Option<&mut ParseCursor>, cfg: &SpanConfig, is_resp: bool, line: impl FnOnce(&[u8]) -> Result<usize, Error>) -> Result<(usize, usize), Error> {
        let head = capped_head(b);
        let r = (|| {
            let (p, cnt) = match c.as_deref() { None => (line(head)?, 0), Some(k) if k.is_fresh() => (line(head)?, 0), Some(k) if k.phase == 1 && (k.count as usize) <= dst.len() && (k.offset as usize) <= head.len() => (k.offset as usize, k.count as usize), Some(_) => return Err(Error::Invalid) };
            diagnostic::scalar_headers(head, (p, cnt), &mut diagnostic::SpanSink(dst), cfg, is_resp, c.as_deref_mut()).map_err(diagnostic::DiagOutcome::into_err)
        })();
        if !matches!(r, Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL) { if let Some(k) = c { *k = ParseCursor::default(); } }
        r.map_err(|e| cap_inc(e, b.len() > crate::simd::MAX_TOTAL))
    }
    #[cold] #[inline(never)]
    fn parse_msg_cfg<H: Copy + Default>(b: &[u8], head: &mut H, hs: &mut [MaybeUninit<Header>], mut c: Option<&mut ParseCursor>, (cfg, is_resp): (&SpanConfig, bool), set_c: fn(&mut H, usize), line: impl FnOnce(&[u8], &mut H) -> Result<usize, Error>) -> Result<usize, Error> {
        let (mut h, is_res) = (if c.as_deref().is_none_or(|k| k.is_fresh()) { H::default() } else { *head }, c.is_some());
        match parse_head_cfg_core(b, hs, c.as_deref_mut(), cfg, is_resp, |x| line(x, &mut h)) {
            Ok((end, cnt)) => { set_c(&mut h, cnt); *head = h; Ok(end) }
            Err(Error::Incomplete) if is_res => { if let Some(k) = c { set_c(&mut h, k.count as usize); } *head = h; Err(Error::Incomplete) }
            Err(e) => { *head = H::default(); Err(e) }
        }
    }
    #[inline]
    fn parse_resp_cfg_inner(b: &[u8], head: &mut ResponseHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
        if c.as_deref().is_none_or(ParseCursor::is_fresh) {
            let cap = capped_head(b);
            // SAFETY: `dispatch_parse_response` writes at most `hs.len()` spans into `hs`.
            match unsafe { dispatch_parse_response(cap, head, hs) } {
                Ok(n) => {
                    if cfg.allow_multiple_spaces_in_response_status_delimiters {
                        while head.reason.len > 0 && cap[head.reason.off as usize] == b' ' { head.reason.off += 1; head.reason.len -= 1; }
                    }
                    if let Some(k) = c { *k = ParseCursor::default(); }
                    return Ok(n);
                }
                Err(Error::Incomplete) if c.is_none() || b.len() > crate::simd::MAX_TOTAL => { reset_response_head(head); if let Some(k) = c { *k = ParseCursor::default(); } return Err(cap_inc(Error::Incomplete, b.len() > crate::simd::MAX_TOTAL)); }
                Err(Error::TooManyHeaders) if !cfg.ignores_invalid_headers(true) => { reset_response_head(head); if let Some(k) = c { *k = ParseCursor::default(); } return Err(Error::TooManyHeaders); }
                Err(_) => { reset_response_head(head); }
            }
        }
        parse_msg_cfg(b, head, hs, c, (cfg, true), |h, n| h.count = n, |x, h| { let (v, co, r, p) = diagnostic::scalar_resp_line(x, cfg.allow_multiple_spaces_in_response_status_delimiters, cfg.allow_relaxed_header_values, true).map_err(diagnostic::DiagOutcome::into_err)?; (h.version, h.code, h.reason) = (v, co, r); Ok(p) })
    }
    #[inline]
    fn parse_req_cfg_inner(b: &[u8], head: &mut RequestHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SpanConfig) -> Result<usize, Error> {
        if c.as_deref().is_none_or(ParseCursor::is_fresh) {
            let cap = capped_head(b);
            // SAFETY: `dispatch_parse` writes at most `hs.len()` spans into `hs`.
            match unsafe { dispatch_parse(cap, head, hs) } {
                Ok(n) => { if let Some(k) = c { *k = ParseCursor::default(); } return Ok(n); }
                Err(Error::Incomplete) if c.is_none() || b.len() > crate::simd::MAX_TOTAL => { reset_request_head(head); if let Some(k) = c { *k = ParseCursor::default(); } return Err(cap_inc(Error::Incomplete, b.len() > crate::simd::MAX_TOTAL)); }
                Err(Error::TooManyHeaders) if !cfg.ignores_invalid_headers(false) => { reset_request_head(head); if let Some(k) = c { *k = ParseCursor::default(); } return Err(Error::TooManyHeaders); }
                Err(_) => { reset_request_head(head); }
            }
        }
        parse_msg_cfg(b, head, hs, c, (cfg, false), |h, n| h.count = n, |x, h| { let (m, pa, v, p) = diagnostic::scalar_req_line(x, cfg.allow_multiple_spaces_in_request_line_delimiters, false).map_err(diagnostic::DiagOutcome::into_err)?; (h.method, h.path, h.version) = (m, pa, v); Ok(p) })
    }
    #[inline]
    fn parse_headers_cfg_raw(b: &[u8], hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, g: &SpanConfig) -> Result<(usize, usize), Error> {
        let is_resp = g.has_resp_hdr_flags();
        if c.as_deref().is_none_or(ParseCursor::is_fresh) {
            // SAFETY: `dispatch_parse_headers` writes at most `hs.len()` spans into `hs`.
            match unsafe { dispatch_parse_headers(capped_head(b), hs) } {
                Ok(r) => { if let Some(k) = c { *k = ParseCursor::default(); } return Ok(r); }
                Err(Error::Incomplete) if c.is_none() || b.len() > crate::simd::MAX_TOTAL => { if let Some(k) = c { *k = ParseCursor::default(); } return Err(cap_inc(Error::Incomplete, b.len() > crate::simd::MAX_TOTAL)); }
                Err(Error::TooManyHeaders) if !g.ignores_invalid_headers(is_resp) => { if let Some(k) = c { *k = ParseCursor::default(); } return Err(Error::TooManyHeaders); }
                Err(_) => {}
            }
        }
        parse_head_cfg_core(b, hs, c, g, is_resp, |_| Ok(0))
    }
    /// Parses a standalone HTTP/1.x header block with opt-in `SpanConfig` leniency.
    #[inline] pub fn parse_headers_with_config(b: &[u8], o: &mut [Header], g: &SpanConfig) -> Result<(usize, usize), Error> { parse_headers_cfg_raw(b, headers_as_uninit_mut(o), None, g) }
    /// Parses a standalone HTTP/1.x header block into uninitialized storage with `SpanConfig` leniency.
    #[inline] pub fn parse_headers_uninit_with_config<'h>(b: &[u8], o: &'h mut [MaybeUninit<Header>], g: &SpanConfig) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(o, |h| parse_headers_cfg_raw(b, h, None, g)) }
    /// Incrementally parses a standalone HTTP/1.x header block with `SpanConfig` leniency.
    pub fn parse_headers_resume_with_config(b: &[u8], o: &mut [Header], c: &mut ParseCursor, g: &SpanConfig) -> Result<(usize, usize), Error> { parse_headers_cfg_raw(b, headers_as_uninit_mut(o), Some(c), g) }
    macro_rules! cfg_scalar_fb { ($($i:item)*) => { $(#[cfg(any(test, not(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2"))))))] $i)* }; }
    cfg_scalar_fb! {
        mod scalar_fallback {
            use super::*;
            macro_rules! def_scalar_pair {
                ($p:ident, $f:ident, $a:ident, $H:ty, $r:ident, $l:ident, ($x:ident, $y:ident, $z:ident, $pos:ident) => |$o:ident| $s:block) => {
                    #[cold] #[inline(never)] pub(crate) unsafe fn $p(b: &[u8], o: &mut $H, h: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { unsafe { $a::<false>(b, o, h, None) } }
                    #[cold] #[inline(never)] pub(crate) unsafe fn $f(b: &[u8], o: &mut $H, h: &mut [MaybeUninit<Header>], acc: &mut FramingState) -> Result<usize, Error> { unsafe { $a::<true>(b, o, h, Some(acc)) } }
                    #[inline(always)] unsafe fn $a<const F: bool>(b: &[u8], out: &mut $H, h: &mut [MaybeUninit<Header>], acc: Option<&mut FramingState>) -> Result<usize, Error> {
                        let r = (|| { let ($x, $y, $z, $pos) = $l(b, 0)?; let $o = &mut *out; let v = $s; let (e, c) = crate::simd::swar_parse_headers_into_const::<F>(b, $pos, v, h, acc)?; $o.count = c; Ok(e) })();
                        if r.is_err() { $r(out); } r
                    }
                };
            }
            def_scalar_pair!(scalar_parse_request, scalar_parse_request_fused, scalar_parse_request_accum, RequestHead, reset_request_head, parse_request_line, (m, p, v, pos) => |o| { (o.method, o.path, o.version) = (m, p, v); v });
            def_scalar_pair!(scalar_parse_response, scalar_parse_response_fused, scalar_parse_response_accum, ResponseHead, reset_response_head, parse_response_line, (v, c, r, pos) => |o| { (o.version, o.code, o.reason) = (v, c, r); v });
        }
        pub(crate) use scalar_fallback::{scalar_parse_request, scalar_parse_request_fused, scalar_parse_response, scalar_parse_response_fused};
    }
    #[inline(always)] fn finish_resume_headers(b: &[u8], p: usize, hs: &mut [Header], c: &mut ParseCursor, cnt: usize, oc: &mut usize, fresh: bool) -> Result<usize, Error> {
        if fresh { *oc = 0; *c = cur(p, 0, 0, 0, 0); }
        match crate::simd::swar_parse_headers_resume(b, p, hs, c, cnt) { Ok((e, n)) => { *oc = n; Ok(e) } Err(Error::Incomplete) => { *oc = c.count as usize; Err(Error::Incomplete) } Err(e) => Err(e) }
    }
    fn skip_leading_empty_lines_resume(b: &[u8], c: &mut ParseCursor) -> Result<usize, Error> {
        let sc = c.scan as usize; ensure!(c.count == 0 && c.offset == 0 && c.aux == 0 && sc != 0 && sc <= b.len() && b[sc - 1] == b'\n', Error::Invalid); skip_crlf_loop(b, sc, Some(c))
    }
    fn request_line_method_from(b: &[u8], ms: usize, sc: usize, c: &mut ParseCursor) -> Result<(Span, usize), Error> {
        let tot = b.len();
        if sc == ms {
            if ms >= tot { if ms > 0 { *c = cur(0, 0, ms, 0, 5); } return Err(Error::Incomplete); }
            if let Some((ml, mw)) = match_known_method(b, ms) { return Ok((Span { off: ms as u32, len: ml as u32 }, ms + mw)); }
        }
        let mut e = sc; while e < tot && b[e] != b' ' { ensure!(crate::TOKEN_MAP[b[e] as usize], Error::Invalid); e += 1; }
        if e >= tot { if e > ms { *c = cur(ms, 0, e, 0, 6); } else if ms > 0 { *c = cur(0, 0, ms, 0, 5); } return Err(Error::Incomplete); }
        ensure!(e != ms, Error::Invalid); Ok((Span { off: ms as u32, len: (e - ms) as u32 }, e + 1))
    }
    pub(crate) fn scalar_parse_request_resume(b: &[u8], o: &mut RequestHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        ensure!(c.count as usize <= hs.len() && c.phase != 4 && c.phase <= 6, Error::Invalid);
        if matches!(c.phase, 3 | 5 | 6) || c.offset == 0 {
            if c.phase != 3 {
                let (ms, ps) = match c.phase {
                    5 => { let m = skip_leading_empty_lines_resume(b, c)?; request_line_method_from(b, m, m, c)? }
                    6 => { let (tot, ms, sc) = (b.len(), c.offset as usize, c.scan as usize); ensure!(c.count == 0 && c.aux == 0 && ms < tot && sc > ms && sc <= tot && (ms == 0 || b[ms - 1] == b'\n') && crate::TOKEN_MAP[b[ms] as usize] && crate::TOKEN_MAP[b[sc - 1] as usize], Error::Invalid); request_line_method_from(b, ms, sc, c)? }
                    _ => { ensure!(c.is_fresh(), Error::Invalid); reset_request_head(o); let m = skip_crlf_loop(b, 0, Some(c))?; request_line_method_from(b, m, m, c)? }
                };
                *c = cur(ps, 0, ps, ms.off as usize, 3);
            }
            let (total, pstart, moff, scan) = (b.len(), c.offset as usize, c.aux as usize, c.scan as usize);
            ensure!(c.count == 0 && pstart > moff && pstart <= total && scan >= pstart && scan <= total, Error::Invalid);
            let pos = match path_scan(b, scan) { PathScan::Space(p) if p > pstart => p, PathScan::Eof => { c.scan = total as u32; return Err(Error::Incomplete); } _ => return Err(Error::Invalid) };
            c.scan = pos as u32; let (ver, end) = version_and_crlf(b, pos + 1)?;
            (o.method, o.path, o.version) = (Span { off: c.aux, len: c.offset - c.aux - 1 }, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver);
            return finish_resume_headers(b, end, hs, c, 0, &mut o.count, true);
        }
        finish_resume_headers(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, false)
    }
    pub(crate) fn scalar_parse_response_resume(b: &[u8], o: &mut ResponseHead, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
        ensure!(c.count as usize <= hs.len() && c.phase != 3 && c.phase <= 5, Error::Invalid);
        if matches!(c.phase, 4 | 5) || c.offset == 0 {
            let (v, co, r, pos) = if c.phase == 4 { response_line_reason_resume(b, c)? } else {
                let st = if c.phase == 5 { skip_leading_empty_lines_resume(b, c)? } else { ensure!(c.is_fresh(), Error::Invalid); reset_response_head(o); skip_crlf_loop(b, 0, Some(c))? };
                if st > 0 { *c = cur(0, 0, st, 0, 5); }
                match response_line_prefix_after_empty_lines(b, st)? {
                    ResponseLinePrefix::Done(v, co, r, p) => (v, co, r, p),
                    ResponseLinePrefix::Reason(v, co, rs) => { *c = cur(rs, 0, rs, ((v as usize) << 16) | co as usize, 4); response_line_reason_resume(b, c)? }
                }
            };
            (o.version, o.code, o.reason) = (v, co, r); return finish_resume_headers(b, pos, hs, c, 0, &mut o.count, true);
        }
        finish_resume_headers(b, c.offset as usize, hs, c, c.count as usize, &mut o.count, false)
    }
    fn response_line_reason_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<(u8, u16, Span, usize), Error> {
        let (total, rs, scan, ver, code) = (buf.len(), cursor.offset as usize, cursor.scan as usize, (cursor.aux >> 16) as u8, (cursor.aux & 0xFFFF) as u16);
        ensure!(cursor.count == 0 && (cursor.aux >> 17) == 0 && code <= 999 && rs >= 13 && rs <= total && scan >= rs && scan <= total && buf[rs - 1] == b' ', Error::Invalid);
        let (reason, next) = scan_reason_line(buf, rs, scan, Some(cursor))?; Ok((ver, code, reason, next))
    }
    pub(crate) fn count_leading_empty_lines(buf: &[u8], limit: usize) -> usize {
        let (mut pos, mut n) = (0usize, 0usize);
        while pos < buf.len() && n <= limit { match buf[pos] { b'\r' if buf.get(pos + 1) == Some(&b'\n') => { n += 1; pos += 2; } b'\n' => { n += 1; pos += 1; } _ => break } }
        n
    }
    #[inline(always)] fn match_known_method_from_w4(buf: &[u8], pos: usize, w4: u32) -> Option<(usize, usize)> {
        const PUT_SP: u32 = u32::from_le_bytes(*b"PUT "); const POST4: u32 = u32::from_le_bytes(*b"POST");
        const HEAD4: u32 = u32::from_le_bytes(*b"HEAD"); const DELE4: u32 = u32::from_le_bytes(*b"DELE");
        const PATC4: u32 = u32::from_le_bytes(*b"PATC"); const TRAC4: u32 = u32::from_le_bytes(*b"TRAC");
        const OPTI4: u32 = u32::from_le_bytes(*b"OPTI"); const CONN4: u32 = u32::from_le_bytes(*b"CONN");
        let rem = buf.len() - pos;
        if rem >= 8 {
            let w8 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
            return match w4 {
                POST4 if (w8 & 0x0000_00FF_FFFF_FFFF) == u64::from_le_bytes(*b"POST \0\0\0") => Some((4, 5)),
                HEAD4 if (w8 & 0x0000_00FF_FFFF_FFFF) == u64::from_le_bytes(*b"HEAD \0\0\0") => Some((4, 5)),
                PUT_SP => Some((3, 4)),
                DELE4 if (w8 & 0x00FF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") => Some((6, 7)),
                PATC4 if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") => Some((5, 6)),
                TRAC4 if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"TRACE \0\0") => Some((5, 6)),
                OPTI4 if w8 == u64::from_le_bytes(*b"OPTIONS ") => Some((7, 8)),
                CONN4 if w8 == u64::from_le_bytes(*b"CONNECT ") => Some((7, 8)),
                _ => None,
            };
        }
        match w4 {
            PUT_SP => Some((3, 4)), POST4 | HEAD4 if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5)),
            PATC4 if rem >= 6 && buf[pos + 4..pos + 6] == *b"H " => Some((5, 6)),
            TRAC4 if rem >= 6 && buf[pos + 4..pos + 6] == *b"E " => Some((5, 6)),
            DELE4 if rem >= 7 && buf[pos + 4..pos + 7] == *b"TE " => Some((6, 7)), _ => None,
        }
    }
    #[inline(always)] pub(crate) fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
        const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
        if buf.len() - pos < 4 { return None; }
        let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
        if w4 == GET_SP { Some((3, 4)) } else { match_known_method_from_w4(buf, pos, w4) }
    }
    #[inline(always)] fn method_token_len_slow(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
        let mut end = pos;
        while end < buf.len() && buf[end] != b' ' { ensure!(crate::TOKEN_MAP[buf[end] as usize], Error::Invalid); end += 1; }
        if end >= buf.len() { return Err(Error::Incomplete); }
        ensure!(end != pos, Error::Invalid);
        Ok((end - pos, end - pos + 1))
    }
    #[inline(always)] pub(crate) fn method_token_len(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
        if pos >= buf.len() { return Err(Error::Incomplete); }
        match_known_method(buf, pos).map_or_else(|| method_token_len_slow(buf, pos), Ok)
    }
    #[inline(always)] fn skip_crlf_loop(b: &[u8], mut p: usize, mut c: Option<&mut ParseCursor>) -> Result<usize, Error> {
        let tot = b.len();
        loop {
            if p >= tot || (b[p] == b'\r' && p + 1 >= tot) {
                if p > 0 { if let Some(k) = c.as_deref_mut() { *k = cur(0, 0, p, 0, 5); } }
                return Err(Error::Incomplete);
            }
            match b[p] { b'\r' if b[p + 1] != b'\n' => return Err(Error::Invalid), b'\r' => p += 2, b'\n' => p += 1, _ => return Ok(p) }
        }
    }
    #[inline(always)] fn skip_leading_empty_lines(b: &[u8], p: usize) -> Result<usize, Error> {
        if p >= b.len() { return Err(Error::Incomplete); }
        let f = unsafe { *b.get_unchecked(p) };
        if f != b'\r' && f != b'\n' { return Ok(p); }
        skip_crlf_loop(b, p, None)
    }
    #[inline(always)] pub(crate) fn parse_request_line(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize), Error> {
        let (method_span, pstart) = request_line_prefix(buf, pos)?;
        let pos = match path_scan(buf, pstart) { PathScan::Space(p) if p > pstart => p, PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) };
        let (ver, next) = version_and_crlf(buf, pos + 1)?;
        Ok((method_span, Span { off: pstart as u32, len: (pos - pstart) as u32 }, ver, next))
    }
    #[inline(always)] pub(crate) fn request_line_prefix(buf: &[u8], pos: usize) -> Result<(Span, usize), Error> {
        const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
        if buf.len().saturating_sub(pos) >= 4 {
            let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
            if w4 == GET_SP { return Ok((Span { off: pos as u32, len: 3 }, pos + 4)); }
            let b0 = w4 as u8;
            if b0 != b'\r' && b0 != b'\n' {
                let (mlen, mws) = match match_known_method_from_w4(buf, pos, w4) { Some(m) => m, None => method_token_len_slow(buf, pos)? };
                return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws));
            }
        }
        let pos = skip_leading_empty_lines(buf, pos)?;
        let (mlen, mws) = method_token_len(buf, pos)?;
        Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws))
    }
    #[inline(always)] pub(crate) fn path_stop_mask(x: u64) -> u64 { ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64)) & 0x8080_8080_8080_8080u64 }
    #[cfg(test)] pub(crate) fn path_valid(span: &[u8]) -> bool {
        let mut i = 0usize;
        while i + 8 <= span.len() { if path_stop_mask(unsafe { core::ptr::read_unaligned(span.as_ptr().add(i) as *const u64) }.to_le()) != 0 { return false; } i += 8; }
        span[i..].iter().all(|b| (33..=126).contains(b))
    }
    #[inline(always)] fn parse_http_version_ge8(buf: &[u8], pos: usize) -> Result<u8, Error> {
        const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
        let v = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
        if (v ^ H10) & !(1u64 << 56) != 0 { return Err(Error::Invalid); }
        Ok(((v >> 56) & 1) as u8)
    }
    #[inline(always)] fn parse_http_version(buf: &[u8], pos: usize) -> Result<u8, Error> {
        if buf.len() - pos < 8 { let avail = &buf[pos..]; return Err(if avail != &b"HTTP/1."[..avail.len()] { Error::Invalid } else { Error::Incomplete }); }
        parse_http_version_ge8(buf, pos)
    }
    #[inline(always)] pub(crate) fn version_and_crlf(buf: &[u8], pos: usize) -> Result<(u8, usize), Error> {
        const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
        if buf.len() - pos >= 10 {
            let ver = parse_http_version_ge8(buf, pos)?;
            let nl = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
            if nl == CRLF { return Ok((ver, pos + 10)); }
            if (nl as u8) == b'\n' { return Ok((ver, pos + 9)); }
            return Err(Error::Invalid);
        }
        Ok((parse_http_version(buf, pos)?, consume_eol_scalar(buf, pos + 8)?))
    }
    pub(crate) enum PathScan { Space(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        while pos + 8 <= total {
            let stop = path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le());
            if stop == 0 { pos += 8; continue; }
            let at = pos + (stop.trailing_zeros() as usize) / 8;
            return if unsafe { *ptr.add(at) } == b' ' { PathScan::Space(at) } else { PathScan::Invalid };
        }
        while pos < total {
            let b = unsafe { *ptr.add(pos) };
            if b == b' ' { return PathScan::Space(pos); }
            if !(33..=126).contains(&b) { return PathScan::Invalid; }
            pos += 1;
        }
        PathScan::Eof
    }
    #[inline(always)] pub(crate) fn parse_status_code_3(b0: u8, b1: u8, b2: u8) -> Option<u16> {
        let (d0, d1, d2) = (b0.wrapping_sub(b'0'), b1.wrapping_sub(b'0'), b2.wrapping_sub(b'0'));
        if (d0 > 9) | (d1 > 9) | (d2 > 9) { None } else { Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16)) }
    }
    pub(crate) enum ResponseLinePrefix { Done(u8, u16, Span, usize), Reason(u8, u16, usize) }
    #[inline(always)] fn try_fast_200_ok(buf: &[u8], pos: usize) -> Option<ResponseLinePrefix> {
        const H11_200_OK_CR: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");
        if buf.len().saturating_sub(pos) >= 17 {
            let p = unsafe { buf.as_ptr().add(pos) };
            if unsafe { core::ptr::read_unaligned(p as *const u128) }.to_le() == H11_200_OK_CR && unsafe { *p.add(16) } == b'\n' {
                return Some(ResponseLinePrefix::Done(1, 200, Span { off: (pos + 13) as u32, len: 2 }, pos + 17));
            }
        }
        None
    }
    #[inline(always)] pub(crate) fn response_line_prefix(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
        if let Some(done) = try_fast_200_ok(buf, pos) { return Ok(done); }
        response_line_prefix_after_empty_lines(buf, skip_leading_empty_lines(buf, pos)?)
    }
    #[inline(always)] fn response_line_prefix_after_empty_lines(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
        if let Some(done) = try_fast_200_ok(buf, pos) { return Ok(done); }
        let total = buf.len();
        let (pos, version, code, b) = if total - pos >= 13 {
            let ver = parse_http_version_ge8(buf, pos)?;
            let p = unsafe { buf.as_ptr().add(pos) };
            if unsafe { *p.add(8) } != b' ' { return Err(Error::Invalid); }
            let code = unsafe { parse_status_code_3(*p.add(9), *p.add(10), *p.add(11)) }.ok_or(Error::Invalid)?;
            (pos + 12, ver, code, unsafe { *p.add(12) })
        } else {
            let (ver, p) = (parse_http_version(buf, pos)?, pos + 8);
            if *buf.get(p).ok_or(Error::Incomplete)? != b' ' { return Err(Error::Invalid); }
            if total - (p + 1) < 3 { return Err(if buf[p + 1..].iter().any(|&b| !b.is_ascii_digit()) { Error::Invalid } else { Error::Incomplete }); }
            let code = parse_status_code_3(buf[p + 1], buf[p + 2], buf[p + 3]).ok_or(Error::Invalid)?;
            (p + 4, ver, code, *buf.get(p + 4).ok_or(Error::Incomplete)?)
        };
        Ok(if b == b' ' { ResponseLinePrefix::Reason(version, code, pos + 1) } else { ResponseLinePrefix::Done(version, code, Span { off: pos as u32, len: 0 }, consume_eol_scalar(buf, pos)?) })
    }
    #[inline(always)] fn scan_reason_line(buf: &[u8], reason_start: usize, scan: usize, cursor: Option<&mut ParseCursor>) -> Result<(Span, usize), Error> {
        let total = buf.len();
        let (eol_pos, is_cr) = match crate::simd::swar_value_scan(buf, scan) {
            crate::simd::SwarValueScan::Eol(e, cr) => (e, cr),
            crate::simd::SwarValueScan::Invalid => return Err(Error::Invalid),
            crate::simd::SwarValueScan::Eof => { if let Some(c) = cursor { c.scan = total as u32; } return Err(Error::Incomplete); }
        };
        let next_pos = if is_cr {
            if eol_pos + 1 >= total { if let Some(c) = cursor { c.scan = eol_pos as u32; } return Err(Error::Incomplete); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); }
            eol_pos + 2
        } else { eol_pos + 1 };
        Ok((Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 }, next_pos))
    }
    #[inline(always)] pub(crate) fn parse_response_line(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize), Error> {
        match response_line_prefix(buf, pos)? { ResponseLinePrefix::Done(v, c, r, next) => Ok((v, c, r, next)), ResponseLinePrefix::Reason(v, c, rs) => { let (reason, next) = scan_reason_line(buf, rs, rs, None)?; Ok((v, c, reason, next)) } }
    }
    #[cold] fn check_leading_crlf(b: &[u8], lim: usize) -> Result<(), SecureError> {
        let mut i = 0; while i < lim && matches!(b[i], b'\r' | b'\n') { ensure!(b[i] != b'\n' && i + 1 < lim && b[i + 1] == b'\n', SecureError::BareLineEnding); i += 2; } Ok(())
    }
    #[inline(always)] fn prepare_secure_prefix<'a>(b: &'a [u8], cfg: &SecureConfig) -> Result<(&'a [u8], usize), SecureError> {
        ensure!(b.is_empty() || !matches!(b[0], b'\r' | b'\n') || count_leading_empty_lines(b, cfg.max_leading_empty_lines) <= cfg.max_leading_empty_lines, SecureError::TooManyLeadingEmptyLines);
        let mh = cfg.max_head.min(crate::simd::MAX_TOTAL); Ok((&b[..if b.len() > mh { (mh + 1).min(crate::simd::MAX_TOTAL) } else { b.len() }], mh))
    }
    #[cold] fn map_secure_err<S>(e: Error, len: usize, mh: usize, partial: S) -> Result<S, SecureError> {
        match e { Error::Incomplete if len > mh => Err(SecureError::TooLarge), Error::Incomplete => Ok(partial), Error::TooManyHeaders => Err(SecureError::TooLarge), Error::Invalid => Err(SecureError::Parse(ParseError::Invalid)) }
    }
    #[inline(always)] fn check_strict_crlf(b: &[u8], headers: &[Header], n: usize, lead_lim: usize, line_eol: usize, framing: Option<&FramingState>) -> Result<(), SecureError> {
        let is_crlf = |i: usize| i + 1 < n && b[i] == b'\r' && b[i + 1] == b'\n';
        if lead_lim > 0 { check_leading_crlf(b, lead_lim)?; }
        ensure!(is_crlf(line_eol) && n >= 2 && is_crlf(n - 2), SecureError::BareLineEnding);
        if let Some(f) = framing { ensure!(f.crlf_ok(), SecureError::BareLineEnding); } else { for h in headers { let mut j = h.value.off as usize + h.value.len as usize; while j < n && matches!(b[j], b' ' | b'\t') { j += 1; } ensure!(is_crlf(j), SecureError::BareLineEnding); } }
        Ok(())
    }
    #[cold] #[inline(never)]
    fn try_lenient_resp(b: &[u8], pre: &[u8], h: &mut ResponseHead, hs: &mut [MaybeUninit<Header>], c: Option<&mut ParseCursor>, cfg: &SecureConfig, mh: usize) -> Result<SecureResponseStatus, SecureError> {
        match parse_resp_cfg_inner(pre, h, hs, c, &SpanConfig::from_secure_response(cfg)) {
            // SAFETY: `parse_resp_cfg_inner` initialized `h.count <= hs.len()` headers.
            Ok(n) => secure_complete_response(b, h, unsafe { core::slice::from_raw_parts(hs.as_ptr().cast(), h.count) }, n, cfg, mh, None),
            Err(e) => map_secure_err(e, b.len(), mh, SecureResponseStatus::Partial),
        }
    }
    macro_rules! def_secure_complete {
        ($fn:ident, $H:ty, $St:ident, $Out:ident, $pre:expr, $lead:expr, $eol:expr, $val_f:expr, $val_p:expr, ($($hf:ident),*), ($($mf:ident),*)) => {
            #[inline(always)] fn $fn(b: &[u8], h: &$H, hs: &[Header], n: usize, cfg: &SecureConfig, mh: usize, fr: Option<&FramingState>) -> Result<$St, SecureError> {
                ensure!($pre(n, h, cfg, mh), SecureError::TooLarge);
                if cfg.strict_crlf { check_strict_crlf(b, hs, n, $lead(b, h, n), $eol(h), fr)?; }
                let m = match fr { Some(f) => $val_f(b, h, cfg, f)?, None => $val_p(b, h, hs, cfg)? };
                Ok($St::Complete($Out { consumed: n, header_count: h.count, $($hf: h.$hf,)* $($mf: m.$mf,)* }))
            }
        };
    }
    def_secure_complete! { secure_complete, RequestHead, SecureStatus, SecureOutcome, |n, _h: &RequestHead, _c: &SecureConfig, mh| n <= mh, |_b: &[u8], h: &RequestHead, _n| h.method.off as usize, |h: &RequestHead| h.method.off as usize + h.method.len as usize + 1 + h.path.len as usize + 9, |b, h: &RequestHead, c: &SecureConfig, f: &FramingState| { marbhttp_header_secure::validate_method(b, h.method, c)?; ensure!(h.count <= c.max_headers, SecureError::TooLarge); f.finish(b, Some(h.method), Some(h.path), h.version, None) }, |b, h: &RequestHead, hs, c| marbhttp_header_secure::validate_preparsed_request_headers(b, hs, c, Some(h.path), h.version, Some(h.method)), (method, path, version), (content_length, is_chunked, host, upgrade, h2c_upgrade, connection) }
    def_secure_complete! { secure_complete_response, ResponseHead, SecureResponseStatus, SecureResponseOutcome, |n, h: &ResponseHead, c: &SecureConfig, mh| n <= mh && h.count <= c.max_headers, |b: &[u8], _h: &ResponseHead, n| if matches!(b[0], b'\r' | b'\n') { n } else { 0 }, |h: &ResponseHead| h.reason.off as usize + h.reason.len as usize, |b, h: &ResponseHead, _c: &SecureConfig, f: &FramingState| f.finish(b, None, None, h.version, Some(h.code)), |b, h: &ResponseHead, hs, c| marbhttp_header_secure::validate_preparsed_response_headers(b, hs, c, h.version, Some(h.code)), (version, code, reason), (content_length, is_chunked, upgrade, h2c_upgrade, connection) }
    macro_rules! define_msg_pipeline {
        ($H:ty, $C:ident, $St:ident, $rh:ident, $rc:ident, $d:path, $df:path, $scr:ident, $cfgin:ident, $fnew:path, $comp:ident,
         $parse:ident, $wh:ident, $wu:ident, $intf:ident, $res:ident, $rwh:ident, $cf:ident, $cfwh:ident, $cfwu:ident, $cr:ident, $crwh:ident,
         $sraw:ident, $sec:ident, $swh:ident, $swu:ident, $sdef:ident, $sres:ident, $srwh:ident, $sdres:ident $(, $len:ident)?) => {
            /// Parses an HTTP/1.x message head into inline storage `o`.
            #[inline] pub fn $parse<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<usize, Error> { let mut h = <$H>::default(); let r = parse_capped(b, &mut h, |x, o2| unsafe { $d(x, o2, headers_as_uninit_mut(&mut o.headers)) }, $rh); o.apply_head_clear(h); r }
            /// Parses an HTTP/1.x message head into `h` and caller-provided header slice `hs`.
            #[inline] pub fn $wh(b: &[u8], h: &mut $H, hs: &mut [Header]) -> Result<usize, Error> { parse_capped(b, h, |x, o| unsafe { $d(x, o, headers_as_uninit_mut(hs)) }, $rh) }
            /// Parses an HTTP/1.x message head into `h` and uninitialized header storage `hs`.
            #[inline] pub fn $wu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>]) -> Result<(usize, &'h [Header]), Error> { parse_uninit_headers(hs, |x| parse_capped(b, h, |bx, o| unsafe { $d(bx, o, x) }, $rh).map(|n| (n, h.count))) }
            #[cfg(test)] #[inline] pub(crate) fn $intf<const N: usize>(b: &[u8], o: &mut $C<N>, a: &mut FramingState) -> Result<usize, Error> { let mut h = <$H>::default(); let r = parse_capped(b, &mut h, |x, o2| unsafe { $df(x, o2, headers_as_uninit_mut(&mut o.headers), a) }, $rh); o.apply_head_clear(h); r }
            /// Incrementally parses an HTTP/1.x message head into `h` and `hs` across fragmented reads.
            pub fn $rwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor) -> Result<usize, Error> {
                let cap = capped_head(b);
                if c.is_fresh() && cap.len() >= 16 { match unsafe { $d(cap, h, headers_as_uninit_mut(hs)) } { Ok(n) => { *c = ParseCursor::default(); return Ok(n); } Err(Error::Incomplete) if b.len() <= crate::simd::MAX_TOTAL => $rh(h), Err(e) => { $rh(h); *c = ParseCursor::default(); return Err(cap_inc(e, true)); } } }
                run_capped_resume(b, h, c, $rh, |x, o, k| $scr(x, o, hs, k))
            }
            /// Incrementally parses an HTTP/1.x message head into inline storage `o`.
            pub fn $res<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<usize, Error> { let mut h = o.head(); let r = $rwh(b, &mut h, &mut o.headers, c); if matches!(r, Ok(_) | Err(Error::Incomplete)) { o.apply_head_clear(h); } else { $rc(o); } r }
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
            #[inline(always)] fn $sraw(b: &[u8], h: &mut $H, hs: &mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<$St, SecureError> {
                let (pre, mh) = prepare_secure_prefix(b, g)?; $( if g.has_response_leniency() { return $len(b, pre, h, hs, None, g, mh); } )?
                let mut f = $fnew(g); match unsafe { $df(pre, h, hs, &mut f) } { Ok(n) => $comp(b, h, &[], n, g, mh, Some(&f)), Err(e) => map_secure_err(e, b.len(), mh, $St::Partial) }
            }
            /// Parses and security-validates an HTTP/1.x message head into inline storage `o`.
            #[inline] pub fn $sec<const N: usize>(b: &[u8], o: &mut $C<N>, g: &SecureConfig) -> Result<$St, SecureError> { let mut h = <$H>::default(); let r = $sraw(b, &mut h, headers_as_uninit_mut(&mut o.headers), g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            /// Parses and security-validates an HTTP/1.x message head into `h` and `hs`.
            #[inline] pub fn $swh(b: &[u8], h: &mut $H, hs: &mut [Header], g: &SecureConfig) -> Result<$St, SecureError> { let r = $sraw(b, h, headers_as_uninit_mut(hs), g); if !matches!(r, Ok($St::Complete(_))) { $rh(h); } r }
            /// Parses and security-validates an HTTP/1.x message head into `h` and uninitialized `hs`.
            #[inline] pub fn $swu<'h>(b: &[u8], h: &mut $H, hs: &'h mut [MaybeUninit<Header>], g: &SecureConfig) -> Result<($St, &'h [Header]), SecureError> {
                let cap = hs.len();
                // SAFETY: `$sraw` initialized `h.count <= cap` spans on `Complete`.
                match $sraw(b, h, hs, g) { Ok($St::Complete(o)) => { assert!(h.count <= cap); Ok(($St::Complete(o), unsafe { core::slice::from_raw_parts(hs.as_ptr().cast(), h.count) })) } Ok($St::Partial) => { $rh(h); Ok(($St::Partial, &[])) } Err(e) => { $rh(h); Err(e) } }
            }
            /// Parses and security-validates an HTTP/1.x message head using default `SecureConfig` settings.
            #[inline] pub fn $sdef<const N: usize>(b: &[u8], o: &mut $C<N>) -> Result<$St, SecureError> { $sec(b, o, &SecureConfig { max_headers: N, ..Default::default() }) }
            /// Incrementally parses and security-validates an HTTP/1.x message head into `h` and `hs`.
            pub fn $srwh(b: &[u8], h: &mut $H, hs: &mut [Header], c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> {
                let res = (|| {
                    let (pre, mh) = prepare_secure_prefix(b, g)?; $( if g.has_response_leniency() { return $len(b, pre, h, headers_as_uninit_mut(hs), Some(c), g, mh); } )?
                    if c.is_fresh() && pre.len() >= 16 {
                        let mut f = $fnew(g);
                        match parse_capped(pre, h, |x, o| unsafe { $df(x, o, headers_as_uninit_mut(hs), &mut f) }, $rh) { Ok(n) => { *c = ParseCursor::default(); return $comp(b, h, &[], n, g, mh, Some(&f)); } Err(Error::Incomplete) if b.len() <= mh => {} Err(e) => return map_secure_err(e, b.len(), mh, $St::Partial) }
                    }
                    match run_capped_resume(pre, h, c, $rh, |x, o, k| $scr(x, o, hs, k)) { Ok(n) => $comp(b, h, &hs[..h.count], n, g, mh, None), Err(e) => map_secure_err(e, b.len(), mh, $St::Partial) }
                })();
                if res.is_err() { $rh(h); *c = ParseCursor::default(); } res
            }
            /// Incrementally parses and security-validates an HTTP/1.x message head into inline storage `o`.
            pub fn $sres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor, g: &SecureConfig) -> Result<$St, SecureError> { let mut h = o.head(); let r = $srwh(b, &mut h, &mut o.headers, c, g); if r.is_err() { $rc(o); } else { o.apply_head_clear(h); } r }
            /// Incrementally parses and security-validates an HTTP/1.x message head using default `SecureConfig`.
            pub fn $sdres<const N: usize>(b: &[u8], o: &mut $C<N>, c: &mut ParseCursor) -> Result<$St, SecureError> { $sres(b, o, c, &SecureConfig { max_headers: N, ..Default::default() }) }
        };
    }
    define_msg_pipeline! { RequestHead, RequestN, SecureStatus, reset_request_head, reset_request, dispatch_parse, crate::simd::dispatch_parse_fused, scalar_parse_request_resume, parse_req_cfg_inner, FramingState::new, secure_complete, parse_request, parse_request_with_headers, parse_request_with_uninit_headers, parse_request_internal_fused, parse_request_resume, parse_request_resume_with_headers, parse_request_with_config, parse_request_with_headers_config, parse_request_with_uninit_headers_config, parse_request_resume_with_config, parse_request_resume_with_headers_config, secure_req_raw, parse_request_secure, parse_request_secure_with_headers, parse_request_secure_with_uninit_headers, parse_request_secure_default, parse_request_secure_resume, parse_request_secure_resume_with_headers, parse_request_secure_default_resume }
    define_msg_pipeline! { ResponseHead, ResponseN, SecureResponseStatus, reset_response_head, reset_response, dispatch_parse_response, crate::simd::dispatch_parse_response_fused, scalar_parse_response_resume, parse_resp_cfg_inner, FramingState::new_response, secure_complete_response, parse_response, parse_response_with_headers, parse_response_with_uninit_headers, parse_response_internal_fused, parse_response_resume, parse_response_resume_with_headers, parse_response_with_config, parse_response_with_headers_config, parse_response_with_uninit_headers_config, parse_response_resume_with_config, parse_response_resume_with_headers_config, secure_resp_raw, parse_response_secure, parse_response_secure_with_headers, parse_response_secure_with_uninit_headers, parse_response_secure_default, parse_response_secure_resume, parse_response_secure_resume_with_headers, parse_response_secure_default_resume, try_lenient_resp }
    macro_rules! def_val_resp { ($($n:ident => $t:path),* $(,)?) => { $(/// Validates parsed response headers against `SecureConfig` framing rules.
    pub fn $n(b: &[u8], h: &[Header], c: usize, g: &SecureConfig, v: u8, s: Option<u16>) -> Result<SecureMetadata, SecureError> { $t(b, h.get(..c).ok_or(SecureError::Parse(ParseError::Invalid))?, g, v, s) })* }; }
    def_val_resp! { validate_response_headers => marbhttp_header_secure::validate_response_headers, validate_preparsed_response_headers => marbhttp_header_secure::validate_preparsed_response_headers }
}

#[cfg(test)]
mod tests {
    use super::diagnostic::{
        diagnose_request as d_req, diagnose_request_with_cap as d_req_c, diagnose_request_with_config as d_req_cfg, diagnose_response as d_resp, diagnose_response_with_cap as d_resp_c,
        diagnose_response_with_config as d_resp_cfg, SyntaxDiagnostic as Diag, SyntaxErrorKind as Kind,
    };
    use super::*;
    use marbhttp_header_secure::{validate_preparsed_request_headers as sv_req, validate_preparsed_response_headers as sv_resp, ParseError as PErr, SecureError as SE, SecureMetadata};
    crate::def_items! {
        macro_rules! call_t { ($b:expr, $o:expr, $f:expr $(, $fs:expr)?) => {{ let mut h = $o.head(); let r = unsafe { ($f)($b, &mut h, headers_as_uninit_mut(&mut $o.headers) $(, $fs)?) }; $o.apply_head(h); r }}; }
        macro_rules! for_tiers {
            ($buf:expr, sse: $s:expr, avx2: $a2:expr $(, avx2s: $a2s:expr)?, a512: $a5:expr $(, neon: $n:expr)?) => {{
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] { if has_sse42() { $s; } if has_avx2() { $a2; } }
                $( #[cfg(target_arch = "x86_64")] if has_avx2() { $a2s; } )?
                #[cfg(target_arch = "x86_64")] if has_avx512() { $a5; }
                $( #[cfg(target_arch = "aarch64")] { $n; } )? let _ = $buf;
            }};
        }
        macro_rules! cf {
            ($buf:expr, $cfg:expr, $C:ty, $nw:path, $sc:ident, $dp:ident, $fn:expr, sse: $s:path, avx2: $a2:path, avx2s: $a2s:path, a5s: $a5s:path, a5: $a5:path, neon: $n:path) => {{
                let (mut so, mut sf) = (<$C>::default(), $nw($cfg)); let sfin = $fn(call_t!($buf, so, $sc, &mut sf), &so, sf);
                let chk = |r, o: $C, f: FramingState| { assert_eq!($fn(r, &o, f), sfin); assert_eq!(o, so); };
                let (mut d, mut df) = (<$C>::default(), $nw($cfg)); chk($dp($buf, &mut d, &mut df), d, df);
                macro_rules! r { ($f:expr) => {{ let (mut o, mut fs) = (<$C>::default(), $nw($cfg)); chk(call_t!($buf, o, $f, &mut fs), o, fs); }}; }
                for_tiers!($buf, sse: r!($s), avx2: r!($a2), avx2s: r!($a2s), a512: r!(if (32..64).contains(&$buf.len()) { $a5s } else { $a5 }), neon: r!($n));
            }};
        }
        fn req(b: &[u8]) -> Result<usize, Error> { parse_request(b, &mut Request::default()) }
        fn resp(b: &[u8]) -> Result<usize, Error> { parse_response(b, &mut Response::default()) }
        fn sec(b: &[u8]) -> Result<SecureStatus, SE> { sec_c(b, &SecureConfig::default()) }
        fn sec_c(b: &[u8], c: &SecureConfig) -> Result<SecureStatus, SE> { parse_request_secure(b, &mut Request::default(), c) }
        fn sresp_c(b: &[u8], c: &SecureConfig) -> Result<SecureResponseStatus, SE> { parse_response_secure(b, &mut Response::default(), c) }
        fn sec_err(b: &[u8]) -> SE { sec(b).unwrap_err() }
        fn sec_ok(b: &[u8]) -> bool { matches!(sec(b), Ok(SecureStatus::Complete(_))) }
        fn sec_c_ok(b: &[u8], c: &SecureConfig) -> bool { matches!(sec_c(b, c), Ok(SecureStatus::Complete(_))) }
        fn g(h: &str) -> Vec<u8> { format!("GET / HTTP/1.1\r\nHost: a\r\n{h}\r\n").into_bytes() }
        fn r2(h: &str) -> Vec<u8> { format!("HTTP/1.1 200 OK\r\n{h}\r\n").into_bytes() }
        fn lcg(st: &mut u64) -> u64 { *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *st >> 33 }
        fn req_hdrs(pre: &[u8], n: usize, tail: &[u8]) -> Vec<u8> { let mut b = pre.to_vec(); for i in 0..n { b.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } b.extend_from_slice(tail); b }
        fn pad(pre: &[u8], n: usize, fill: u8, suf: &[u8]) -> Vec<u8> { let mut b = Vec::with_capacity(pre.len() + n + suf.len()); b.extend_from_slice(pre); b.resize(b.len() + n, fill); b.extend_from_slice(suf); b }
        fn trickle<T, E>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> { (0..=buf.len()).find_map(|i| f(&buf[..i])).unwrap() }
        fn tr_err<T>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Result<T, Error>) -> Result<T, Error> { trickle(buf, |s| match f(s) { Err(Error::Incomplete) => None, r => Some(r) }) }
        fn tr_rng<T, E>(buf: &[u8], rng: &mut u64, step: usize, mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> { let mut p = 0; while p < buf.len() { p = (p + 1 + (lcg(rng) as usize % step)).min(buf.len()); if let Some(r) = f(&buf[..p]) { return r; } } panic!("tr_rng") }
        fn sc_req(b: &[u8], o: &mut Request) -> Result<usize, Error> { call_t!(b, o, scalar_parse_request) }
        fn all_req_tiers(buf: &[u8], _raw: bool) -> (Result<usize, Error>, Request) {
            let mut s = Request::default(); let sr = sc_req(buf, &mut s);
            let chk = |r, o: Request| { assert_eq!(r, sr); if sr.is_ok() { assert_eq!(o, s); } else { assert_eq!(o.count, 0); } };
            let mut d = Request::default(); chk(parse_request(buf, &mut d), d);
            macro_rules! r { ($f:expr) => {{ let mut o = Request::default(); chk(call_t!(buf, o, $f), o); }}; }
            for_tiers!(buf, sse: r!(crate::simd::parse_request_sse42), avx2: r!(crate::simd::parse_request_avx2), avx2s: r!(crate::simd::parse_request_avx2_small), a512: r!(if (32..64).contains(&buf.len()) { crate::simd::parse_request_tight_small } else { crate::simd::parse_request_tight }), neon: r!(crate::simd::parse_request_neon));
            (sr, s)
        }
        fn all_resp_tiers(buf: &[u8]) -> (Result<usize, Error>, Response) {
            let mut s = Response::default(); let sr = call_t!(buf, s, scalar_parse_response);
            let chk = |r, o: Response| { assert_eq!(r, sr); if sr.is_ok() { assert_eq!(o, s); } };
            let mut d = Response::default(); chk(parse_response(buf, &mut d), d);
            macro_rules! r { ($f:expr) => {{ let mut o = Response::default(); chk(call_t!(buf, o, $f), o); }}; }
            for_tiers!(buf, sse: r!(crate::simd::parse_response_sse42), avx2: r!(crate::simd::parse_response_avx2), avx2s: r!(crate::simd::parse_response_avx2_small), a512: r!(if (32..64).contains(&buf.len()) { crate::simd::parse_response_tight_small } else { crate::simd::parse_response_tight }), neon: r!(crate::simd::parse_response_neon));
            (sr, s)
        }
        fn all_fused_tiers(buf: &[u8], cfg: &SecureConfig, is_req: bool) {
            if is_req { cf!(buf, cfg, Request, FramingState::new, scalar_parse_request_fused, parse_request_internal_fused, |r: Result<usize, Error>, o: &Request, f: FramingState| r.map(|n| (n, f.crlf_ok(), f.finish(buf, Some(o.method), Some(o.path), o.version, None))), sse: crate::simd::parse_request_sse42_fused, avx2: crate::simd::parse_request_avx2_fused, avx2s: crate::simd::parse_request_avx2_small_fused, a5s: crate::simd::parse_request_tight_small_fused, a5: crate::simd::parse_request_tight_fused, neon: crate::simd::parse_request_neon_fused); }
            else { cf!(buf, cfg, Response, FramingState::new_response, scalar_parse_response_fused, parse_response_internal_fused, |r: Result<usize, Error>, o: &Response, f: FramingState| r.map(|n| (n, f.crlf_ok(), f.finish(buf, None, None, o.version, Some(o.code)))), sse: crate::simd::parse_response_sse42_fused, avx2: crate::simd::parse_response_avx2_fused, avx2s: crate::simd::parse_response_avx2_small_fused, a5s: crate::simd::parse_response_tight_small_fused, a5: crate::simd::parse_response_tight_fused, neon: crate::simd::parse_response_neon_fused); }
        }
        fn all_hdr_tiers(buf: &[u8], cap: usize) -> (Result<(usize, usize), Error>, Vec<Header>) {
            let mut sh = vec![Header::default(); cap]; let sr = crate::simd::swar_parse_headers_into_const::<false>(buf, 0, 0, headers_as_uninit_mut(&mut sh), None);
            let chk = |r: Result<(usize, usize), Error>, h: &[Header]| { assert_eq!(r, sr); if let Ok((_, c)) = r { assert_eq!(&h[..c], &sh[..c]); } };
            let mut dh = vec![Header::default(); cap]; chk(parse_headers(buf, &mut dh), &dh);
            for_tiers!(buf, sse: { let mut h = vec![Header::default(); cap]; chk(unsafe { crate::simd::parse_headers_sse42(buf, &mut h) }, &h); }, avx2: { let mut h = vec![Header::default(); cap]; chk(unsafe { crate::simd::parse_headers_avx2(buf, &mut h) }, &h); }, a512: { let mut h = vec![Header::default(); cap]; chk(unsafe { crate::simd::parse_headers_avx512(buf, &mut h) }, &h); }, neon: { let mut h = vec![Header::default(); cap]; chk(unsafe { crate::simd::parse_headers_neon(buf, headers_as_uninit_mut(&mut h)) }, &h); });
            (sr, sh)
        }
        fn fused_eq_pre(buf: &[u8], cfg: &SecureConfig, is_req: bool) -> Result<SecureMetadata, SE> {
            let (f, e) = if is_req {
                let f = sec_c(buf, cfg).map(|s| match s { SecureStatus::Complete(o) => SecureMetadata { content_length: o.content_length, is_chunked: o.is_chunked, host: o.host, upgrade: o.upgrade, h2c_upgrade: o.h2c_upgrade, connection: o.connection }, SecureStatus::Partial => panic!("partial") });
                let mut n = Request::default(); parse_request(buf, &mut n).unwrap(); (f, sv_req(buf, n.headers_slice(), cfg, Some(n.path), n.version, Some(n.method)))
            } else {
                let f = sresp_c(buf, cfg).map(|s| match s { SecureResponseStatus::Complete(o) => SecureMetadata { content_length: o.content_length, is_chunked: o.is_chunked, host: None, upgrade: o.upgrade, h2c_upgrade: o.h2c_upgrade, connection: o.connection }, SecureResponseStatus::Partial => panic!("partial") });
                let mut n = Response::default(); parse_response(buf, &mut n).unwrap(); (f, sv_resp(buf, n.headers_slice(), cfg, n.version, Some(n.code)))
            };
            assert_eq!(f, e); e
        }
        const RESP_VALID: &str = "HTTP/1.1 200 OK\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello|HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n|HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\n|HTTP/1.1 204 No Content\r\nX-Req-Id: abc\r\n\r\n|HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n|HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n|HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n|HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n|HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n|\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc|HTTP/1.1 200 OK\r\nHost: a.example\r\nHost: b.example\r\nContent-Length: 1\r\n\r\nx|\r\nHTTP/1.1 200 Very Long Reason Phrase That Spans Multiple SWAR Words For Testing\r\nX-One:   spaced   \r\nContent-Length: 3\r\n\r\nabc";
        const RESP_ERR: &[(&str, SE)] = &[
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", SE::DuplicateContentLength), ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SE::DuplicateTransferEncoding),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SE::ContentLengthAndTransferEncoding), ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", SE::MalformedTransferEncoding),
            ("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", SE::MalformedTransferEncoding), ("HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", SE::UnexpectedBody),
            ("HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody), ("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", SE::UnexpectedBody),
            ("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
            ("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody), ("HTTP/1.1 200 OK\r\nX_Custom: 1\r\n\r\n", SE::UnderscoreInHeaderName),
            ("HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n", SE::ConnectionListsFramingHeader), ("HTTP/1.1 200 OK\r\nContent-Length: 12abc\r\n\r\n", SE::MalformedContentLength),
        ];

        #[test] fn path_version_methods_and_syntax_checklist() {
            let ok_p = |s: &[u8]| s.iter().all(|&b| (33..=126).contains(&b));
            for b in 0..=255u8 { assert_eq!((path_valid(&[b; 8]), path_valid(&[b; 9])), (ok_p(&[b; 8]), ok_p(&[b; 9]))); }
            for p in 0..16 { for bad in [0u8, 9, 31, 32, 127, 128, 200, 255] { let mut s = [b'a'; 16]; s[p] = bad; assert_eq!(path_valid(&s), ok_p(&s)); } }
            let mut st = 0xabcdefu64; for _ in 0..2000 { let s: Vec<u8> = (0..(lcg(&mut st) % 41)).map(|_| (lcg(&mut st) % 256) as u8).collect(); assert_eq!(path_valid(&s), ok_p(&s)); }
            for (s, w) in [("GET / HTXX", Error::Invalid), ("GET / HTTP/1.", Error::Incomplete), ("GET / H", Error::Incomplete), ("GET / X", Error::Invalid), ("GET / HTTP/2", Error::Invalid), ("GET / ", Error::Incomplete)] { assert_eq!(version_and_crlf(s.as_bytes(), 6).unwrap_err(), w); }
            for m in "DELEXY|CONNXXX|OPTIxxx|TRACx|PATCx|POSTAL|DELETEX|GETX".split('|') { let b = format!("{m} / HTTP/1.1\r\nHost: a\r\n\r\n"); let bb = b.as_bytes(); assert!(req(bb).is_ok() && sc_req(bb, &mut Request::default()).is_ok()); assert_eq!(sec_err(bb), SE::UnknownMethod); }
            for m in "DELE|POST|GET|CONNEC|GET /coo|GET / HTTP/1.1\r\nHost: a.example\r\nBad|GET / HTTP/1.1\r\nHost: a.example\r\nX: v".split('|') { assert_eq!(all_req_tiers(m.as_bytes(), false).0, Err(Error::Incomplete)); }
            for bad in [&b"GET /a\r\nX: HTTP/1.1\r\n\r\n"[..], b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n", b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n", b"GET /a\x7fb HTTP/1.1\r\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nbadline\r\n\r\n", b"GET /\xff HTTP/1.1\r\nHost: a\r\n\r\n", b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nX\x80: v\r\n\r\n", b"GET /caf\xc3", b"GET /a\x00b"] { assert_eq!(all_req_tiers(bad, false).0, Err(Error::Invalid)); }
            for h in ["badline\r\nX: y\r\n", "Content-Length : 5\r\n", "Content-Length;foo: 5\r\n", "Transfer-Encoding(x): chunked\r\n", "Host/x: a\r\n", ": x\r\n", "X: a\x01b\r\n", "X: a\x7fb\r\n", " Fold: v\r\n", "\tFold: v\r\n"] { assert_eq!(all_req_tiers(&g(h), false).0, Err(Error::Invalid)); }
            let (tb, mut o) = (b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n", Request::default()); parse_request(tb, &mut o).unwrap();
            assert_eq!(o.header_slice(tb, 1), (b"X".as_slice(), b"v".as_slice()));
            assert!(req(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n").is_ok() && req(&g("Content-Length: 5\r\nContent-Length: 5\r\n")).is_ok());
        }
        #[test] fn secure_request_rules_hosts_limits_and_precedence() {
            let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello") else { panic!() };
            assert_eq!((o.consumed, o.content_length, o.is_chunked, o.header_count, o.version, o.host.is_some()), (54, Some(5), false, 2, 1, true));
            let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n") else { panic!() };
            assert_eq!((o.is_chunked, o.content_length), (true, None)); assert!(sec_ok(b"GET / HTTP/1.0\r\nX: y\r\n\r\n"));
            for (h, w) in [("Content-Length: 5\r\nContent-Length: 5\r\n", SE::DuplicateContentLength), ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", SE::DuplicateTransferEncoding), ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", SE::ContentLengthAndTransferEncoding), ("Host: b\r\n", SE::DuplicateHost), ("Transfer-Encoding: gzip\r\n", SE::MalformedTransferEncoding), ("Transfer-Encoding: chunked, identity\r\n", SE::MalformedTransferEncoding), ("Transfer-Encoding: gzip, chunked\r\n", SE::MalformedTransferEncoding), ("X_Forwarded_For: 1.2.3.4\r\n", SE::UnderscoreInHeaderName), ("Content_Length: 5\r\n", SE::UnderscoreInHeaderName)] { assert_eq!(sec_err(&g(h)), w); }
            for &(b, w) in &[("GET / HTTP/1.1\r\nX: y\r\n\r\n", SE::MissingHost), ("GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", SE::MalformedTransferEncoding), ("GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n", SE::HostAuthorityMismatch), ("CONNECT a.corp:443 HTTP/1.1\r\nHost: b.com:443\r\n\r\n", SE::HostAuthorityMismatch), ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", SE::HostAuthorityMismatch), ("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SE::MalformedRequestTarget), ("GET * HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET //evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET http:/evil.com HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("CONNECT /path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET http://user@evil.com/ HTTP/1.0\r\n\r\n", SE::MalformedRequestTarget), ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n", SE::UnexpectedBody), ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody), ("GET / HTTP/1.1\nHost: a\n\n", SE::BareLineEnding), ("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", SE::BareLineEnding), ("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", SE::TooManyLeadingEmptyLines)] { assert_eq!(sec_err(b.as_bytes()), w); }
            for v in "+5|5 5|5,5||99999999999999999999999999".split('|') { assert_eq!(sec_err(&g(&format!("Content-Length: {v}\r\n"))), SE::MalformedContentLength); }
            let (def, te) = (SecureConfig::default(), SecureConfig { allow_te_list: true, ..SecureConfig::default() });
            assert!(sec_c_ok(&g("Transfer-Encoding: gzip, chunked\r\n"), &te)); assert_eq!(sec_c(&g("Transfer-Encoding: chunked, chunked\r\n"), &te), Err(SE::MalformedTransferEncoding));
            for h in "evil.com@legit.com|legit.com/a|legit.com:80:8080|legit.com:abc|[::1||.a.com|a..com|a[0].com|a%zz.com|[:::::::]|[::1%eth0]|[1:2:3:4:5:6:7:8:9]|[12345::1]|[:::]|[1::2::3]|[:1]|[:::1]|[1:::2]|[1::2:3:4:5:6:7:8]|[1:2:3:4:5:6:7]".split('|') { assert_eq!(sec_err(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), SE::MalformedHost, "{h}"); }
            for h in "legit.com:|[::1]:8080|example.com:80|example.com.|[::]|[::1]|[1::]|[1::2]|[2001:db8::1]|[1::2:3:4:5:6:7]|[1:2:3:4:5:6:7:8]|[::ffff:192.0.2.1]|[1:2:3:4:5:6:192.0.2.1]|a%20b.example".split('|') { assert!(sec_ok(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), "{h}"); }
            for ok in "GET /path?q=1 HTTP/1.1\r\nHost: a\r\n\r\n|GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n|OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n|CONNECT Example.COM:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".split('|') { assert!(sec_ok(ok.as_bytes())); }
            let (us, lead) = (SecureConfig { strict_no_underscores: false, ..def }, SecureConfig { max_leading_empty_lines: 4, ..def });
            assert!(sec_c_ok(&g("X_Foo: v\r\n"), &us)); for nm in ["H_ost", "_Host", "Host_", "Content_Length"] { assert_eq!(sec_c(&g(&format!("{nm}: v\r\n")), &us), Err(SE::UnderscoreInHeaderName)); }
            assert!(sec_c_ok(b"GET / HTTP/1.1\nHost: a\n\n", &SecureConfig { strict_crlf: false, ..def }) && sec_c_ok(b"\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead));
            assert_eq!(sec_c(b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead), Err(SE::TooManyLeadingEmptyLines));
            assert!(matches!(sec(&pad(b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n", 2_000_000, b'a', b"")), Ok(SecureStatus::Complete(o)) if o.content_length == Some(2_000_000)));
            assert_eq!((sec_err(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 70_000, b'a', b"")), sec(b"GET / HTTP/1.1\r\nHost: a"), sec_c(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 20_000, b'a', b"\r\n\r\n"), &SecureConfig { max_head: 16_384, ..def })), (SE::TooLarge, Ok(SecureStatus::Partial), Err(SE::TooLarge)));
            let (cv, gp, vx, tight) = (SecureConfig { max_value: 128, ..def }, |n, c, s| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\n", n, c, s), |n| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", n, b'v', b"\r\n\r\n"), SecureConfig { max_headers: 1, ..def });
            assert!(matches!(parse_request_secure_default(&gp(256, b'A', b": v\r\n\r\n"), &mut Request::default()), Ok(SecureStatus::Complete(_))));
            assert_eq!((parse_request_secure_default(&gp(257, b'A', b": v\r\n\r\n"), &mut Request::default()), sec_c_ok(&vx(128), &cv), sec_c(&vx(129), &cv)), (Err(SE::TooLarge), true, Err(SE::TooLarge)));
            for (b, c, e) in [(pad(b"GET / HTTP/1.1\r\nHost: bad..host\r\n", 300, b'A', b": v\r\n\r\n"), def, SE::MalformedHost), (pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\nX-B: 1\n\r\n"), cv, SE::BareLineEnding), (pad(b"FOOBAR / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\n\r\n"), cv, SE::UnknownMethod), (b"FOOBAR / HTTP/1.1\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::BareLineEnding), (b"FOOBAR / HTTP/1.1\r\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::UnknownMethod)] {
                let (mut o, mut cur) = (Request::default(), ParseCursor::default()); assert_eq!((sec_c(&b, &c), parse_request_secure_resume(&b, &mut o, &mut cur, &c)), (Err(e), Err(e)));
            }
            let (rc, mut ro, mut rcur) = (b"HTTP/1.1 200 OK\nX-1: 1\r\nX-2: 2\r\n\r\n", Response::default(), ParseCursor::default());
            assert_eq!((sresp_c(rc, &tight), parse_response_secure_resume(rc, &mut ro, &mut rcur, &tight)), (Err(SE::TooLarge), Err(SE::TooLarge)));
        }
        #[test] fn stale_reset_caps_tiers_and_tchar() {
            let (cfg, mut out) = (SecureConfig::default(), Request::default());
            parse_request(&g("X: y\r\n"), &mut out).unwrap();
            assert_eq!((parse_request(&g("Bad\x00: v\r\n"), &mut out), out.count, out.method, out.path, out.version, out.headers[0], out.headers[1]), (Err(Error::Invalid), 0, Span::default(), Span::default(), 0, Header::default(), Header::default()));
            parse_request_secure(&g("X: y\r\n"), &mut out, &cfg).unwrap();
            assert_eq!((parse_request_secure(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg), out.count, out.headers[0]), (Err(SE::TooManyLeadingEmptyLines), 0, Header::default()));
            parse_request(&g("X: y\r\n"), &mut out).unwrap();
            parse_request(b"GET / HTTP/1.1\r\nHost: b\r\n\r\n", &mut out).unwrap();
            assert_eq!((out.count, out.headers[1]), (1, Header::default()));
            let b = b"GET / HTTP/1.1\r\nHost: a.example\r\nX: y\r\n\r\n"; parse_request(b, &mut out).unwrap();
            let mut forged = out.clone(); forged.headers[0].name = Span { off: u32::MAX, len: 10 };
            assert_eq!((out.header_slice_checked(b, 0), out.header_slice_checked(b, 2), forged.header_slice_checked(b, 0)), (Some((b"Host".as_slice(), b"a.example".as_slice())), None, None));
            let rw = |k: usize| req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", k.saturating_sub(1), b"\r\n");
            let (mut r128, b100) = (RequestN::<128>::default(), rw(100));
            assert_eq!((parse_request(&b100, &mut r128).unwrap(), r128.count, r128.header_slice(&b100, 99)), (b100.len(), 100, (b"X98".as_slice(), b"v".as_slice())));
            assert_eq!((parse_request(&rw(129), &mut RequestN::<128>::default()), parse_request(b"GET / HTTP/1.1\r\n\r\n", &mut RequestN::<0>::default()), parse_request(&rw(1), &mut RequestN::<0>::default()), all_req_tiers(&rw(49), true).0, sec_err(&rw(49))), (Err(Error::TooManyHeaders), Ok(18), Err(Error::TooManyHeaders), Err(Error::TooManyHeaders), SE::TooLarge));
            assert!(matches!(parse_request_secure_default(&b100, &mut RequestN::<128>::default()), Ok(SecureStatus::Complete(o)) if o.header_count == 100));
            assert_eq!((parse_request_secure(&b100, &mut RequestN::<128>::default(), &SecureConfig { max_headers: 48, ..cfg }), sec_err(&req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n", 70, b"\r\n"))), (Err(SE::TooLarge), SE::Parse(PErr::Invalid)));
            for first in [b" Fold: v\r\n\r\n".as_slice(), b"\tFold: v\r\n\r\n", b"\x00bad: v\r\n\r\n"] { let b = req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, first); assert_eq!((all_req_tiers(&b, true).0, sec_err(&b)), (Err(Error::Invalid), SE::Parse(PErr::Invalid))); }
            for nlen in [1usize, 7, 8, 9, 15, 16, 17, 20, 63, 64, 65] { for vlen in [0usize, 1, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65] { let _ = all_req_tiers(&[b"GET / HTTP/1.1\r\n".as_slice(), &vec![b'X'; nlen], b": ", &vec![b'v'; vlen], b"\r\n\r\n"].concat(), false); } }
            let base = b"GET /cookies HTTP/1.1\r\nHost: a.example\r\nCookie: name=wookie\r\n\r\n";
            for bad in [0u8, 9, 10, 13, 31, 32, 127, 128] { for i in 0..base.len() { let mut m = base.to_vec(); m[i] = bad; assert_eq!(req(&m), sc_req(&m, &mut Request::default())); } }
            for b in 0..=255u8 { assert_eq!(crate::is_tchar_range(b), crate::TOKEN_MAP[b as usize]); let (r, o) = all_req_tiers(&[b"GET / HTTP/1.1\r\n".as_slice(), &[b], &pad(b": v", 60, b'a', b"\r\n\r\n")].concat(), false); assert_eq!(r.is_ok(), b == b'\n' || crate::is_tchar_range(b)); if b == b'\n' { assert_eq!(o.count, 0); } }
            for c in (0u8..32).filter(|&b| !matches!(b, 9 | 10 | 13)).chain([127]) { let m = [b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t".as_slice(), &[c], b"b\r\n\r\n"].concat(); assert_eq!((all_req_tiers(&m, false).0, parse_request_resume(&m, &mut Request::default(), &mut ParseCursor::default())), (Err(Error::Invalid), Err(Error::Invalid))); }
            assert_eq!((req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", crate::simd::MAX_TOTAL, b'a', b"")), req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n", crate::simd::MAX_TOTAL + 16, b'a', b""))), (Ok(27), Err(Error::Invalid)));
        }
        #[test] fn resume_request_response_headers_and_forged_cursors() {
            let (cfg, mut rng, z) = (SecureConfig::default(), 0xfeed_faceu64, ParseCursor::default());
            for full in [b"GET /a HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n".to_vec(), req_hdrs(b"GET /index HTTP/1.1\r\nHost: example.com\r\n", 38, b"Cookie: a=b\r\n\r\n"), pad(b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\nX-L: ", 1500, b'a', b"\r\n\r\n")] {
                let (mut so, mut sso, mut o, mut c) = (Request::default(), Request::default(), Request::default(), z);
                let (sr, ssr) = (parse_request(&full, &mut so).unwrap(), parse_request_secure(&full, &mut sso, &cfg).unwrap());
                assert_eq!((parse_request_resume(&full, &mut o, &mut c), &o, c), (Ok(sr), &so, z));
                assert_eq!((tr_err(&full, |s| parse_request_resume(s, &mut o, &mut c)), &o, c), (Ok(sr), &so, z));
                assert_eq!((tr_rng(&full, &mut rng, 197, |s| match parse_request_secure_resume(s, &mut o, &mut c, &cfg) { Ok(SecureStatus::Partial) => None, r => Some(r) }), &o, c), (Ok(ssr), &sso, z));
                assert_eq!(trickle(&full, |s| match parse_request_secure_default_resume(s, &mut o, &mut c) { Ok(SecureStatus::Partial) => None, r => Some(r) }), Ok(ssr));
            }
            for &(pre, suf, phase, n, at) in &[(&b"GET /a HTTP/1.1\r\nHost: a\r\nX-Big: "[..], &b"\r\n\r\n"[..], 2u8, 4096usize, 2000usize), (b"GET /a HTTP/1.1\r\nHost: a\r\n", b": v\r\n\r\n", 1, 2048, 1000), (b"GET /", b" HTTP/1.1\r\nHost: a\r\n\r\n", 3, 2048, 1000), (b"", b" /path HTTP/1.1\r\nHost: a\r\n\r\n", 6, 1024, 500)] {
                let (full, mut o, mut c) = (pad(pre, n, b'a', suf), Request::default(), z);
                for i in 1..=full.len() { let r = parse_request_resume(&full[..i], &mut o, &mut c); if i < full.len() { assert_eq!(r, Err(Error::Incomplete)); if i == at { assert!(c.phase == phase && c.scan as usize >= i - 16); } } else { assert_eq!(r, Ok(full.len())); } }
            }
            let (emp, mut eo, mut ec) = ([b"\r\n".repeat(128), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()].concat(), Request::default(), z);
            assert_eq!(tr_err(&emp, |s| parse_request_resume(s, &mut eo, &mut ec)), Ok(emp.len()));
            for b in "\r\n|\n|X-A: 1\r\n\r\n|X-A:  \tval\t  \r\nX-Empty:\r\n\r\nbody|X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef01234\r\n\r\n".split('|') {
                let ((sr, sh), mut rh, mut cur) = (all_hdr_tiers(b.as_bytes(), 16), [Header::default(); 16], z); let (end, cnt) = sr.unwrap();
                assert_eq!((tr_err(b.as_bytes(), |s| parse_headers_resume(s, &mut rh, &mut cur)), &rh[..cnt], cur), (Ok((end, cnt)), &sh[..cnt], z));
            }
            for &b in &[&b"\rX"[..], b" bad: 1\r\n\r\n", b": val\r\n\r\n", b"NoColon\r\n\r\n", b"X-A: a\x00b\r\n\r\n"] {
                let mut c = z; assert_eq!((all_hdr_tiers(b, 8).0, parse_headers_resume(b, &mut [Header::default(); 8], &mut c), c), (Err(Error::Invalid), Err(Error::Invalid), z));
            }
            for s in RESP_VALID.split('|') {
                let (b, mut r1, mut r2, mut o, mut c) = (s.as_bytes(), Response::default(), Response::default(), Response::default(), z);
                let (sn, sst) = (parse_response(b, &mut r1).unwrap(), parse_response_secure(b, &mut r2, &cfg).unwrap());
                assert_eq!((tr_err(b, |x| parse_response_resume(x, &mut o, &mut c)), &o, c), (Ok(sn), &r1, z));
                assert_eq!((trickle(b, |x| match parse_response_secure_default_resume(x, &mut o, &mut c) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), &o, c), (Ok(sst), &r2, z));
            }
            for &(s, e) in RESP_ERR { let (mut o, mut c) = (Response::default(), z); assert_eq!((trickle(s.as_bytes(), |x| match parse_response_secure_resume(x, &mut o, &mut c, &cfg) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), o.count, o.code, c), (Err(e), 0, 0, z)); }
            let len_cfg = SecureConfig::new().with_strict_crlf(false);
            for s in "\nHTTP/1.1 200 OK\r\n\r\n|HTTP/1.1 200 OK\n\r\n|HTTP/1.1 200\n\r\n|HTTP/1.1 200 \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\n\r\n|HTTP/1.1 200 OK\r\nX-A: 1   \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\r\n\n|HTTP/1.1 200 OK\r\n\n|HTTP/1.1 200 OK\nX-A: 1\n\n".split('|') {
                let (mut o, mut c) = (Response::default(), z);
                assert_eq!(parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &cfg), Err(SE::BareLineEnding));
                assert!(matches!(parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &len_cfg), Ok(SecureResponseStatus::Complete(_))));
            }
            for (o, ct, sc, ax, ph) in [(999, 0, 0, 0, 0), (0, 99, 0, 0, 0), (22, 0, 10, 0, 1), (22, 0, 25, 24, 2), (2, 0, 10, 5, 3), (0, 0, 0, 0, 4), (0, 0, 3, 1, 5), (2, 0, 6, 0, 6), (0, 0, 0, 0, 99)] { let mut c = cur(o, ct, sc, ax, ph); assert_eq!((parse_request_resume(b"\r\nGET /path HTTP/1.1\r\nHost: a\r\n\r\n", &mut Request::default(), &mut c), c), (Err(Error::Invalid), z)); }
            let mut hs = [Header::default(); 4];
            for (o, ct, sc, ax, ph) in [(0, 0, 0, 0, 3), (0, 1, 0, 0, 0), (999, 0, 0, 0, 0), (5, 0, 2, 0, 1), (0, 0, 5, 3, 2)] { let mut c = cur(o, ct, sc, ax, ph); assert_eq!((parse_headers_resume(b"X-Header: value\r\n\r\n", &mut hs, &mut c), c), (Err(Error::Invalid), z)); }
            for (o, ct, sc, ax, ph) in [(0, 0, 0, 0, 3), (0, 1, 0, 0, 0), (13, 0, 13, (2 << 16) | 200, 4), (13, 0, 10, (1 << 16) | 200, 4), (17, 49, 0, 0, 0)] { let mut c = cur(o, ct, sc, ax, ph); assert_eq!((parse_response_resume(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n", &mut Response::default(), &mut c), c), (Err(Error::Invalid), z)); }
        }
        #[test] fn byte_pairs_all_tiers_agree() {
            #[cfg(debug_assertions)]
            let (offs, bytes): (&[usize], &[u8]) = (&[0, 1, 7], &[0, 1, 8, 9, 10, 11, 12, 13, 31, 32, b'!', b'/', b'0', b':', b'A', b'Z', b'_', b'a', b'~', 0x7f, 0x80, 0xc2, 0xff]);
            #[cfg(not(debug_assertions))]
            let (offs_arr, bytes_arr) = ([0, 1, 2, 3, 4, 5, 6, 7], core::array::from_fn::<u8, 256, _>(|i| i as u8));
            #[cfg(not(debug_assertions))]
            let (offs, bytes): (&[usize], &[u8]) = (&offs_arr, &bytes_arr);
            for (pre, fill, post) in [(&b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nX-Test: "[..], 24usize, &b"\r\n\r\n"[..]), (b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n", 16, b": v\r\n\r\n"), (b"GET /", 24, b" HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n")] {
                let (tot, mut buf) = (pre.len() + fill + post.len(), [b'a'; 96]); buf[..pre.len()].copy_from_slice(pre); buf[pre.len() + fill..tot].copy_from_slice(post);
                for &off in offs {
                    let p = pre.len() + off;
                    for &x in bytes {
                        buf[p] = x;
                        for &y in bytes {
                            buf[p + 1] = y; let sl = &buf[..tot];
                            let (mut sh, mut shd) = (RequestHead::default(), [Header::default(); 8]);
                            let sr = unsafe { scalar_parse_request(sl, &mut sh, headers_as_uninit_mut(&mut shd)) };
                            let ok = |r, h: RequestHead, hd: &[Header; 8]| r == sr && if sr.is_ok() { h == sh && hd[..h.count] == shd[..sh.count] } else { h.count == 0 };
                            let (mut dh, mut hdrs) = (RequestHead::default(), [Header::default(); 8]);
                            assert!(ok(parse_request_with_headers(sl, &mut dh, &mut hdrs), dh, &hdrs));
                            macro_rules! ct { ($f:expr) => {{ let mut h = RequestHead::default(); assert!(ok(unsafe { ($f)(sl, &mut h, headers_as_uninit_mut(&mut hdrs)) }, h, &hdrs)); }}; }
                            for_tiers!(sl, sse: ct!(crate::simd::parse_request_sse42), avx2: ct!(crate::simd::parse_request_avx2), avx2s: ct!(crate::simd::parse_request_avx2_small), a512: ct!(if (32..64).contains(&sl.len()) { crate::simd::parse_request_tight_small } else { crate::simd::parse_request_tight }));
                        }
                    }
                    (buf[p], buf[p + 1]) = (b'a', b'a');
                }
            }
        }
        #[test] fn response_strict_diff_layout_fused_and_iter_lookup() {
            #[cfg(target_pointer_width = "64")]
            assert_eq!((core::mem::size_of::<Request>(), core::mem::size_of::<Response>(), core::mem::offset_of!(Request, headers), core::mem::offset_of!(Response, headers)), (800, 792, 28, 20));
            assert_eq!((core::mem::size_of::<Result<usize, Error>>(), Error::Incomplete.to_string(), Error::Invalid.to_string(), Error::TooManyHeaders.to_string()), (16, "incomplete HTTP message".into(), "invalid HTTP syntax".into(), "too many HTTP headers".into()));
            let diff = |b: &[u8]| {
                let (sr, so) = all_resp_tiers(b); let mut sh = [crate::EMPTY_HEADER; MAX_HEADERS]; let mut r = crate::Response::new(&mut sh);
                match (sr, r.parse(b)) {
                    (Ok(n), Ok(crate::Status::Complete(rn))) => { assert_eq!((n, Some(so.version), Some(so.code), so.count), (rn, r.version, r.code, r.headers.len())); for (i, h) in r.headers.iter().enumerate().take(so.count) { assert_eq!(so.header_slice(b, i), (h.name.as_bytes(), h.value)); } }
                    (Err(Error::Incomplete), Ok(crate::Status::Partial)) | (Err(Error::Invalid), Err(_)) => {}
                    (a, c) => panic!("diff {a:?} vs {c:?}"),
                }
            };
            for &c in &[&b"HTTP/1.1 200 OK\r\n\r\n"[..], b"HTTP/1.0 404 Not Found\r\nServer: test\r\n\r\n", b"HTTP/1.1 200 \r\nHost: a\r\n\r\n", b"HTTP/1.1 200\r\nHost: a\r\n\r\n", b"HTTP/1.1 200\nHost: a\n\n", b"\r\nHTTP/1.1 301 Moved\r\nLocation: /\r\n\r\n", b"HTTP/1.1 200 OK\twith\ttab\r\nX-Val: a\tb\r\n\r\n", b"HTTP/1.1 200 A very long reason phrase that crosses 32 and 64 byte SIMD block boundaries easily!!\r\nX-Long: 0123456789abcdef0123456789abcdef\r\n\r\n", b"HTTP/2.0 200 OK\r\n\r\n", b"HTTP/1.1 20a OK\r\n\r\n", b"HTTP/1.1 2000 OK\r\n\r\n", b"HTTP/1.1 200 O\x00K\r\n\r\n", b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nX: bad\x01val\r\n\r\n"] { diff(c); for cut in 0..c.len() { diff(&c[..cut]); } }
            let b49 = req_hdrs(b"HTTP/1.1 200 OK\r\n", 49, b"\r\n"); assert_eq!((resp(&b49), parse_response(&b49, &mut ResponseN::<64>::default())), (Err(Error::TooManyHeaders), Ok(b49.len())));
            let cfg = SecureConfig::default();
            for s in RESP_VALID.split('|') { let _ = fused_eq_pre(s.as_bytes(), &cfg, false); }
            for &(s, e) in RESP_ERR { assert_eq!(fused_eq_pre(s.as_bytes(), &cfg, false), Err(e)); }
            for b in [r2("Content-Length: 0\r\n"), pad(b"HTTP/1.1 200 OK\r\nX-Pad: ", 70, b'p', b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"), pad(b"HTTP/1.1 200 OK\r\nX-Long: ", 80, b'b', b"\nContent-Length: 5\r\n\r\n")] { all_fused_tiers(&b, &cfg, false); }
            for us in [false, true] { let c = SecureConfig::new().with_strict_crlf(true).with_strict_no_underscores(us); for b in [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n".to_vec(), g("X_Bad: 1\r\n"), pad(b"POST / HTTP/1.1\r\nHost: a.com\r\nX-Pad: ", 48, b'b', b"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"), pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Pad: ", 48, b'a', b"\nX-Next: ok\r\n\r\n")] { all_fused_tiers(&b, &c, true); } }
            let (rb, mut r) = (b"GET /test HTTP/1.1\r\nHost: a.example\r\nX-Dup: first\r\nContent-Type: text/plain\r\nx-dup: second\r\n\r\n", Request::default()); parse_request(rb, &mut r).unwrap();
            let lcrlf = SecureConfig::new().with_strict_crlf(false);
            for b in "GET / HTTP/1.1\nHost: a.com\r\n\r\n|GET / HTTP/1.0\n\r\n|GET / HTTP/1.1\r\nHost: a.com\nX: 1\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\n\n|GET / HTTP/1.0\r\n\n".split('|') {
                assert_eq!(fused_eq_pre(b.as_bytes(), &cfg, true), Err(SE::BareLineEnding));
                assert!(fused_eq_pre(b.as_bytes(), &lcrlf, true).is_ok());
            }
            for b in "HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\r\n\n".split('|') {
                let (bb, mut o) = (b.as_bytes(), Response::default());
                parse_response(bb, &mut o).unwrap();
                assert_eq!(validate_preparsed_response_headers(bb, &o.headers, o.count, &cfg, o.version, Some(o.code)), Err(SE::BareLineEnding));
                assert!(validate_preparsed_response_headers(bb, &o.headers, o.count, &lcrlf, o.version, Some(o.code)).is_ok());
                assert_eq!(fused_eq_pre(bb, &cfg, false), Err(SE::BareLineEnding));
                assert!(fused_eq_pre(bb, &lcrlf, false).is_ok());
            }
            let mut it = r.headers_iter(rb); assert_eq!((it.len(), it.next(), it.next_back(), r.get_header(rb, b"HOST"), r.get_header(rb, b"X-DUP"), r.get_header(rb, b"Missing")), (4, Some((b"Host".as_slice(), b"a.example".as_slice())), Some((b"x-dup".as_slice(), b"second".as_slice())), Some(b"a.example".as_slice()), Some(b"first".as_slice()), None));
            let mut lbuf = b"GET / HTTP/1.1\r\n".to_vec(); for len in 1..=32usize { lbuf.extend((0..len).map(|i| b'A' + (i % 26) as u8)); lbuf.extend_from_slice(format!(": v{len}\r\n").as_bytes()); } lbuf.extend_from_slice(b"\r\n");
            let mut lr = Request::default(); parse_request(&lbuf, &mut lr).unwrap();
            for len in 1..=32usize { assert_eq!(lr.get_header(&lbuf, &(0..len).map(|i| b'a' + (i % 26) as u8).collect::<Vec<_>>()), Some(format!("v{len}").as_bytes())); }
        }
        #[test] fn uninit_slice_apis_diagnostics_encoding_and_span_config() {
            let (req_b, resp_b, hdr_b) = (b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 4\r\nX-Tag: v1\r\n\r\nbody", b"Host: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n");
            let (cfg, mut breq, mut bresp, mut rh, mut rph) = (SecureConfig::default(), Request::default(), Response::default(), RequestHead::default(), ResponseHead::default());
            let ((rn, rpn), mut uh, mut uph, mut uhd) = ((parse_request(req_b, &mut breq).unwrap(), parse_response(resp_b, &mut bresp).unwrap()), [const { MaybeUninit::<Header>::uninit() }; 8], [const { MaybeUninit::<Header>::uninit() }; 8], [const { MaybeUninit::<Header>::uninit() }; 8]);
            assert_eq!((parse_request_with_uninit_headers(req_b, &mut rh, &mut uh).unwrap(), parse_response_with_uninit_headers(resp_b, &mut rph, &mut uph).unwrap()), ((rn, breq.headers_slice()), (rpn, bresp.headers_slice())));
            assert_eq!((parse_request_secure_with_uninit_headers(req_b, &mut rh, &mut uh, &cfg).unwrap().1, parse_response_secure_with_uninit_headers(resp_b, &mut rph, &mut uph, &cfg).unwrap().1), (breq.headers_slice(), bresp.headers_slice()));
            assert_eq!((parse_request_secure_with_uninit_headers(&req_b[..20], &mut rh, &mut uh, &cfg).unwrap().0, parse_response_secure_with_uninit_headers(&resp_b[..12], &mut rph, &mut uph, &cfg).unwrap().0), (SecureStatus::Partial, SecureResponseStatus::Partial));
            let (hn, hsl) = parse_headers_uninit(hdr_b, &mut uhd).unwrap();
            assert_eq!((hn, hsl.len(), hsl[0].name.as_slice(hdr_b), parse_headers_uninit(b"\r\n", &mut []).map(|(n, s)| (n, s.len())), parse_headers_uninit(hdr_b, &mut [])), (hdr_b.len(), 3, b"Host".as_slice(), Ok((2, 0)), Err(Error::TooManyHeaders)));
            let sc_len = SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true);
            let mut shs = [Header::default(); 8];
            assert_eq!((parse_request_with_headers_config(req_b, &mut rh, &mut shs, &sc_len), parse_request_with_uninit_headers_config(req_b, &mut rh, &mut uh, &sc_len).map(|(n, s)| (n, s.len()))), (Ok(rn), Ok((rn, 3))));
            assert_eq!((parse_response_with_headers_config(resp_b, &mut rph, &mut shs, &sc_len), parse_response_with_uninit_headers_config(resp_b, &mut rph, &mut uph, &sc_len).map(|(n, s)| (n, s.len()))), (Ok(rpn), Ok((rpn, 3))));
            assert_eq!(parse_headers_uninit_with_config(hdr_b, &mut uhd, &sc_len).map(|(n, s)| (n, s.len())), Ok((hdr_b.len(), 3)));
            let mut pc_cur = ParseCursor::new(); assert!(pc_cur.is_fresh());
            assert_eq!(parse_request_resume_with_headers_config(req_b, &mut rh, &mut shs, &mut pc_cur, &sc_len), Ok(rn));
            pc_cur.reset(); assert!(pc_cur.is_fresh());
            assert_eq!(parse_response_resume_with_headers_config(resp_b, &mut rph, &mut shs, &mut pc_cur, &sc_len), Ok(rpn));
            for ok in "GET / HTTP/1.1\r\nHost: a\r\n\r\n||GET /foo|GET / HTTP/1.1\r\nHost: a\r\n\r".split('|') { assert_eq!(d_req(ok.as_bytes()), None); }
            for &(b, k, off) in &[(&b" / HTTP/1.1\r\n\r\n"[..], Kind::Method, 0usize), (b"G\x00T / HTTP/1.1\r\n\r\n", Kind::Method, 1), (b"GET  HTTP/1.1\r\n\r\n", Kind::Path, 4), (b"GET /a\x00b HTTP/1.1\r\n\r\n", Kind::Path, 6), (b"GET / HTXP/1.1\r\n\r\n", Kind::Version, 8), (b"GET / HTTP/1.2\r\n\r\n", Kind::Version, 13), (b"GET / HTTP/1.1X\r\n\r\n", Kind::NewLine, 14), (b"GET / HTTP/1.1\r\n: val\r\n\r\n", Kind::HeaderName, 16), (b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n", Kind::HeaderValue, 20), (b"GET / HTTP/1.1\r\nX: a\rX\r\n", Kind::NewLine, 21)] { let d = d_req(b).unwrap(); assert_eq!(d, Diag { kind: k, offset: off }); assert!(d.to_string().contains(&off.to_string())); }
            for &(b, k, off) in &[(&b"HTXP/1.1 200 OK\r\n\r\n"[..], Kind::Version, 2usize), (b"HTTP/1.1 2a0 OK\r\n\r\n", Kind::Status, 10), (b"HTTP/1.1 200 O\x01K\r\n\r\n", Kind::Reason, 14), (b"HTTP/1.1 200 OK\rX\r\n", Kind::NewLine, 16), (b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", Kind::HeaderName, 20), (b"HTTP/1.1 200 OK\r\nX: v\x00\r\n\r\n", Kind::HeaderValue, 21)] { assert_eq!(d_resp(b), Some(Diag { kind: k, offset: off })); }
            assert_eq!((d_req_c(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_resp_c(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_req(&pad(b"GET / HTTP/1.1\r\nX: ", crate::simd::MAX_TOTAL + 16, b'a', b""))), (Some(Diag { kind: Kind::TooManyHeaders, offset: 22 }), Some(Diag { kind: Kind::TooManyHeaders, offset: 23 }), Some(Diag { kind: Kind::HeadTooLarge, offset: crate::simd::MAX_TOTAL })));
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] {
                use crate::simd::{decode_hdr_res, encode_hdr_res as enc};
                assert_eq!((enc(Err(Error::Incomplete)), enc(Err(Error::Invalid)), enc(Err(Error::TooManyHeaders))), (u64::MAX, u64::MAX - 1, u64::MAX - 2));
                let mut dummy = [Header::default(); 1];
                for &end in &[0usize, 64, crate::simd::MAX_TOTAL] { for &cnt in &[0usize, 1, 48, 0x1fff_ffff] { for (ac, us) in [(false, false), (true, false), (false, true), (true, true)] { let e = enc(Ok((end, cnt, ac, us))); assert_eq!(((e as u32) as usize, ((e >> 32) & 0x1fff_ffff) as usize, ((e >> 61) & 1) != 0, (e >> 62) != 0), (end, cnt, us, ac)); if cnt <= 1 { assert_eq!(unsafe { decode_hdr_res::<false>(e, b"", 0, headers_as_uninit_mut(&mut dummy), None) }, Ok((end, cnt))); } } } }
                for b in 0..=255u8 { assert_eq!((crate::simd::TCHAR_A_NO_US[(b & 0xf) as usize] & crate::simd::TCHAR_B[(b >> 4) as usize]) != 0, crate::is_tchar_range(b) && b != b'_'); }
            }
            let mut pc = crate::ParserConfig::default(); pc.allow_spaces_after_header_name_in_responses(true).allow_obsolete_multiline_headers_in_responses(true).allow_multiple_spaces_in_request_line_delimiters(true).allow_multiple_spaces_in_response_status_delimiters(true).allow_space_before_first_header_name(true).ignore_invalid_headers_in_responses(true).ignore_invalid_headers_in_requests(true);
            let fp = SpanConfig::from(&pc); assert!(fp.allow_spaces_after_header_name_in_responses && fp.ignore_invalid_headers_in_requests && !fp.allow_relaxed_header_values);
            for &(b, sc, cnt) in &[(b"GET   /a   HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true), 1usize), (b"GET / HTTP/1.1\r\n  Host: x\r\nA: 1\r\n\r\n", SpanConfig::new().with_allow_space_before_first_header_name(true), 2), (b"GET / HTTP/1.1\r\nBad Line\r\nHost: x\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_requests(true), 1), (b"GET / HTTP/1.1\r\nHost: x\r\nX-C: a\x01\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 2)] {
                let (mut r1, mut r2, mut c) = (Request::default(), Request::default(), ParseCursor::default());
                assert_eq!((req(b), parse_request_with_config(b, &mut r1, &sc), r1.count, d_req_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| parse_request_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c), (Err(Error::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default()));
            }
            assert_eq!(parse_request_with_config(b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n", &mut Request::default(), &SpanConfig::new().with_allow_relaxed_header_values(true)), Err(Error::Invalid));
            for &(b, sc, cnt) in &[(b"HTTP/1.1   200   OK\r\nA: 1\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true), 1usize), (b"HTTP/1.1 200 OK\r\nX-A : 1\r\nX-B\t: 2\r\n\r\n", SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), 2), (b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\tc\r\n\r\n", SpanConfig::new().with_allow_obsolete_multiline_headers_in_responses(true), 1), (b"HTTP/1.1 200 OK\r\nBad Line\r\nX-Ok: 1\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_responses(true), 1), (b"HTTP/1.1 200 OK\r\nX-C: a\x02\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 1)] {
                let (mut r1, mut r2, mut c) = (Response::default(), Response::default(), ParseCursor::default());
                assert_eq!((resp(b), parse_response_with_config(b, &mut r1, &sc), r1.count, d_resp_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| parse_response_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c), (Err(Error::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default()));
            }
            let sc = SecureConfig::new().with_allow_spaces_after_response_header_name(true).with_allow_multiple_spaces_in_response_status(true).with_allow_relaxed_response_header_values(true);
            let SecureResponseStatus::Complete(o) = sresp_c(b"HTTP/1.1  200  OK\r\nContent-Length : 5\r\nX-Ctrl: a\x01\x7fb\r\nConnection: keep-alive\r\n\r\n", &sc).unwrap() else { panic!() };
            assert_eq!((o.code, o.content_length, o.should_keep_alive(), o.connection.has_keep_alive(), sresp_c(&r2("Content-Length : 1\r\nContent-Length : 2\r\n"), &sc)), (200, Some(5), true, true, Err(SE::DuplicateContentLength)));
            let SecureStatus::Complete(ro) = sec(b"GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap() else { panic!() };
            let SecureResponseStatus::Complete(rso) = sresp_c(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg).unwrap() else { panic!() };
            assert!(ro.should_keep_alive() && ro.is_protocol_upgrade() && ro.connection.has_upgrade() && rso.should_keep_alive() && rso.is_protocol_upgrade() && rso.connection.has_upgrade());
            let mut reuse = Request::default();
            parse_request(b"GET /a HTTP/1.1\r\nHost: a\r\nX-Old: stale\r\n\r\n", &mut reuse).unwrap();
            assert_eq!(reuse.count, 2);
            parse_request(b"GET /b HTTP/1.1\r\nHost: b\r\n\r\n", &mut reuse).unwrap();
            assert_eq!((reuse.count, reuse.headers[1]), (1, Header::default()));
        }
        #[test]
        #[should_panic]
        fn header_slice_rejects_inactive_index() {
            let mut r = Request::default();
            let b = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            parse_request(b, &mut r).unwrap();
            let _ = r.header_slice(b, 1);
        }
    }
}
