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
#[cfg(feature = "alloc")]
extern crate alloc;
use core::{fmt, mem::MaybeUninit, result, str};
pub mod lazy;
pub mod media;
mod simd;
pub mod span;
use marbhttp_header_secure::_swar::{eq_ascii_4, eq_ascii_8};
pub(crate) use marbhttp_header_secure::as_dyn_sink;
pub use marbhttp_header_secure::{
    auth, browser_sec, canonical_reason, classify_known_header, cookie, cors, decode_combined, encode_http1_request_head, encode_http1_request_head_version, encode_http1_response_head,
    encode_http1_response_head_version, forwarded, host_valid, is_forbidden_trailer_name, link, parse_content_length, parse_hsts, sfv, te_chunked, value_control_free, websocket, ByteSink, CombinableTypedHeader,
    ExtensiblePriority, HeaderIndex, HstsError, Http1EncodeError, IndexedHeaderValuesIter, IndexingMode, KnownHeader, RequestMethod, ResponseFraming, SinkOverflow, SliceSink, StrictTransportSecurity, TypedHeader,
    TypedHeaderName, TypedInsertError,
};
#[cfg(feature = "alloc")]
pub use marbhttp_header_secure::{
    encode_http1_request_head_map, encode_http1_request_head_map_version, encode_http1_response_head_map, encode_http1_response_head_map_version, sanitize_hop_by_hop, BoundedVecSink, Entry, Extensions, HeaderKey,
    HeaderMap, HeaderMapAllValues, HeaderMapDrain, HeaderMapFlagsIter, HeaderMapIndexingIter, HeaderMapIter, HeaderMapKeys, HeaderMapStrValues, HeaderMapValues, OccupiedEntry, RequestHead, ResponseHead, VacantEntry,
};
pub(crate) use marbhttp_header_secure::{hex_nibble, is_tchar_byte};
use span::diagnostic::{scalar_headers, scalar_req_line, scalar_resp_line, DiagOutcome, HeaderSink};
pub use span::{is_connection_option, is_hop_by_hop_header, is_protected_forwarding_header};

#[cfg(feature = "simd-tier-override")]
#[doc(hidden)]
#[inline]
pub fn __set_simd_tier_cap(mask: u8) -> u8 {
    simd::set_simd_tier_cap(mask)
}
pub(crate) use marbhttp_header_secure::ensure;

macro_rules! def_err_enum { ($(#[$meta:meta])* $v:vis enum $n:ident { $($k:ident => $m:literal),* $(,)? }) => { $(#[$meta])* #[non_exhaustive] #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)] $v enum $n { $(#[doc = $m] $k,)* }
            impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str([$($m,)*][*self as usize]) } } impl core::error::Error for $n {} }; }
pub(crate) use def_err_enum;
macro_rules! impl_req_target_methods {
    () => {
        #[doc = "Returns the typed HTTP [`Method`](crate::Method) if `self.method` is a standard HTTP method."]
        #[inline]
        pub fn method_enum(&self, buf: &[u8]) -> Option<crate::Method> {
            self.method.get(buf).and_then(crate::Method::from_bytes)
        }
        #[doc = "Parses `self.path` into a zero-copy [`crate::uri::ParsedTarget`] using strict RFC 3986 rules."]
        #[inline]
        pub fn parse_target(&self, buf: &[u8]) -> core::result::Result<crate::uri::ParsedTarget, marbhttp_header_secure::SecureError> {
            crate::uri::parse_target(buf, self.path)
        }
        #[doc = "Parses `self.path` into a zero-copy [`crate::uri::ParsedTarget`] with configurable browser-target leniency."]
        #[inline]
        pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> core::result::Result<crate::uri::ParsedTarget, marbhttp_header_secure::SecureError> {
            crate::uri::parse_target_with_browser(buf, self.path, allow_browser_target)
        }
    };
}
pub(crate) use impl_req_target_methods;
macro_rules! impl_typed_header { ($ty:ty, $err:ty, $kh:ident, |$v:ident| $dec:expr, |$s:ident, $o:ident| $enc:expr) => { impl<'a> crate::TypedHeader<'a> for $ty {
                type DecodeError = $err; type EncodeError = crate::SinkOverflow; const NAME: crate::TypedHeaderName = crate::TypedHeaderName::Known(crate::KnownHeader::$kh);
                #[inline] fn decode($v: &'a [u8]) -> core::result::Result<Self, Self::DecodeError> { $dec } #[inline] fn encode<S: crate::ByteSink + ?Sized>(&$s, $o: &mut S) -> core::result::Result<usize, Self::EncodeError> { $enc } } };
        ($ty:ty, $err:ty, $kh:ident, copy) => { crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(*self, out)); };
        ($ty:ty, $err:ty, $kh:ident) => { crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(self, out)); }; }
pub(crate) use impl_typed_header;
#[inline(always)]
pub(crate) fn skip_ows(b: &[u8], i: usize) -> usize {
    marbhttp_header_secure::_swar::skip_ows(b, i)
}
#[inline(always)]
pub(crate) fn skip_ows_sep(b: &[u8], i: usize, sep: u8) -> usize {
    marbhttp_header_secure::_swar::skip_ows_sep(b, i, sep)
}
def_err_enum!(#[doc = "Syntax error returned by the compatibility HTTP/1.x parser APIs."] pub enum Error { HeaderName => "invalid header name", HeaderValue => "invalid header value", NewLine => "invalid new line", Status => "invalid response status", Token => "invalid token", TooManyHeaders => "too many headers", Version => "invalid HTTP version" });
macro_rules! def_methods { ($($v:ident => $s:literal),* $(,)?) => { #[doc = "Standard RFC 9110 / RFC 5789 HTTP request method."] #[non_exhaustive] #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)] pub enum Method { $(#[doc = $s] $v,)* } impl Method {
                #[doc = "Parses a standard HTTP method token (case-sensitive per RFC 9110 §9.1)."] #[inline] pub const fn from_bytes(b: &[u8]) -> Option<Self> {
                    match b { b"GET" => Some(Self::Get), b"PUT" => Some(Self::Put), b"HEAD" => Some(Self::Head), b"POST" => Some(Self::Post), b"TRACE" => Some(Self::Trace), b"PATCH" => Some(Self::Patch), b"DELETE" => Some(Self::Delete), b"CONNECT" => Some(Self::Connect), b"OPTIONS" => Some(Self::Options), _ => None }
                } #[doc = "Returns the canonical uppercase method name as `&'static str`."] #[inline] pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s,)* } }
                #[doc = "Returns the canonical uppercase method name as `&'static [u8]`."] #[inline] pub const fn as_bytes(self) -> &'static [u8] { self.as_str().as_bytes() }
                #[doc = "Returns `true` if the method is safe per RFC 9110 §9.2.1 (`GET`, `HEAD`, `OPTIONS`, `TRACE`)."] #[inline] pub const fn is_safe(self) -> bool { matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace) }
                #[doc = "Returns `true` if the method is idempotent per RFC 9110 §9.2.2 (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`)."] #[inline] pub const fn is_idempotent(self) -> bool { matches!(self, Self::Get | Self::Head | Self::Put | Self::Delete | Self::Options | Self::Trace) }
            } impl fmt::Display for Method { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
            impl AsRef<str> for Method { #[inline] fn as_ref(&self) -> &str { self.as_str() } } impl AsRef<[u8]> for Method { #[inline] fn as_ref(&self) -> &[u8] { self.as_bytes() } }
            impl TryFrom<&[u8]> for Method { type Error = Error; #[inline] fn try_from(b: &[u8]) -> result::Result<Self, Error> { Self::from_bytes(b).ok_or(Error::Token) } } impl TryFrom<&str> for Method { type Error = Error; #[inline] fn try_from(s: &str) -> result::Result<Self, Error> { Self::from_bytes(s.as_bytes()).ok_or(Error::Token) } }
            impl str::FromStr for Method { type Err = Error; #[inline] fn from_str(s: &str) -> result::Result<Self, Error> { Self::try_from(s) } }
            impl PartialEq<str> for Method { #[inline] fn eq(&self, o: &str) -> bool { self.as_str() == o } } impl PartialEq<&str> for Method { #[inline] fn eq(&self, o: &&str) -> bool { self.as_str() == *o } } impl PartialEq<[u8]> for Method { #[inline] fn eq(&self, o: &[u8]) -> bool { self.as_bytes() == o } } impl PartialEq<&[u8]> for Method { #[inline] fn eq(&self, o: &&[u8]) -> bool { self.as_bytes() == *o } }
            impl From<Method> for marbhttp_header_secure::RequestMethod { #[inline] fn from(m: Method) -> Self { match m { Method::Head => Self::Head, Method::Connect => Self::Connect, _ => Self::Other } } } impl From<Method> for cors::CorsMethod<'static> { #[inline] fn from(m: Method) -> Self { match m { $(Method::$v => Self::$v,)* } } }
            impl<'a> TryFrom<cors::CorsMethod<'a>> for Method { type Error = cors::CorsError; #[inline] fn try_from(m: cors::CorsMethod<'a>) -> core::result::Result<Self, Self::Error> { match m { $(cors::CorsMethod::$v => Ok(Self::$v),)* cors::CorsMethod::Other(_) => Err(cors::CorsError::InvalidMethod) } } }
        }; }
def_methods!(Get => "GET", Head => "HEAD", Post => "POST", Put => "PUT", Delete => "DELETE", Connect => "CONNECT", Options => "OPTIONS", Trace => "TRACE", Patch => "PATCH");
#[derive(Clone, Debug)]
pub(crate) struct TokenListIter<'a> {
    rest: &'a [u8],
}
impl<'a> TokenListIter<'a> {
    #[inline(always)]
    pub(crate) const fn new(raw: &'a [u8]) -> Self {
        Self { rest: raw }
    }
}
impl<'a> Iterator for TokenListIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (b, s) = (self.rest, skip_ows_sep(self.rest, 0, b','));
        if s >= b.len() {
            self.rest = b"";
            return None;
        }
        let e = simd::scan_token_end(b, s);
        if e == s {
            self.rest = b"";
            return None;
        }
        self.rest = &b[e..];
        Some(&b[s..e])
    }
}
impl core::iter::FusedIterator for TokenListIter<'_> {}
#[inline]
pub(crate) fn validate_token_list<E: Copy>(input: &[u8], err: E) -> result::Result<(&[u8], usize, bool), E> {
    let (b, mut i, mut count, mut saw_star) = (marbhttp_header_secure::trim_ows(input), 0usize, 0usize, false);
    while i < b.len() {
        i = skip_ows_sep(b, i, b',');
        if i >= b.len() {
            break;
        }
        let s = i;
        i = simd::scan_token_end(b, i);
        ensure!(i > s, err);
        count += 1;
        if i - s == 1 && b[s] == b'*' {
            saw_star = true;
        }
        i = skip_ows(b, i);
        if i < b.len() {
            ensure!(b[i] == b',', err);
            i += 1;
        }
    }
    Ok((b, count, saw_star))
}
#[inline]
fn is_canonical_token_list(raw: &[u8]) -> bool {
    let (len, mut i) = (raw.len(), 0usize);
    while i < len {
        let b = raw[i];
        if b == b',' {
            if i == 0 || i + 2 >= len || raw[i + 1] != b' ' || matches!(raw[i + 2], b' ' | b'\t' | b',') {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(b, b' ' | b'\t') {
            return false;
        }
        i += 1;
    }
    true
}
#[inline]
pub(crate) fn format_raw_token_list_uninit(raw: &[u8], dst: &mut [MaybeUninit<u8>]) -> Option<usize> {
    if is_canonical_token_list(raw) {
        let out = dst.get_mut(..raw.len())?;
        // SAFETY: `raw` and `MaybeUninit<u8>` have identical layout; writing initialized bytes into `out`.
        unsafe {
            core::ptr::copy_nonoverlapping(raw.as_ptr(), out.as_mut_ptr().cast::<u8>(), raw.len());
        }
        return Some(raw.len());
    }
    let mut pos = 0usize;
    for tok in TokenListIter::new(raw) {
        if pos > 0 {
            let s = dst.get_mut(pos..pos + 2)?;
            s[0].write(b',');
            s[1].write(b' ');
            pos += 2;
        }
        let out = dst.get_mut(pos..pos + tok.len())?;
        // SAFETY: `tok` and `MaybeUninit<u8>` have identical layout; writing initialized bytes into `out`.
        unsafe {
            core::ptr::copy_nonoverlapping(tok.as_ptr(), out.as_mut_ptr().cast::<u8>(), tok.len());
        }
        pos += tok.len();
    }
    Some(pos)
}
#[inline(never)]
fn encode_raw_token_list_dyn(raw: &[u8], out: &mut dyn ByteSink) -> result::Result<usize, SinkOverflow> {
    if is_canonical_token_list(raw) {
        out.try_extend_from_slice(raw)?;
        return Ok(raw.len());
    }
    let (start, mut first) = (out.len(), true);
    for tok in TokenListIter::new(raw) {
        if (!first && out.try_extend_from_slice(b", ").is_err()) || out.try_extend_from_slice(tok).is_err() {
            out.truncate(start);
            return Err(SinkOverflow);
        }
        first = false;
    }
    Ok(out.len() - start)
}
#[inline(always)]
pub(crate) fn encode_raw_token_list<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> result::Result<usize, SinkOverflow> {
    encode_raw_token_list_dyn(raw, &mut as_dyn_sink(out))
}
#[inline(never)]
pub(crate) fn encode_mapped_tokens_dyn<T>(items: &[T], as_bytes: fn(&T) -> &[u8], out: &mut dyn ByteSink) -> result::Result<usize, SinkOverflow> {
    let start = out.len();
    for (idx, item) in items.iter().enumerate() {
        if (idx > 0 && out.try_extend_from_slice(b", ").is_err()) || out.try_extend_from_slice(as_bytes(item)).is_err() {
            out.truncate(start);
            return Err(SinkOverflow);
        }
    }
    Ok(out.len() - start)
}
#[inline]
pub(crate) fn encode_token_list<'a, S: ByteSink + ?Sized>(iter: impl IntoIterator<Item = &'a [u8]>, out: &mut S) -> result::Result<usize, SinkOverflow> {
    let (start, mut first) = (out.len(), true);
    for tok in iter {
        if (!first && out.try_extend_from_slice(b", ").is_err()) || out.try_extend_from_slice(tok).is_err() {
            out.truncate(start);
            return Err(SinkOverflow);
        }
        first = false;
    }
    Ok(out.len() - start)
}
#[inline]
pub(crate) fn format_token_list_into<'a>(iter: impl IntoIterator<Item = &'a [u8]>, dst: &mut [u8]) -> Option<usize> {
    encode_token_list(iter, &mut SliceSink::new(dst)).ok()
}
macro_rules! def_token_list_iter {
    ($doc:literal, $name:ident) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $name<'a>(crate::TokenListIter<'a>);
        impl<'a> Iterator for $name<'a> {
            type Item = &'a [u8];
            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                self.0.next()
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}
pub(crate) use def_token_list_iter;
#[inline]
pub(crate) fn display_raw_token_list(raw: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if is_canonical_token_list(raw) {
        // SAFETY: `raw` was validated as ASCII tokens and `", "` separators.
        let s = unsafe { simd::ascii_str_unchecked(raw) };
        return f.write_str(s);
    }
    display_token_list(TokenListIter::new(raw), f)
}
#[inline]
pub(crate) fn display_token_list(iter: TokenListIter<'_>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for (idx, tok) in iter.enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        // SAFETY: `TokenListIter` yields only slices scanned by `scan_token_end`, whose bytes are all 7-bit ASCII `TOKEN_MAP` bytes.
        f.write_str(unsafe { simd::ascii_str_unchecked(tok) })?;
    }
    Ok(())
}
#[doc = "Parsed zero-allocation RFC 9110 §10.2.1 `Allow` header value (comma-separated HTTP method tokens)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Allow<'a> {
    raw: &'a [u8],
}
def_token_list_iter!("Zero-allocation iterator over validated HTTP method tokens in an [`Allow`] header value.", AllowIter);
impl<'a> Allow<'a> {
    #[doc = "Parses an RFC 9110 §10.2.1 `Allow` header value (empty value is permitted and denotes no allowed methods)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> result::Result<Self, Error> {
        parse_allow(input)
    }
    #[doc = "Returns a zero-allocation iterator over listed method token slices."]
    #[inline(always)]
    pub const fn iter(&self) -> AllowIter<'a> {
        AllowIter(TokenListIter::new(self.raw))
    }
    #[doc = "Returns `true` if no methods are listed."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
    #[doc = "Returns `true` if `method` is listed (case-sensitive per RFC 9110 §9.1)."]
    #[inline]
    pub fn contains(&self, method: &[u8]) -> bool {
        self.iter().any(|m| m == method)
    }
    #[doc = "Returns `true` if `method` is listed."]
    #[inline]
    pub fn contains_method(&self, method: Method) -> bool {
        self.contains(method.as_bytes())
    }
    #[doc = "Encodes this `Allow` header value into `out` without allocation."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> result::Result<usize, SinkOverflow> {
        encode_raw_token_list(self.raw, out)
    }
    #[doc = "Formats this `Allow` header value into `dst` without allocation, returning `None` if `dst` is too small."]
    #[inline]
    pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
        format_raw_token_list_uninit(self.raw, simd::slice_as_uninit_mut(dst))
    }
}
impl_typed_header!(Allow<'a>, Error, Allow);
impl fmt::Display for Allow<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_raw_token_list(self.raw, f)
    }
}
#[doc = "Parses an RFC 9110 §10.2.1 `Allow` header value (empty or comma-separated `token` list)."]
#[inline]
pub fn parse_allow(input: &[u8]) -> result::Result<Allow<'_>, Error> {
    let (raw, count, _) = validate_token_list(input, Error::Token)?;
    Ok(Allow { raw: if count == 0 { b"" } else { raw } })
}
#[doc = "Encodes a slice of [`Method`] values as a comma-separated RFC 9110 `Allow` header into `out` without allocation."]
#[inline(always)]
pub fn encode_allow<S: ByteSink + ?Sized>(methods: &[Method], out: &mut S) -> result::Result<usize, SinkOverflow> {
    encode_mapped_tokens_dyn(methods, |m| m.as_bytes(), &mut as_dyn_sink(out))
}
#[doc = "Formats a slice of [`Method`] values as a comma-separated RFC 9110 `Allow` header into `dst` without allocation."]
#[inline]
pub fn format_allow_into(methods: &[Method], dst: &mut [u8]) -> Option<usize> {
    format_token_list_into(methods.iter().map(|m| m.as_bytes()), dst)
}
#[doc = "Validated RFC 9110 HTTP status code (`100..=599`)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(u16);
macro_rules! def_status_consts { ($($c:ident = $v:literal => $doc:literal),* $(,)?) => {
            impl StatusCode { $(#[doc = $doc] pub const $c: Self = Self($v);)*
                #[doc = "Validates and constructs a [`StatusCode`] if `code` is in `100..=599`."] #[inline] pub const fn from_u16(code: u16) -> Option<Self> { if code >= 100 && code <= 599 { Some(Self(code)) } else { None } }
                #[doc = "Parses a 3-digit ASCII HTTP status code (`100..=599`)."] #[inline] pub const fn from_bytes(b: &[u8]) -> Option<Self> { if b.len() != 3 { return None; } let (d0, d1, d2) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'), b[2].wrapping_sub(b'0')); if d0 <= 9 && d1 <= 9 && d2 <= 9 { Self::from_u16((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16)) } else { None } }
                #[doc = "Returns the numeric status code (`100..=599`)."] #[inline] pub const fn as_u16(self) -> u16 { self.0 } #[doc = "Returns `true` for `1xx` informational status codes."] #[inline] pub const fn is_informational(self) -> bool { self.0 < 200 }
                #[doc = "Returns `true` for `2xx` success status codes."] #[inline] pub const fn is_success(self) -> bool { self.0 >= 200 && self.0 < 300 } #[doc = "Returns `true` for `3xx` redirection status codes."] #[inline] pub const fn is_redirection(self) -> bool { self.0 >= 300 && self.0 < 400 }
                #[doc = "Returns `true` for `4xx` client error status codes."] #[inline] pub const fn is_client_error(self) -> bool { self.0 >= 400 && self.0 < 500 } #[doc = "Returns `true` for `5xx` server error status codes."] #[inline] pub const fn is_server_error(self) -> bool { self.0 >= 500 }
                #[doc = "Returns the canonical IANA/RFC 9110 reason phrase for common status codes."] #[inline] pub const fn canonical_reason(self) -> Option<&'static str> { let r = marbhttp_header_secure::canonical_reason(self.0); if r.is_empty() { None } else { Some(r) } }
            } }; }
def_status_consts!( CONTINUE = 100 => "`100 Continue`", SWITCHING_PROTOCOLS = 101 => "`101 Switching Protocols`", EARLY_HINTS = 103 => "`103 Early Hints`",
    OK = 200 => "`200 OK`", CREATED = 201 => "`201 Created`", ACCEPTED = 202 => "`202 Accepted`", NON_AUTHORITATIVE_INFORMATION = 203 => "`203 Non-Authoritative Information`", NO_CONTENT = 204 => "`204 No Content`", RESET_CONTENT = 205 => "`205 Reset Content`", PARTIAL_CONTENT = 206 => "`206 Partial Content`",
    MULTIPLE_CHOICES = 300 => "`300 Multiple Choices`", MOVED_PERMANENTLY = 301 => "`301 Moved Permanently`", FOUND = 302 => "`302 Found`", SEE_OTHER = 303 => "`303 See Other`", NOT_MODIFIED = 304 => "`304 Not Modified`", TEMPORARY_REDIRECT = 307 => "`307 Temporary Redirect`", PERMANENT_REDIRECT = 308 => "`308 Permanent Redirect`",
    BAD_REQUEST = 400 => "`400 Bad Request`", UNAUTHORIZED = 401 => "`401 Unauthorized`", PAYMENT_REQUIRED = 402 => "`402 Payment Required`", FORBIDDEN = 403 => "`403 Forbidden`", NOT_FOUND = 404 => "`404 Not Found`", METHOD_NOT_ALLOWED = 405 => "`405 Method Not Allowed`", NOT_ACCEPTABLE = 406 => "`406 Not Acceptable`", PROXY_AUTHENTICATION_REQUIRED = 407 => "`407 Proxy Authentication Required`", REQUEST_TIMEOUT = 408 => "`408 Request Timeout`", CONFLICT = 409 => "`409 Conflict`", GONE = 410 => "`410 Gone`", LENGTH_REQUIRED = 411 => "`411 Length Required`", PRECONDITION_FAILED = 412 => "`412 Precondition Failed`", PAYLOAD_TOO_LARGE = 413 => "`413 Payload Too Large`", URI_TOO_LONG = 414 => "`414 URI Too Long`", UNSUPPORTED_MEDIA_TYPE = 415 => "`415 Unsupported Media Type`", RANGE_NOT_SATISFIABLE = 416 => "`416 Range Not Satisfiable`", EXPECTATION_FAILED = 417 => "`417 Expectation Failed`", MISDIRECTED_REQUEST = 421 => "`421 Misdirected Request`", UNPROCESSABLE_ENTITY = 422 => "`422 Unprocessable Entity`", UPGRADE_REQUIRED = 426 => "`426 Upgrade Required`", PRECONDITION_REQUIRED = 428 => "`428 Precondition Required`", TOO_MANY_REQUESTS = 429 => "`429 Too Many Requests`", REQUEST_HEADER_FIELDS_TOO_LARGE = 431 => "`431 Request Header Fields Too Large`", UNAVAILABLE_FOR_LEGAL_REASONS = 451 => "`451 Unavailable For Legal Reasons`",
    INTERNAL_SERVER_ERROR = 500 => "`500 Internal Server Error`", NOT_IMPLEMENTED = 501 => "`501 Not Implemented`", BAD_GATEWAY = 502 => "`502 Bad Gateway`", SERVICE_UNAVAILABLE = 503 => "`503 Service Unavailable`", GATEWAY_TIMEOUT = 504 => "`504 Gateway Timeout`", HTTP_VERSION_NOT_SUPPORTED = 505 => "`505 HTTP Version Not Supported`", INSUFFICIENT_STORAGE = 507 => "`507 Insufficient Storage`", LOOP_DETECTED = 508 => "`508 Loop Detected`", NETWORK_AUTHENTICATION_REQUIRED = 511 => "`511 Network Authentication Required`",
);
impl Default for StatusCode {
    #[inline]
    fn default() -> Self {
        Self::OK
    }
}
impl From<StatusCode> for u16 {
    #[inline]
    fn from(s: StatusCode) -> u16 {
        s.0
    }
}
impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl TryFrom<u16> for StatusCode {
    type Error = Error;
    #[inline]
    fn try_from(c: u16) -> result::Result<Self, Error> {
        Self::from_u16(c).ok_or(Error::Status)
    }
}
impl TryFrom<&[u8]> for StatusCode {
    type Error = Error;
    #[inline]
    fn try_from(b: &[u8]) -> result::Result<Self, Error> {
        Self::from_bytes(b).ok_or(Error::Status)
    }
}
impl TryFrom<&str> for StatusCode {
    type Error = Error;
    #[inline]
    fn try_from(s: &str) -> result::Result<Self, Error> {
        Self::from_bytes(s.as_bytes()).ok_or(Error::Status)
    }
}
impl str::FromStr for StatusCode {
    type Err = Error;
    #[inline]
    fn from_str(s: &str) -> result::Result<Self, Error> {
        Self::try_from(s)
    }
}
impl PartialEq<u16> for StatusCode {
    #[inline]
    fn eq(&self, o: &u16) -> bool {
        self.0 == *o
    }
}
impl PartialEq<StatusCode> for u16 {
    #[inline]
    fn eq(&self, o: &StatusCode) -> bool {
        *self == o.0
    }
}
#[doc = "Error returned by [`parse_chunk_size`] when a chunk-size line is malformed."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct InvalidChunkSize;
impl fmt::Display for InvalidChunkSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid chunk size")
    }
}
impl core::error::Error for InvalidChunkSize {}
#[doc = "Result alias for compatibility HTTP/1.x parsing APIs."]
pub type Result<T> = result::Result<Status<T>, Error>;
#[doc = "Parsing completion status indicating either a complete parse or an incomplete input."]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Status<T> {
    #[doc = "Parse succeeded with the final value (typically bytes consumed)."]
    Complete(T),
    #[doc = "Input ended before the HTTP message completed; supply more bytes and retry."]
    Partial,
}
impl<T> Status<T> {
    #[doc = "Returns `true` if the parse completed."]
    #[inline]
    pub fn is_complete(&self) -> bool {
        matches!(*self, Self::Complete(..))
    }
    #[doc = "Returns `true` if more bytes are required."]
    #[inline]
    pub fn is_partial(&self) -> bool {
        matches!(*self, Self::Partial)
    }
    #[doc = "Unwraps `Status::Complete(t)`, panicking on `Status::Partial`."]
    #[inline]
    pub fn unwrap(self) -> T {
        match self {
            Self::Complete(t) => t,
            Self::Partial => panic!("Tried to unwrap Status::Partial"),
        }
    }
}
struct CompatSliceSink<'a, 'b>(&'a mut [MaybeUninit<Header<'b>>]);
impl<'b> HeaderSink<'b> for CompatSliceSink<'_, 'b> {
    fn cap(&self) -> usize {
        self.0.len()
    }
    fn push(&mut self, buf: &'b [u8], idx: usize, n: span::Span, v: span::Span) {
        self.0[idx].write(Header { name: simd::ascii_or_empty(n.as_slice(buf)), value: v.as_slice(buf) });
    }
    fn fold(&mut self, buf: &'b [u8], idx: usize, mut pos: usize, vend: usize) {
        // SAFETY: `idx < cnt <= self.0.len()` was previously initialized by `push`.
        let prev = &mut unsafe { self.0[idx].assume_init_mut() }.value;
        if prev.is_empty() {
            pos = skip_ows(&buf[..vend], pos);
            *prev = &buf[pos..vend];
        } else {
            let off = prev.as_ptr() as usize - buf.as_ptr() as usize;
            if vend > off {
                *prev = &buf[off..vend];
            }
        }
    }
}
macro_rules! def_parser_config { ($($s:ident / $w:ident / $g:ident),* $(,)?) => {
            #[doc = "Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs."] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)] pub struct ParserConfig { $(pub(crate) $s: bool,)* } impl ParserConfig {
                #[doc = "Creates a strict `ParserConfig` with all leniency options disabled."] #[inline(always)] pub const fn new() -> Self { Self { $($s: false,)* } }
                $(#[doc = "Sets the corresponding parser leniency option in place."] pub fn $s(&mut self, value: bool) -> &mut Self { self.$s = value; self }
                #[doc = "Consuming builder setter for the corresponding parser leniency option."] #[inline(always)] pub const fn $w(mut self, value: bool) -> Self { self.$s = value; self }
                #[doc = "Returns whether the corresponding parser leniency option is enabled."] #[inline(always)] pub const fn $g(&self) -> bool { self.$s })*
                #[doc = "Parses an HTTP/1.x request using this configuration."] pub fn parse_request<'b>(&self, req: &mut Request<'_, 'b>, buf: &'b [u8]) -> Result<usize> { req.parse_cfg(buf, &span::SpanConfig::from(self)) }
                #[doc = "Parses an HTTP/1.x request into uninitialized header storage using this configuration."] pub fn parse_request_with_uninit_headers<'h, 'b>(&self, req: &mut Request<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { req.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
                #[doc = "Parses an HTTP/1.x response using this configuration."] pub fn parse_response<'b>(&self, resp: &mut Response<'_, 'b>, buf: &'b [u8]) -> Result<usize> { resp.parse_cfg(buf, &span::SpanConfig::from(self)) }
                #[doc = "Parses an HTTP/1.x response into uninitialized header storage using this configuration."] pub fn parse_response_with_uninit_headers<'h, 'b>(&self, resp: &mut Response<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { resp.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
            } }; }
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
        ($doc:literal, $ty:ident, $Head:ty, $disp:ident, $is_resp:expr, ($($fdoc:literal, $f:ident : $ft:ty),*), |$fs:ident, $fb:ident, $fc:ident, $fh:ident, $fa:ident| $fast:expr, |$s:ident, $b:ident, $c:ident| $line:expr) => {
            #[doc = $doc] #[derive(Debug, Eq, PartialEq)] pub struct $ty<'headers, 'buf> { $(#[doc = $fdoc] pub $f: Option<$ft>,)* #[doc = "Slice of parsed headers referencing `buf`."] pub headers: &'headers mut [Header<'buf>] } impl<'h, 'b> $ty<'h, 'b> {
                #[doc = "Creates a new message backed by `headers`."] #[inline] pub fn new(headers: &'h mut [Header<'b>]) -> Self { Self { $($f: None,)* headers } }
                #[cold] #[inline(never)] fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: &mut [MaybeUninit<Header<'b>>]) -> Result<(usize, usize)> { $(self.$f = None;)* let ($s, mut sink) = (self, CompatSliceSink(dst));
                    DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None))) }
                #[inline(always)] fn parse_core<const RESTORE_ON_ERR: bool>(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, out: &mut [MaybeUninit<Header<'b>>]) -> Result<(usize, usize)> { if $fb.len() <= simd::MAX_TOTAL {
                        let mut $fh = <$Head>::default(); match $disp::<RESTORE_ON_ERR>($fb, &mut $fh, out) { Ok((pos, $fa)) => { let $fs = self; $fast; return Ok(Status::Complete((pos, $fh.count))); }
                            Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); } Err(_) => {} } } self.parse_core_slow($fb, $fc, out) }
                #[inline(always)] fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> { let o = core::mem::take(&mut self.headers); match self.parse_core::<true>(buf, cfg, simd::slice_as_uninit_mut(o)) {
                        // SAFETY: `parse_core` guarantees `c <= o.len()`.
                        Ok(Status::Complete((pos, c))) => { self.headers = unsafe { o.get_unchecked_mut(..c) }; Ok(Status::Complete(pos)) } r => { self.headers = o; r.map(|_| Status::Partial) } } }
                #[inline] fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { match self.parse_core::<false>(buf, cfg, h)? {
                        // SAFETY: `c <= h.len()` elements were initialized by `parse_core`.
                        Status::Complete((pos, c)) => { self.headers = unsafe { simd::assume_init_slice_mut(h, c) }; Ok(Status::Complete(pos)) } Status::Partial => Ok(Status::Partial), } }
                #[doc = "Parses an HTTP/1.x message from `buf` using default strict rules."] #[inline] pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> { self.parse_cfg(buf, &span::SpanConfig::new()) }
                #[doc = "Parses an HTTP/1.x message into uninitialized header storage using default strict rules."] #[inline] pub fn parse_with_uninit_headers(&mut self, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { self.parse_uninit_cfg(buf, &span::SpanConfig::new(), h) }
            } }; }
#[inline(always)]
fn dispatch_req_compat<'b, const RESTORE_ON_ERR: bool>(b: &'b [u8], h: &mut span::RequestHead, o: &mut [MaybeUninit<Header<'b>>]) -> result::Result<(usize, bool), span::Error> {
    simd::dispatch_parse_compat::<RESTORE_ON_ERR>(b, h, o).map(|p| (p, true))
}
#[inline(always)]
fn dispatch_resp_compat<'b, const RESTORE_ON_ERR: bool>(b: &'b [u8], h: &mut span::ResponseHead, o: &mut [MaybeUninit<Header<'b>>]) -> result::Result<(usize, bool), span::Error> {
    simd::dispatch_parse_response_compat_ascii::<RESTORE_ON_ERR>(b, h, o)
}
def_strict_msg!( "Parsed HTTP/1.x request referencing slices of the input buffer.", Request, span::RequestHead, dispatch_req_compat, false,
    ("Parsed HTTP request method (e.g. `\"GET\"`).", method: &'buf str, "Parsed HTTP request target/path.", path: &'buf str, "HTTP/1.x minor version (`0` or `1`).", version: u8), |r, b, _c, h, _ascii| {
        // SAFETY: `$disp` validated `h.method` and `h.path` as in-bounds ASCII spans within `b`.
        (r.method, r.path, r.version) = (Some(unsafe { simd::span_str_unchecked(b, h.method) }), Some(unsafe { simd::span_str_unchecked(b, h.path) }), Some(h.version)); },
    |r, b, c| scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| { (r.method, r.path, r.version) = (Some(simd::ascii_or_empty(ms.as_slice(b))), Some(str::from_utf8(ps.as_slice(b)).unwrap_or("")), Some(v)); p })
);
def_strict_msg!( "Parsed HTTP/1.x response referencing slices of the input buffer.", Response, span::ResponseHead, dispatch_resp_compat, true,
        ("HTTP/1.x minor version (`0` or `1`).", version: u8, "Three-digit HTTP status code (e.g. `200`).", code: u16, "ASCII reason phrase (empty if non-ASCII).", reason: &'buf str), |r, b, c, h, ascii| { let mut sl = h.reason.as_slice(b);
            if c.allow_multiple_spaces_in_response_status_delimiters { while let Some(rest) = sl.strip_prefix(b" ") { sl = rest; } }
            // SAFETY: `ascii` is `true` only when SIMD scanning proved every byte of `h.reason` is in `0x20..=0x7e`; stripping leading ASCII spaces preserves ASCII validity.
            let reason = if ascii { unsafe { simd::ascii_str_unchecked(sl) } } else { simd::ascii_or_empty(sl) }; (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(reason)); },
        |r, b, c| scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| { (r.version, r.code, r.reason) = (Some(v), Some(co), Some(simd::ascii_or_empty(rs.as_slice(b)))); p }) );
#[doc = "A single parsed HTTP header name and raw value slice."]
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Header<'a> {
    #[doc = "Validated ASCII header field name."]
    pub name: &'a str,
    #[doc = "Trimmed raw header field value bytes."]
    pub value: &'a [u8],
}
impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("Header");
        ds.field("name", &self.name);
        match str::from_utf8(self.value) {
            Ok(v) => ds.field("value", &v),
            Err(_) => ds.field("value", &self.value),
        };
        ds.finish()
    }
}
#[doc = "Empty sentinel header for initializing fixed-size header arrays."]
pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
#[cold]
#[inline(never)]
fn parse_headers_slow<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
    let mut sink = CompatSliceSink(simd::slice_as_uninit_mut(dst));
    match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? {
        Status::Complete((pos, count)) => Ok(Status::Complete((pos, &dst[..count]))),
        Status::Partial => Ok(Status::Partial),
    }
}
#[doc = "Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration."]
#[inline]
pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
    if src.len() <= simd::MAX_TOTAL {
        match simd::dispatch_parse_headers_compat(src, simd::slice_as_uninit_mut(dst)) {
            Ok((pos, count)) => return Ok(Status::Complete((pos, &dst[..count]))),
            Err(span::Error::Incomplete) => return Ok(Status::Partial),
            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
        }
    }
    parse_headers_slow(src, dst)
}
#[inline(never)]
fn validate_chunk_ext(s: &[u8], mut i: usize, max_ext: Option<usize>) -> result::Result<Option<usize>, InvalidChunkSize> {
    let total = s.len();
    if i >= total {
        return Ok(None);
    } else if matches!(s[i], b'\r' | b'\n') {
        return Ok(Some(i));
    }
    if matches!(s[i], b' ' | b'\t') {
        i = skip_ows(&s[..max_ext.map_or(total, |m| total.min(i.saturating_add(m)))], i);
        if i >= total {
            return Ok(None);
        }
    }
    ensure!(s[i] == b';', InvalidChunkSize);
    let lim = max_ext.map_or(total, |m| total.min((i + 1).saturating_add(m)));
    let nb = |p| {
        if p < lim {
            Ok(Some(s[p]))
        } else if p >= total {
            Ok(None)
        } else {
            Err(InvalidChunkSize)
        }
    };
    let scan = |p: &mut usize, pred: fn(u8) -> bool| -> result::Result<bool, InvalidChunkSize> {
        let st = *p;
        while *p < lim && pred(s[*p]) {
            *p += 1;
        }
        ensure!(!(*p >= lim && *p < total && pred(s[*p])), InvalidChunkSize);
        Ok(*p > st)
    };
    let bws = |p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t'));
    let tok = |p: &mut usize| -> result::Result<Option<()>, InvalidChunkSize> {
        if scan(p, is_tchar_byte)? {
            Ok(Some(()))
        } else if nb(*p)?.is_none() {
            Ok(None)
        } else {
            Err(InvalidChunkSize)
        }
    };
    let mut pos = i;
    loop {
        pos += 1;
        bws(&mut pos)?;
        if tok(&mut pos)?.is_none() {
            return Ok(None);
        }
        let mut had = bws(&mut pos)?;
        let b = if pos < total && matches!(s[pos], b'\r' | b'\n') {
            s[pos]
        } else {
            let Some(c) = nb(pos)? else {
                return Ok(None);
            };
            c
        };
        if b == b'=' {
            pos += 1;
            bws(&mut pos)?;
            let Some(v0) = nb(pos)? else {
                return Ok(None);
            };
            if v0 == b'"' {
                pos += 1;
                loop {
                    let Some(q) = nb(pos)? else {
                        return Ok(None);
                    };
                    pos += 1;
                    if q == b'"' {
                        break;
                    }
                    let c = if q == b'\\' {
                        let Some(e) = nb(pos)? else {
                            return Ok(None);
                        };
                        pos += 1;
                        e
                    } else {
                        q
                    };
                    ensure!(simd::is_qdtext(c), InvalidChunkSize);
                }
            } else if tok(&mut pos)?.is_none() {
                return Ok(None);
            }
            had = bws(&mut pos)?;
        }
        match s.get(pos) {
            None => return Ok(None),
            Some(b';') if pos < lim => continue,
            Some(b'\r' | b'\n') if !had => return Ok(Some(pos)),
            _ => return Err(InvalidChunkSize),
        }
    }
}
#[inline(always)]
fn parse_chunk_size_inner(buf: &[u8], max_ext: Option<usize>) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
    let (len, mut pos, mut size) = (buf.len(), 0usize, 0u64);
    while pos < len.min(16) {
        let d = hex_nibble(buf[pos]);
        if d == 0xFF {
            break;
        }
        size = (size << 4) | (d as u64);
        pos += 1;
    }
    if pos >= len {
        return Ok(Status::Partial);
    }
    ensure!(pos != 0 && !(pos == 16 && hex_nibble(buf[pos]) != 0xFF), InvalidChunkSize);
    if pos + 1 < len && buf[pos] == b'\r' && buf[pos + 1] == b'\n' {
        return Ok(Status::Complete((pos + 2, size)));
    }
    if buf[pos] != b'\r' {
        pos = match validate_chunk_ext(buf, pos, max_ext)? {
            Some(p) if buf[p] == b'\r' => p,
            None => return Ok(Status::Partial),
            _ => return Err(InvalidChunkSize),
        };
    }
    match buf.get(pos + 1) {
        None => Ok(Status::Partial),
        Some(b'\n') => Ok(Status::Complete((pos + 2, size))),
        Some(_) => Err(InvalidChunkSize),
    }
}
#[doc = "Parses a chunked transfer-coding size line (`hex[;ext]\\r\\n`), returning `(consumed, size)`. Prefer [`parse_chunk_size_with_max_ext`] for untrusted input to bound extension scanning."]
pub fn parse_chunk_size(buf: &[u8]) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
    parse_chunk_size_inner(buf, None)
}
#[doc = "Parses a chunked transfer-coding size line (`hex[;ext]\\r\\n`), capping chunk extensions to `max_ext` bytes."]
pub fn parse_chunk_size_with_max_ext(buf: &[u8], max_ext: usize) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
    parse_chunk_size_inner(buf, Some(max_ext))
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
    pub use marbhttp_header_secure::range::{format_content_range, format_unsatisfied_content_range, parse_content_range, ContentRange, RangeError, ResolvedByteRange};
    use marbhttp_header_secure::trim_ows;

    #[doc = "Parsed RFC 9110 byte-range-spec (`start-end`, `start-`, or `-suffix`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ByteRangeSpec {
        #[doc = "Closed inclusive range `start-end`."]
        FromTo(u64, u64),
        #[doc = "Open-ended range `start-`."]
        From(u64),
        #[doc = "Suffix-length range `-suffix`."]
        Suffix(u64),
    }
    #[doc = "Parsed RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum IfRange<'a> {
        #[doc = "Strong entity-tag (`\"...\"`)."]
        EntityTag(&'a [u8]),
        #[doc = "Raw HTTP-date value (e.g. `Wed, 21 Oct 2015 07:28:00 GMT`)."]
        HttpDate(&'a [u8]),
    }
    impl<'a> IfRange<'a> {
        #[doc = "Parses an RFC 9110 §13.1.5 `If-Range` header value."]
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, RangeError> {
            parse_if_range(input)
        }
        #[doc = "Encodes this `If-Range` value into `out` without allocation."]
        #[inline]
        pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
            let b = match *self {
                Self::EntityTag(v) | Self::HttpDate(v) => v,
            };
            if b.is_empty() || b.iter().any(|&c| c < 0x20 || c == 0x7f) {
                return Err(crate::SinkOverflow);
            }
            out.try_extend_from_slice(b)?;
            Ok(b.len())
        }
    }
    crate::impl_typed_header!(IfRange<'a>, RangeError, IfRange);
    pub(crate) use marbhttp_header_secure::_swar::{write_u64_slice as write_u64_dec, write_u64_uninit as write_u64_dec_uninit, DEC_PAIRS};
    #[inline(always)]
    pub(crate) fn write_u64_dec_sink<S: crate::ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        let b = out.len();
        marbhttp_header_secure::_swar::write_u64_sink(v, out)?;
        Ok(out.len() - b)
    }
    impl ByteRangeSpec {
        #[doc = "Resolves this range spec against `entity_len`, returning `None` if unsatisfiable or inverted."]
        #[inline]
        pub const fn resolve(self, entity_len: u64) -> Option<ResolvedByteRange> {
            if entity_len == 0 {
                return None;
            }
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
    use crate::{ensure, skip_ows};
    #[inline(always)]
    pub(crate) fn swar_dec4_le(d: u32) -> u64 {
        let t = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff;
        (t.wrapping_mul(0x0064_0001) >> 16) as u64
    }
    pub(crate) use marbhttp_header_secure::range::{_parse_digits as parse_digits, _swar_dec8_le as swar_dec8_le};
    #[inline(always)]
    fn is_bytes_unit(p: &[u8]) -> bool {
        crate::eq_ascii_4(p, 0, b"byte") && (p[4] | 0x20) == b's'
    }
    #[inline(always)]
    fn parse_prefix(input: &[u8]) -> Result<usize, RangeError> {
        let i = skip_ows(input, 0);
        let p = input.get(i..i + 6).ok_or(RangeError::InvalidUnit)?;
        ensure!(is_bytes_unit(p) && p[5] == b'=', RangeError::InvalidUnit);
        let i = skip_ows(input, i + 6);
        ensure!(i < input.len(), RangeError::Empty);
        Ok(i)
    }
    #[inline]
    fn parse_one_at(b: &[u8], mut i: usize) -> Result<(ByteRangeSpec, Option<usize>), RangeError> {
        let len = b.len();
        ensure!(i < len, RangeError::InvalidSyntax);
        let spec = if b[i] == b'-' {
            let (v, ni) = parse_digits(b, i + 1)?;
            i = ni;
            ByteRangeSpec::Suffix(v)
        } else {
            let (start, ni) = parse_digits(b, i)?;
            ensure!(ni < len && b[ni] == b'-', RangeError::InvalidSyntax);
            i = ni + 1;
            if i < len && b[i].is_ascii_digit() {
                let (end, ni) = parse_digits(b, i)?;
                i = ni;
                ensure!(start <= end, RangeError::InvalidBounds);
                ByteRangeSpec::FromTo(start, end)
            } else {
                ByteRangeSpec::From(start)
            }
        };
        i = skip_ows(b, i);
        if i == len {
            Ok((spec, None))
        } else {
            ensure!(b[i] == b',', RangeError::InvalidSyntax);
            Ok((spec, Some(skip_ows(b, i + 1))))
        }
    }
    #[doc = "Streaming iterator over byte range specs in a `Range` header value."]
    #[derive(Clone, Debug)]
    pub struct ByteRangeIter<'a> {
        rest: &'a [u8],
        done: bool,
    }
    #[inline(always)]
    fn parse_one_spec_fast(b: &[u8], mut i: usize) -> Option<(ByteRangeSpec, usize)> {
        let len = b.len();
        if i >= len {
            return None;
        }
        macro_rules! scan_u {
            ($v:ident) => {{
                let (s, lim) = (i, len.min(i + 18));
                while i < lim {
                    let d = b[i].wrapping_sub(b'0');
                    if d > 9 {
                        break;
                    }
                    $v = $v * 10 + d as u64;
                    i += 1;
                }
                if i == lim && i < len && b[i].is_ascii_digit() {
                    return None;
                }
                i > s
            }};
        }
        let (mut a, mut z) = (0u64, 0u64);
        let spec = if b[i] == b'-' {
            i += 1;
            if !scan_u!(z) {
                return None;
            }
            ByteRangeSpec::Suffix(z)
        } else {
            if !scan_u!(a) || i >= len || b[i] != b'-' {
                return None;
            }
            i += 1;
            if scan_u!(z) {
                if a > z {
                    return None;
                }
                ByteRangeSpec::FromTo(a, z)
            } else {
                ByteRangeSpec::From(a)
            }
        };
        Some((spec, i))
    }
    #[inline(always)]
    fn parse_one_fast(b: &[u8]) -> Option<(ByteRangeSpec, Option<usize>)> {
        let (spec, mut i) = parse_one_spec_fast(b, 0)?;
        if i == b.len() {
            return Some((spec, None));
        }
        if b[i] != b',' {
            return None;
        }
        i = skip_ows(b, i + 1);
        Some((spec, Some(i)))
    }
    impl Iterator for ByteRangeIter<'_> {
        type Item = Result<ByteRangeSpec, RangeError>;
        #[inline(always)]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done {
                return None;
            }
            if let Some((spec, next)) = parse_one_fast(self.rest) {
                match next {
                    None => (self.done, self.rest) = (true, b""),
                    Some(ni) => self.rest = &self.rest[ni..],
                }
                return Some(Ok(spec));
            }
            Some(
                parse_one_at(self.rest, 0)
                    .map(|(spec, next)| {
                        match next {
                            None => (self.done, self.rest) = (true, b""),
                            Some(ni) => self.rest = &self.rest[ni..],
                        }
                        spec
                    })
                    .inspect_err(|_| self.done = true),
            )
        }
    }
    impl core::iter::FusedIterator for ByteRangeIter<'_> {}
    #[doc = "Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs."]
    #[inline(always)]
    pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
        Ok(ByteRangeIter { rest: &input[parse_prefix(input)?..], done: false })
    }
    #[cold]
    #[inline(never)]
    fn parse_byte_ranges_slow(input: &[u8], mut i: usize, mut count: usize, out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
        i = if count == 0 { parse_prefix(input)? } else { skip_ows(input, i) };
        loop {
            let (spec, next) = parse_one_at(input, i)?;
            ensure!(count < out.len(), RangeError::TooManyRanges);
            out[count] = spec;
            count += 1;
            match next {
                Some(ni) => i = ni,
                None => return Ok(count),
            }
        }
    }
    #[inline(always)]
    fn parse_byte_ranges_short(b: &[u8], out: &mut [ByteRangeSpec]) -> Option<usize> {
        let (len, mut i, mut cnt) = (b.len(), 6usize, 0usize);
        if i >= len || out.is_empty() {
            return None;
        }
        loop {
            if i >= len || cnt >= out.len() {
                return None;
            }
            let (spec, next_i) = parse_one_spec_fast(b, i)?;
            out[cnt] = spec;
            cnt += 1;
            i = next_i;
            if i == len {
                return Some(cnt);
            }
            if b[i] != b',' {
                return None;
            }
            i += 1;
            if i < len && b[i] == b' ' {
                i += 1;
            }
        }
    }
    #[doc = "Parses a `Range` header value into `out`, returning the number of specs written."]
    #[inline(always)]
    pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
        if input.len() >= 8 && ((crate::simd::read_le_u64(input, 0) & 0x0000_FFFF_FFFF_FFFF) | 0x0000_0020_2020_2020) == u64::from_le_bytes(*b"bytes=\0\0") {
            #[cfg(target_arch = "x86_64")]
            if input.len() >= 20 {
                return match crate::simd::parse_byte_ranges_fast_x86(input, out) {
                    Ok(n) => Ok(n),
                    Err((at, cnt)) => parse_byte_ranges_slow(input, at, cnt, out),
                };
            }
            return match parse_byte_ranges_short(input, out) {
                Some(n) => Ok(n),
                None => parse_byte_ranges_slow(input, 0, 0, out),
            };
        }
        parse_byte_ranges_slow(input, 0, 0, out)
    }
    #[doc = "Parses an RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date)."]
    #[inline]
    pub fn parse_if_range(input: &[u8]) -> Result<IfRange<'_>, RangeError> {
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
    #[doc = "Resolves parsed `specs` against `entity_len` into `out`, returning the satisfiable count."]
    #[inline]
    pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
        let mut n = 0;
        for &spec in specs {
            if let Some(r) = spec.resolve(entity_len) {
                ensure!(n < out.len(), RangeError::TooManyRanges);
                out[n] = r;
                n += 1;
            }
        }
        Ok(n)
    }
    #[inline(always)]
    fn coalesce_sorted(s: &mut [ResolvedByteRange], max_overlaps: Option<usize>) -> Result<usize, RangeError> {
        if s.len() <= 1 {
            return Ok(s.len());
        }
        if !s.windows(2).all(|w| (w[0].start, w[0].end) <= (w[1].start, w[1].end)) {
            s.sort_unstable_by_key(|r| (r.start, r.end));
        }
        let (mut w, mut overlaps) = (0usize, 0usize);
        for i in 1..s.len() {
            let r = s[i];
            if r.start <= s[w].end {
                if let Some(lim) = max_overlaps {
                    overlaps += 1;
                    ensure!(overlaps <= lim, RangeError::TooManyOverlaps);
                }
                s[w].end = s[w].end.max(r.end);
            } else if r.start == s[w].end.saturating_add(1) {
                s[w].end = r.end;
            } else {
                w += 1;
                s[w] = r;
            }
        }
        Ok(w + 1)
    }
    #[doc = "Sorts and coalesces overlapping or adjacent resolved byte ranges in place (dropping empty/inverted ranges)."]
    pub fn coalesce_byte_ranges(ranges: &mut [ResolvedByteRange]) -> usize {
        let mut v = 0usize;
        for i in 0..ranges.len() {
            if !ranges[i].is_empty() {
                ranges[v] = ranges[i];
                v += 1;
            }
        }
        coalesce_sorted(&mut ranges[..v], None).unwrap_or(v)
    }
    #[doc = "Resolves and coalesces `specs` against `entity_len` into `out`, rejecting when overlapping ranges exceed `max_overlaps`."]
    pub fn resolve_byte_ranges_coalesced(specs: &[ByteRangeSpec], entity_len: u64, max_overlaps: usize, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
        let n = resolve_byte_ranges(specs, entity_len, out)?;
        coalesce_sorted(&mut out[..n], Some(max_overlaps))
    }
}

/// Zero-allocation `no_std` RFC 9110 / RFC 9111 conditional and caching header parsers and evaluators:
/// **HTTP-date** (`IMF-fixdate` / `obs-date`), **ETag** (`EntityTag`, `If-Match`, `If-None-Match`), and **Cache-Control** directives.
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
    use crate::ensure;
    use core::fmt;
    use marbhttp_header_secure::trim_ows;

    def_err_enum!(#[doc = "Errors returned when parsing HTTP-date, ETag, Cache-Control, Vary, Age, or Retry-After header values."] pub enum CondError { InvalidDate => "invalid HTTP-date", InvalidETag => "invalid entity-tag", InvalidCacheControl => "invalid Cache-Control directive", InvalidVary => "invalid Vary header", InvalidAge => "invalid Age header", InvalidRetryAfter => "invalid Retry-After header" });
    #[doc = "Parsed RFC 9110 §5.6.7 HTTP-date in GMT/UTC."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct HttpDate {
        #[doc = "Four-digit Gregorian year (`0000`..=`9999`)."]
        pub year: u16,
        #[doc = "Month of year (`1`..=`12`)."]
        pub month: u8,
        #[doc = "Day of month (`1`..=`31`)."]
        pub day: u8,
        #[doc = "Hour of day (`0`..=`23`)."]
        pub hour: u8,
        #[doc = "Minute of hour (`0`..=`59`)."]
        pub minute: u8,
        #[doc = "Second of minute (`0`..=`60`, allowing leap second `60` per RFC 9110)."]
        pub second: u8,
    }
    const DAYS_4_INIT: [[u8; 4]; 7] = [*b"Sun,", *b"Mon,", *b"Tue,", *b"Wed,", *b"Thu,", *b"Fri,", *b"Sat,"];
    const MONTHS_4_INIT: [[u8; 4]; 12] = [*b"Jan ", *b"Feb ", *b"Mar ", *b"Apr ", *b"May ", *b"Jun ", *b"Jul ", *b"Aug ", *b"Sep ", *b"Oct ", *b"Nov ", *b"Dec "];
    static DAYS_4: [[u8; 4]; 7] = DAYS_4_INIT;
    static MONTHS_4: [[u8; 4]; 12] = MONTHS_4_INIT;
    #[inline(always)]
    const fn day_hash(b0: u8, b1: u8) -> usize {
        ((b0 as usize).wrapping_add((b1 as usize).wrapping_mul(14)) >> 1) & 7
    }
    #[inline(always)]
    const fn month_hash(b1: u8, b2: u8) -> usize {
        (((b1 as usize) << 1).wrapping_add((b2 as usize).wrapping_mul(11)) >> 1) & 15
    }
    static DAY_LUT: [u32; 8] = {
        let (mut lut, mut i) = ([0u32; 8], 0usize);
        while i < 7 {
            let (b0, b1, b2) = (DAYS_4_INIT[i][0], DAYS_4_INIT[i][1], DAYS_4_INIT[i][2]);
            let h = day_hash(b0, b1);
            assert!(lut[h] == 0);
            lut[h] = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | 0x0100_0000;
            i += 1;
        }
        lut
    };
    static MONTH_LUT: [u32; 16] = {
        let (mut lut, mut i) = ([0u32; 16], 0usize);
        while i < 12 {
            let (b0, b1, b2) = (MONTHS_4_INIT[i][0], MONTHS_4_INIT[i][1], MONTHS_4_INIT[i][2]);
            let h = month_hash(b1, b2);
            assert!(lut[h] == 0);
            lut[h] = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | (((i as u32) + 1) << 24);
            i += 1;
        }
        lut
    };
    #[inline(always)]
    fn is_day3(b: &[u8]) -> bool {
        DAY_LUT[day_hash(b[0], b[1])] == ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | 0x0100_0000)
    }
    #[inline(always)]
    fn dec2(b: &[u8]) -> Option<u8> {
        let (d0, d1) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'));
        (d0 <= 9 && d1 <= 9).then(|| d0 * 10 + d1)
    }
    #[inline(always)]
    fn dec4(b: &[u8]) -> Option<u16> {
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_sub(0x3030_3030);
        (((w | w.wrapping_add(0x0606_0606)) & 0xf0f0_f0f0) == 0).then(|| crate::range::swar_dec4_le(w) as u16)
    }
    #[inline(always)]
    fn parse_month(b: &[u8]) -> Option<u8> {
        let e = MONTH_LUT[month_hash(b[1], b[2])];
        ((e & 0x00ff_ffff) == ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16))).then_some((e >> 24) as u8)
    }
    #[inline(always)]
    fn days_in_month(y: u16, m: u8) -> u8 {
        match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => 28 + u8::from((y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)),
            _ => 0,
        }
    }
    #[inline(always)]
    fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
        let w = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        if (w & 0x0000_ff00_00ff_0000) != 0x0000_3a00_003a_0000 {
            return None;
        }
        let d = ((w & !0x0000_ff00_00ff_0000) | 0x0000_3000_0030_0000).wrapping_sub(0x3030_3030_3030_3030);
        if ((d | d.wrapping_add(0x0606_0606_0606_0606)) & 0xf0f0_f0f0_f0f0_f0f0) != 0 {
            return None;
        }
        let (h, m, s) = (((d & 0xf) * 10 + ((d >> 8) & 0xf)) as u8, (((d >> 24) & 0xf) * 10 + ((d >> 32) & 0xf)) as u8, (((d >> 48) & 0xf) * 10 + ((d >> 56) & 0xf)) as u8);
        (h <= 23 && m <= 59 && s <= 60).then_some((h, m, s))
    }
    #[inline(always)]
    fn build_date(year: u16, month: u8, day: u8, (hour, minute, second): (u8, u8, u8)) -> Result<HttpDate, CondError> {
        ensure!(day >= 1 && (day <= 28 || day <= days_in_month(year, month)), CondError::InvalidDate);
        Ok(HttpDate { year, month, day, hour, minute, second })
    }
    #[inline(always)]
    fn civil_era_doe(year: u16, m: u8, d: u8) -> (u32, u32) {
        let y = (year as u32) + 400 - u32::from(m <= 2);
        let (era, yoe) = (y / 400, y % 400);
        (era, yoe * 365 + yoe / 4 - yoe / 100 + (153 * (if m > 2 { m - 3 } else { m + 9 }) as u32 + 2) / 5 + d as u32 - 1)
    }
    impl HttpDate {
        #[doc = "Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`)."]
        #[inline]
        pub fn parse(input: &[u8]) -> Result<Self, CondError> {
            parse_http_date(input)
        }
        #[doc = "Constructs an [`HttpDate`] from signed Unix timestamp seconds since `1970-01-01T00:00:00Z` in O(1), returning `None` outside `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z`."]
        #[inline]
        pub const fn from_unix_secs(secs: i64) -> Option<Self> {
            if secs < -62_167_219_200 || secs > 253_402_300_799 {
                return None;
            }
            let (z, tod) = ((secs.div_euclid(86_400) + 865_565) as u32, secs.rem_euclid(86_400) as u32);
            let (era, doe) = (z / 146_097, z % 146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
            let year = (yoe + era * 400 + if month <= 2 { 1 } else { 0 } - 400) as u16;
            Some(Self { year, month, day: (doy - (153 * mp + 2) / 5 + 1) as u8, hour: (tod / 3_600) as u8, minute: ((tod % 3_600) / 60) as u8, second: (tod % 60) as u8 })
        }
        #[cfg(feature = "std")]
        #[doc = "Converts a `std::time::SystemTime` to an [`HttpDate`] (truncating sub-second precision), returning `None` if outside `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z`."]
        #[inline]
        pub fn from_system_time(time: std::time::SystemTime) -> Option<Self> {
            Self::from_unix_secs(match time.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => i64::try_from(d.as_secs()).ok()?,
                Err(e) => {
                    let d = e.duration();
                    i64::try_from(d.as_secs()).ok()?.checked_add(i64::from(d.subsec_nanos() != 0))?.checked_neg()?
                }
            })
        }
        #[cfg(feature = "std")]
        #[doc = "Converts this [`HttpDate`] to a `std::time::SystemTime`, returning `None` if invalid or out of platform `SystemTime` range."]
        #[inline]
        pub fn to_system_time(self) -> Option<std::time::SystemTime> {
            if !self.is_valid() {
                return None;
            }
            let secs = self.to_unix_secs();
            if secs >= 0 {
                std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs as u64))
            } else {
                std::time::UNIX_EPOCH.checked_sub(std::time::Duration::from_secs(secs.unsigned_abs()))
            }
        }
        #[doc = "Converts this UTC date/time to signed Unix timestamp seconds since `1970-01-01T00:00:00Z` in O(1)."]
        #[inline]
        pub fn to_unix_secs(self) -> i64 {
            let (era, doe) = civil_era_doe(self.year, self.month, self.day);
            ((era as i64) * 146_097 + (doe as i64) - 865_565) * 86_400 + self.hour as i64 * 3_600 + self.minute as i64 * 60 + self.second as i64
        }
        #[inline(always)]
        fn is_valid(self) -> bool {
            self.year <= 9999 && (1..=12).contains(&self.month) && self.day >= 1 && (self.day <= 28 || self.day <= days_in_month(self.year, self.month)) && self.hour <= 23 && self.minute <= 59 && self.second <= 60
        }
        #[inline(always)]
        fn format_array(self) -> Option<[u8; 29]> {
            if !self.is_valid() {
                return None;
            }
            #[inline(always)]
            const fn d2(v: u8) -> [u8; 2] {
                let i = (v as usize) * 2;
                [crate::range::DEC_PAIRS[i], crate::range::DEC_PAIRS[i + 1]]
            }
            let (day4, mon4) = (DAYS_4[((civil_era_doe(self.year, self.month, self.day).1 + 3) % 7) as usize], MONTHS_4[((self.month - 1) as usize).min(11)]);
            let (d, y_hi, y_lo, h, m, s) = (d2(self.day), d2((self.year / 100) as u8), d2((self.year % 100) as u8), d2(self.hour), d2(self.minute), d2(self.second));
            Some([
                day4[0], day4[1], day4[2], day4[3], b' ', d[0], d[1], b' ', mon4[0], mon4[1], mon4[2], mon4[3], y_hi[0], y_hi[1], y_lo[0], y_lo[1], b' ', h[0], h[1], b':', m[0], m[1], b':', s[0], s[1], b' ', b'G', b'M',
                b'T',
            ])
        }
        #[doc = "Encodes this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `out`."]
        #[inline]
        pub fn encode<S: crate::ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
            out.try_extend_from_slice(&self.format_array().ok_or(crate::SinkOverflow)?)?;
            Ok(29)
        }
        #[doc = "Formats this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `buf`, returning `None` if `buf.len() < 29` or any field is invalid."]
        #[inline]
        pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
            let mut sink = crate::SliceSink::new(buf);
            self.encode(&mut sink).ok()?;
            // SAFETY: `encode` writes only ASCII day/month names, decimal digits, spaces, colons, and " GMT".
            Some(unsafe { crate::simd::ascii_str_unchecked(sink.into_written()) })
        }
    }
    crate::impl_typed_header!(HttpDate, CondError, Date, copy);
    impl fmt::Display for HttpDate {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let arr = self.format_array().ok_or(fmt::Error)?;
            // SAFETY: `arr` contains only ASCII day/month names, decimal digits, spaces, colons, and " GMT".
            f.write_str(unsafe { crate::simd::ascii_str_unchecked(&arr) })
        }
    }
    #[doc = "Parsed RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum RetryAfter {
        #[doc = "Relative delay in non-negative integer seconds (`delay-seconds`)."]
        DelaySeconds(u64),
        #[doc = "Absolute retry timestamp (`HTTP-date`)."]
        Date(HttpDate),
    }
    impl RetryAfter {
        #[doc = "Parses an RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)."]
        #[inline]
        pub fn parse(input: &[u8]) -> Result<Self, CondError> {
            parse_retry_after(input)
        }
        #[doc = "Encodes this `Retry-After` value into `out` without allocation."]
        #[inline]
        pub fn encode<S: crate::ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
            match self {
                Self::DelaySeconds(s) => crate::range::write_u64_dec_sink(s, out),
                Self::Date(d) => d.encode(out),
            }
        }
        #[doc = "Formats this `Retry-After` value into `buf` without allocation, returning `None` if `buf` is too small or an inner [`HttpDate`] is invalid."]
        #[inline]
        pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
            let mut sink = crate::SliceSink::new(buf);
            self.encode(&mut sink).ok()?;
            // SAFETY: `encode` writes only ASCII digits or canonical IMF-fixdate bytes.
            Some(unsafe { crate::simd::ascii_str_unchecked(sink.into_written()) })
        }
    }
    crate::impl_typed_header!(RetryAfter, CondError, RetryAfter, copy);
    impl fmt::Display for RetryAfter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {
                Self::DelaySeconds(s) => {
                    let mut buf = [core::mem::MaybeUninit::<u8>::uninit(); 20];
                    let n = crate::range::write_u64_dec_uninit(s, &mut buf).ok_or(fmt::Error)?;
                    // SAFETY: `write_u64_dec_uninit` initialized `buf[..n]` with ASCII digits `'0'..='9'`.
                    f.write_str(unsafe { crate::simd::ascii_str_unchecked(crate::simd::assume_init_slice(&buf, n)) })
                }
                Self::Date(d) => d.fmt(f),
            }
        }
    }
    #[doc = "Parses an RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)."]
    #[inline]
    pub fn parse_retry_after(input: &[u8]) -> Result<RetryAfter, CondError> {
        let b = trim_ows(input);
        ensure!(!b.is_empty(), CondError::InvalidRetryAfter);
        if b[0].is_ascii_digit() {
            return marbhttp_header_secure::parse_content_length(b).map(RetryAfter::DelaySeconds).ok_or(CondError::InvalidRetryAfter);
        }
        parse_http_date(b).map(RetryAfter::Date).map_err(|_| CondError::InvalidRetryAfter)
    }
    #[doc = "Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`)."]
    #[inline]
    pub fn parse_http_date(input: &[u8]) -> Result<HttpDate, CondError> {
        let b = trim_ows(input);
        if b.len() == 29
            && ((u16::from_le_bytes([b[3], b[4]]) ^ u16::from_le_bytes(*b", ")) as u32
                | ((b[7] ^ b' ') | (b[11] ^ b' ') | (b[16] ^ b' ')) as u32
                | (u32::from_le_bytes([b[25], b[26], b[27], b[28]]) ^ u32::from_le_bytes(*b" GMT")))
                == 0
        {
            ensure!(is_day3(b), CondError::InvalidDate);
            return build_date(
                dec4(&b[12..16]).ok_or(CondError::InvalidDate)?,
                parse_month(&b[8..11]).ok_or(CondError::InvalidDate)?,
                dec2(&b[5..7]).ok_or(CondError::InvalidDate)?,
                parse_hms(&b[17..25]).ok_or(CondError::InvalidDate)?,
            );
        }
        parse_http_date_obs(b)
    }
    #[cold]
    #[inline(never)]
    fn parse_http_date_obs(b: &[u8]) -> Result<HttpDate, CondError> {
        if b.len() == 24 && b[3] == b' ' && b[7] == b' ' && b[10] == b' ' && b[19] == b' ' {
            ensure!(is_day3(b), CondError::InvalidDate);
            let day = if b[8] == b' ' {
                let d1 = b[9].wrapping_sub(b'0');
                ensure!(d1 <= 9, CondError::InvalidDate);
                d1
            } else {
                dec2(&b[8..10]).ok_or(CondError::InvalidDate)?
            };
            return build_date(dec4(&b[20..24]).ok_or(CondError::InvalidDate)?, parse_month(&b[4..7]).ok_or(CondError::InvalidDate)?, day, parse_hms(&b[11..19]).ok_or(CondError::InvalidDate)?);
        }
        let comma = b.len().checked_sub(24).ok_or(CondError::InvalidDate)?;
        ensure!(b[comma] == b',' && matches!(&b[..comma], b"Sunday" | b"Monday" | b"Tuesday" | b"Wednesday" | b"Thursday" | b"Friday" | b"Saturday"), CondError::InvalidDate);
        let r = &b[comma + 1..];
        ensure!(r.len() == 23 && r[0] == b' ' && r[3] == b'-' && r[7] == b'-' && r[10] == b' ' && &r[19..23] == b" GMT", CondError::InvalidDate);
        let y2 = dec2(&r[8..10]).ok_or(CondError::InvalidDate)? as u16;
        build_date(if y2 >= 70 { 1900 + y2 } else { 2000 + y2 }, parse_month(&r[4..7]).ok_or(CondError::InvalidDate)?, dec2(&r[1..3]).ok_or(CondError::InvalidDate)?, parse_hms(&r[11..19]).ok_or(CondError::InvalidDate)?)
    }
    #[doc = "Parsed RFC 9110 §8.8.3 HTTP `ETag` (`\"opaque-tag\"` or `W/\"opaque-tag\"`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct EntityTag<'a> {
        #[doc = "`true` if prefixed with `W/` (weak validator)."]
        pub weak: bool,
        #[doc = "Unquoted opaque-tag bytes (guaranteed valid `etagc` bytes)."]
        pub tag: &'a [u8],
    }
    impl<'a> EntityTag<'a> {
        #[doc = "Parses a single `ETag` value (trimmed of OWS)."]
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CondError> {
            parse_etag(input)
        }
        #[doc = "RFC 9110 §8.8.3.2 strong comparison: both tags must be strong and byte-equal."]
        #[inline(always)]
        pub fn strong_eq(&self, other: &Self) -> bool {
            !self.weak && !other.weak && self.tag == other.tag
        }
        #[doc = "RFC 9110 §8.8.3.2 weak comparison: opaque-tags are byte-equal regardless of weakness."]
        #[inline(always)]
        pub fn weak_eq(&self, other: &Self) -> bool {
            self.tag == other.tag
        }
        #[inline]
        fn format_into_uninit(&self, dst: &mut [core::mem::MaybeUninit<u8>]) -> Option<usize> {
            if crate::simd::find_etag_stop(self.tag, 0).is_some() {
                return None;
            }
            let pfx: &[u8] = if self.weak { b"W/\"" } else { b"\"" };
            let total = self.tag.len().checked_add(pfx.len() + 1)?;
            let out = dst.get_mut(..total)?;
            // SAFETY: `out.len() == total`; `pfx`, `self.tag`, and `b'"'` initialize `out[..total]`.
            unsafe {
                let p = out.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(pfx.as_ptr(), p, pfx.len());
                core::ptr::copy_nonoverlapping(self.tag.as_ptr(), p.add(pfx.len()), self.tag.len());
                *p.add(total - 1) = b'"';
            }
            Some(total)
        }
        #[doc = "Encodes this `ETag` (`\"tag\"` or `W/\"tag\"`) into `out` without allocation, returning `Err(SinkOverflow)` if `out` overflows or `self.tag` contains invalid `etagc` bytes."]
        #[inline]
        pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
            if crate::simd::find_etag_stop(self.tag, 0).is_some() {
                return Err(crate::SinkOverflow);
            }
            let pfx: &[u8] = if self.weak { b"W/\"" } else { b"\"" };
            let total = self.tag.len().checked_add(pfx.len() + 1).ok_or(crate::SinkOverflow)?;
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                dst[..pfx.len()].copy_from_slice(pfx);
                dst[pfx.len()..pfx.len() + self.tag.len()].copy_from_slice(self.tag);
                dst[total - 1] = b'"';
                return Ok(total);
            }
            if out.is_unbounded() {
                out.reserve(total);
            }
            let start = out.len();
            if out.try_extend_from_slice(pfx).is_err() || out.try_extend_from_slice(self.tag).is_err() || out.try_push(b'"').is_err() {
                out.truncate(start);
                return Err(crate::SinkOverflow);
            }
            Ok(total)
        }
        #[doc = "Encodes this `ETag` (`\"tag\"` or `W/\"tag\"`) into `dst` without allocation, returning `None` if `dst` is too small or `self.tag` contains invalid `etagc` bytes."]
        #[inline]
        pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
            self.format_into_uninit(crate::simd::slice_as_uninit_mut(dst))
        }
    }
    crate::impl_typed_header!(EntityTag<'a>, CondError, ETag);
    impl fmt::Display for EntityTag<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if crate::simd::find_etag_stop(self.tag, 0).is_some() {
                return Err(fmt::Error);
            }
            let tag_str = core::str::from_utf8(self.tag).map_err(|_| fmt::Error)?;
            f.write_str(if self.weak { "W/\"" } else { "\"" })?;
            f.write_str(tag_str)?;
            f.write_str("\"")
        }
    }
    #[inline(always)]
    fn parse_etag_from(b: &[u8], i: usize) -> Result<(EntityTag<'_>, usize), CondError> {
        let (weak, start) = if i + 3 <= b.len() && b[i] == b'W' && b[i + 1] == b'/' { (true, i + 2) } else { (false, i) };
        ensure!(b.get(start) == Some(&b'"'), CondError::InvalidETag);
        let pos = crate::simd::find_etag_stop(b, start + 1).ok_or(CondError::InvalidETag)?;
        ensure!(b[pos] == b'"', CondError::InvalidETag);
        Ok((EntityTag { weak, tag: &b[start + 1..pos] }, pos + 1))
    }
    #[doc = "Parses a single RFC 9110 §8.8.3 `ETag` header value."]
    #[inline]
    pub fn parse_etag(input: &[u8]) -> Result<EntityTag<'_>, CondError> {
        let b = trim_ows(input);
        let (et, end) = parse_etag_from(b, 0)?;
        ensure!(end == b.len(), CondError::InvalidETag);
        Ok(et)
    }
    #[doc = "Zero-allocation iterator over entity-tags in a comma-separated `If-Match` / `If-None-Match` header value."]
    #[derive(Clone, Debug)]
    pub struct EntityTagListIter<'a> {
        rest: &'a [u8],
        done: bool,
    }
    impl<'a> Iterator for EntityTagListIter<'a> {
        type Item = Result<EntityTag<'a>, CondError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done {
                return None;
            }
            let (b, len, i) = (self.rest, self.rest.len(), crate::skip_ows_sep(self.rest, 0, b','));
            if i == len {
                self.done = true;
                return None;
            }
            match parse_etag_from(b, i) {
                Ok((et, ni)) => {
                    let i = crate::skip_ows(b, ni);
                    if i == len {
                        (self.done, self.rest) = (true, b"");
                    } else if b[i] == b',' {
                        self.rest = &b[i + 1..];
                    } else {
                        self.done = true;
                        return Some(Err(CondError::InvalidETag));
                    }
                    Some(Ok(et))
                }
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            }
        }
    }
    impl core::iter::FusedIterator for EntityTagListIter<'_> {}
    #[doc = "Parses a comma-separated list of entity-tags (excluding `*`) into a zero-allocation iterator."]
    #[inline]
    pub fn parse_etag_list(input: &[u8]) -> EntityTagListIter<'_> {
        EntityTagListIter { rest: input, done: false }
    }
    #[inline(never)]
    fn eval_etag_precond(header: &[u8], current: Option<&EntityTag<'_>>, strong: bool) -> Result<bool, CondError> {
        let b = trim_ows(header);
        ensure!(!b.is_empty(), CondError::InvalidETag);
        if b == b"*" {
            return Ok(if strong { current.is_some() } else { current.is_none() });
        }
        let (mut saw_any, mut matched) = (false, false);
        for res in parse_etag_list(b) {
            let et = res?;
            saw_any = true;
            if !matched
                && let Some(cur) = current
                && (!strong || (!cur.weak && !et.weak))
                && cur.tag == et.tag
            {
                matched = true;
            }
        }
        ensure!(saw_any, CondError::InvalidETag);
        Ok(if strong { matched } else { !matched })
    }
    #[doc = "Evaluates RFC 9110 §13.1.1 `If-Match` precondition against `current` (`Ok(true)` = proceed, `Ok(false)` = `412`)."]
    #[inline]
    pub fn if_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> {
        eval_etag_precond(header, current, true)
    }
    #[doc = "Evaluates RFC 9110 §13.1.2 `If-None-Match` precondition against `current` (`Ok(true)` = proceed, `Ok(false)` = `304`/`412`)."]
    #[inline]
    pub fn if_none_match(header: &[u8], current: Option<&EntityTag<'_>>) -> Result<bool, CondError> {
        eval_etag_precond(header, current, false)
    }
    #[doc = "Evaluates RFC 9110 §13.1.3 `If-Modified-Since` against `last_modified` (`Ok(true)` = modified / proceed, `Ok(false)` = `304`)."]
    #[inline]
    pub fn if_modified_since(header: &[u8], last_modified: HttpDate) -> Result<bool, CondError> {
        Ok(last_modified > parse_http_date(header)?)
    }
    #[doc = "Evaluates RFC 9110 §13.1.4 `If-Unmodified-Since` against `last_modified` (`Ok(true)` = unmodified / proceed, `Ok(false)` = `412`)."]
    #[inline]
    pub fn if_unmodified_since(header: &[u8], last_modified: HttpDate) -> Result<bool, CondError> {
        Ok(last_modified <= parse_http_date(header)?)
    }
    #[doc = "Evaluates RFC 9110 §13.1.5 `If-Range` against strong `etag` or exact `last_modified` (`Ok(true)` = process `Range`, `Ok(false)` = send full representation)."]
    #[inline]
    pub fn if_range(header: &[u8], etag: Option<&EntityTag<'_>>, last_modified: Option<HttpDate>) -> Result<bool, CondError> {
        let b = trim_ows(header);
        ensure!(!b.is_empty(), CondError::InvalidDate);
        if b[0] == b'"' || b.starts_with(b"W/") {
            let et = parse_etag(b)?;
            return Ok(etag.is_some_and(|cur| cur.strong_eq(&et)));
        }
        Ok(last_modified == Some(parse_http_date(b)?))
    }
    #[doc = "Outcome of RFC 9110 §13.2.2 conditional request precondition evaluation."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PreconditionResult {
        #[doc = "All preconditions passed; perform the requested action (or ignore `Range` if `If-Range` did not match)."]
        Proceed,
        #[doc = "All preconditions passed and `If-Range` matched (or was absent) for a `GET` range request (`206 Partial Content`)."]
        ProcessRange,
        #[doc = "Precondition failed for `GET`/`HEAD`; respond `304 Not Modified`."]
        NotModified,
        #[doc = "Precondition failed; respond `412 Precondition Failed`."]
        PreconditionFailed,
    }
    #[doc = "Request precondition header values supplied to [`evaluate_preconditions`]."]
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Preconditions<'a> {
        #[doc = "Raw `If-Match` header value, if present."]
        pub if_match: Option<&'a [u8]>,
        #[doc = "Raw `If-Unmodified-Since` header value, if present."]
        pub if_unmodified_since: Option<&'a [u8]>,
        #[doc = "Raw `If-None-Match` header value, if present."]
        pub if_none_match: Option<&'a [u8]>,
        #[doc = "Raw `If-Modified-Since` header value, if present."]
        pub if_modified_since: Option<&'a [u8]>,
        #[doc = "Raw `If-Range` header value, if present."]
        pub if_range: Option<&'a [u8]>,
        #[doc = "`true` if the request includes a `Range` header field."]
        pub has_range: bool,
    }
    #[doc = "Evaluates RFC 9110 §13.2.2 conditional request preconditions in exact 5-step precedence order."]
    #[inline]
    pub fn evaluate_preconditions(method: crate::Method, headers: &Preconditions<'_>, etag: Option<&EntityTag<'_>>, last_modified: Option<HttpDate>) -> Result<PreconditionResult, CondError> {
        if let Some(im) = headers.if_match {
            if !if_match(im, etag)? {
                return Ok(PreconditionResult::PreconditionFailed);
            }
        } else if let (Some(ius), Some(lm)) = (headers.if_unmodified_since, last_modified)
            && let Ok(false) = if_unmodified_since(ius, lm)
        {
            return Ok(PreconditionResult::PreconditionFailed);
        }
        let is_get_head = matches!(method, crate::Method::Get | crate::Method::Head);
        if let Some(inm) = headers.if_none_match {
            if !if_none_match(inm, etag)? {
                return Ok(if is_get_head { PreconditionResult::NotModified } else { PreconditionResult::PreconditionFailed });
            }
        } else if is_get_head
            && let (Some(ims), Some(lm)) = (headers.if_modified_since, last_modified)
            && let Ok(false) = if_modified_since(ims, lm)
        {
            return Ok(PreconditionResult::NotModified);
        }
        if method == crate::Method::Get && headers.has_range && headers.if_range.is_none_or(|ir| matches!(if_range(ir, etag, last_modified), Ok(true))) {
            return Ok(PreconditionResult::ProcessRange);
        }
        Ok(PreconditionResult::Proceed)
    }
    #[doc = "Parsed zero-allocation RFC 9110 §12.5.5 `Vary` header value."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Vary<'a> {
        #[doc = "Wildcard `*`: response varies on unenumerated factors."]
        Any,
        #[doc = "Validated comma-separated list of HTTP header field-names."]
        Fields(&'a [u8]),
    }
    crate::def_token_list_iter!("Zero-allocation iterator over header field-names in a [`Vary`] header value.", VaryIter);
    impl<'a> Vary<'a> {
        #[doc = "Parses an RFC 9110 §12.5.5 `Vary` header value."]
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CondError> {
            parse_vary(input)
        }
        #[doc = "Returns `true` if `Vary` contains `*`."]
        #[inline(always)]
        pub const fn is_any(&self) -> bool {
            matches!(*self, Self::Any)
        }
        #[doc = "Returns a zero-allocation iterator over listed field-names (empty for [`Vary::Any`])."]
        #[inline(always)]
        pub const fn iter(&self) -> VaryIter<'a> {
            VaryIter(crate::TokenListIter::new(match *self {
                Self::Any => b"",
                Self::Fields(b) => b,
            }))
        }
        #[doc = "Returns `true` if `self` is [`Vary::Any`] or lists `header_name` (ASCII case-insensitive)."]
        #[inline]
        pub fn contains(&self, header_name: &[u8]) -> bool {
            self.is_any() || self.iter().any(|f| crate::simd::eq_ci(f, header_name))
        }
        #[doc = "Encodes this `Vary` header value into `out` without allocation."]
        #[inline]
        pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
            match *self {
                Self::Any => {
                    out.try_push(b'*')?;
                    Ok(1)
                }
                Self::Fields(b) => crate::encode_raw_token_list(b, out),
            }
        }
        #[doc = "Formats this `Vary` header value into `dst` without allocation, returning `None` if `dst` is too small."]
        #[inline]
        pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
            match *self {
                Self::Any => {
                    *dst.first_mut()? = b'*';
                    Some(1)
                }
                Self::Fields(b) => crate::format_raw_token_list_uninit(b, crate::simd::slice_as_uninit_mut(dst)),
            }
        }
    }
    crate::impl_typed_header!(Vary<'a>, CondError, Vary);
    impl fmt::Display for Vary<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {
                Self::Any => f.write_str("*"),
                Self::Fields(b) => crate::display_raw_token_list(b, f),
            }
        }
    }
    #[doc = "Parses an RFC 9110 §12.5.5 `Vary` header value (`*` or comma-separated header field-names)."]
    #[inline]
    pub fn parse_vary(input: &[u8]) -> Result<Vary<'_>, CondError> {
        let (b, count, any) = crate::validate_token_list(input, CondError::InvalidVary)?;
        ensure!(count > 0, CondError::InvalidVary);
        Ok(if any { Vary::Any } else { Vary::Fields(b) })
    }
    #[doc = "Parses an RFC 9111 §5.1 `Age` delta-seconds header value, clamping overflow to `u32::MAX`."]
    #[inline]
    pub fn parse_age(input: &[u8]) -> Result<u32, CondError> {
        parse_delta_seconds(trim_ows(input)).ok_or(CondError::InvalidAge)
    }
    #[doc = "Encodes an RFC 9111 §5.1 `Age` delta-seconds value into `out` without allocation."]
    #[inline]
    pub fn encode_age<S: crate::ByteSink + ?Sized>(age: u32, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        crate::range::write_u64_dec_sink(age as u64, out)
    }
    #[doc = "Formats an RFC 9111 §5.1 `Age` delta-seconds value into `dst` without allocation."]
    #[inline]
    pub fn format_age_into(age: u32, dst: &mut [u8]) -> Option<usize> {
        crate::range::write_u64_dec(age as u64, dst)
    }
    #[doc = "Compact, zero-allocation parsed RFC 9111 §5.2 `Cache-Control` directives."]
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct CacheControl {
        flags: u16,
        #[doc = "`max-age=<delta-seconds>` directive."]
        pub max_age: Option<u32>,
        #[doc = "`s-maxage=<delta-seconds>` directive."]
        pub s_maxage: Option<u32>,
        #[doc = "Optional `<delta-seconds>` argument to `max-stale` (use [`Self::has_max_stale`] to detect bare `max-stale`)."]
        pub max_stale: Option<u32>,
        #[doc = "`min-fresh=<delta-seconds>` directive."]
        pub min_fresh: Option<u32>,
        #[doc = "`stale-while-revalidate=<delta-seconds>` directive (RFC 5861)."]
        pub stale_while_revalidate: Option<u32>,
        #[doc = "`stale-if-error=<delta-seconds>` directive (RFC 5861)."]
        pub stale_if_error: Option<u32>,
    }
    macro_rules! cc_flag_fns { ($($doc:literal, $fn:ident / $with:ident => $bit:ident = $val:expr),* $(,)?) => { $(const $bit: u16 = $val;)* impl CacheControl {
                #[doc = "Parses an RFC 9111 §5.2 `Cache-Control` header value."] #[inline] pub fn parse(input: &[u8]) -> Result<Self, CondError> { parse_cache_control(input) }
                $(#[doc = $doc] #[inline(always)] pub const fn $fn(self) -> bool { (self.flags & $bit) != 0 }
                #[doc = "Consuming builder setter for the corresponding `Cache-Control` flag directive."] #[inline(always)] pub const fn $with(mut self, value: bool) -> Self { if value { self.flags |= $bit; } else { self.flags &= !$bit; } self })*
                #[doc = "Merges directives from another `Cache-Control` header (flags OR'd, later delta-seconds override if present)."] #[inline] pub fn merge(&mut self, other: Self) { self.flags |= other.flags; (self.max_age, self.s_maxage, self.min_fresh, self.stale_while_revalidate, self.stale_if_error) = (other.max_age.or(self.max_age), other.s_maxage.or(self.s_maxage), other.min_fresh.or(self.min_fresh), other.stale_while_revalidate.or(self.stale_while_revalidate), other.stale_if_error.or(self.stale_if_error)); self.max_stale = if other.has_max_stale() { other.max_stale } else { other.max_stale.or(self.max_stale) }; }
                #[inline] fn write_directives<E>(&self, mut push: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> { let mut first = true;
                    macro_rules! emit_sep { () => { if !first { push(b", ")?; } first = false; }; }
                    if self.flags != 0 {
                        for (bit, name) in [(CC_PUBLIC, b"public".as_slice()), (CC_PRIVATE, b"private"), (CC_NO_CACHE, b"no-cache"), (CC_NO_STORE, b"no-store"), (CC_NO_TRANSFORM, b"no-transform"), (CC_ONLY_IF_CACHED, b"only-if-cached"), (CC_MUST_REVALIDATE, b"must-revalidate"), (CC_PROXY_REVALIDATE, b"proxy-revalidate"), (CC_IMMUTABLE, b"immutable"), (CC_MUST_UNDERSTAND, b"must-understand")] {
                            if (self.flags & bit) != 0 { emit_sep!(); push(name)?; } } } let mut tmp = [0u8; 20];
                    if let Some(v) = self.max_stale { emit_sep!(); push(b"max-stale=")?; if let Some(n) = crate::range::write_u64_dec(v as u64, &mut tmp) { push(&tmp[..n])?; } } else if self.has_max_stale() { emit_sep!(); push(b"max-stale")?; }
                    for (val, pfx) in [(self.max_age, b"max-age=".as_slice()), (self.s_maxage, b"s-maxage="), (self.min_fresh, b"min-fresh="), (self.stale_while_revalidate, b"stale-while-revalidate="), (self.stale_if_error, b"stale-if-error=")] {
                        if let Some(v) = val { emit_sep!(); push(pfx)?; if let Some(n) = crate::range::write_u64_dec(v as u64, &mut tmp) { push(&tmp[..n])?; } } } Ok(()) }
                #[inline(never)] fn encode_dyn(&self, out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> { let s = out.len(); if self.write_directives(|x| out.try_extend_from_slice(x)).is_err() { out.truncate(s); return Err(crate::SinkOverflow); } Ok(out.len() - s) }
                #[doc = "Encodes these `Cache-Control` directives into `out` without allocation."] #[inline(always)] pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> { self.encode_dyn(&mut crate::as_dyn_sink(out)) }
                #[doc = "Formats these `Cache-Control` directives into `dst` without allocation, returning `None` if `dst` is too small."] #[inline] pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> { self.encode(&mut crate::SliceSink::new(dst)).ok() }
                #[doc = "Calculates RFC 9111 §4.2.1 freshness lifetime in seconds (`s-maxage` for shared caches > `max-age` > `Expires - Date`)."] #[inline] pub fn freshness_lifetime(&self, is_shared: bool, date: Option<HttpDate>, expires: Option<HttpDate>) -> Option<u64> {
                    if is_shared && let Some(s) = self.s_maxage { Some(s as u64) } else if let Some(m) = self.max_age { Some(m as u64) } else if let (Some(d), Some(e)) = (date, expires) { Some(e.to_unix_secs().saturating_sub(d.to_unix_secs()).max(0) as u64) } else { None } }
                #[doc = "Calculates remaining fresh TTL in seconds (`freshness_lifetime.saturating_sub(current_age)`)."] #[inline] pub fn remaining_ttl(&self, is_shared: bool, date: Option<HttpDate>, expires: Option<HttpDate>, current_age: u32) -> Option<u64> { self.freshness_lifetime(is_shared, date, expires).map(|lt| lt.saturating_sub(current_age as u64)) }
            } }; }
    cc_flag_fns!( "Returns `true` if `no-cache` was present.", no_cache / with_no_cache => CC_NO_CACHE = 1 << 0, "Returns `true` if `no-store` was present.", no_store / with_no_store => CC_NO_STORE = 1 << 1,
        "Returns `true` if `no-transform` was present.", no_transform / with_no_transform => CC_NO_TRANSFORM = 1 << 2, "Returns `true` if `only-if-cached` was present.", only_if_cached / with_only_if_cached => CC_ONLY_IF_CACHED = 1 << 3,
        "Returns `true` if `public` was present.", public / with_public => CC_PUBLIC = 1 << 4, "Returns `true` if `private` was present.", private / with_private => CC_PRIVATE = 1 << 5,
        "Returns `true` if `must-revalidate` was present.", must_revalidate / with_must_revalidate => CC_MUST_REVALIDATE = 1 << 6, "Returns `true` if `proxy-revalidate` was present.", proxy_revalidate / with_proxy_revalidate => CC_PROXY_REVALIDATE = 1 << 7,
        "Returns `true` if `immutable` was present.", immutable / with_immutable => CC_IMMUTABLE = 1 << 8, "Returns `true` if `must-understand` was present.", must_understand / with_must_understand => CC_MUST_UNDERSTAND = 1 << 9,
        "Returns `true` if `max-stale` (with or without a delta-seconds value) was present.", has_max_stale / with_has_max_stale => CC_MAX_STALE = 1 << 10, );
    crate::impl_typed_header!(CacheControl, CondError, CacheControl);
    impl<'a> crate::CombinableTypedHeader<'a> for CacheControl {
        #[inline]
        fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
            self.merge(Self::parse(value)?);
            Ok(())
        }
    }
    impl fmt::Display for CacheControl {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            // SAFETY: `write_directives` emits only static ASCII directive tokens, `", "`, and ASCII decimal digits.
            self.write_directives(|s| f.write_str(unsafe { crate::simd::ascii_str_unchecked(s) }))
        }
    }
    #[cold]
    #[inline(never)]
    fn parse_delta_seconds_long(b: &[u8]) -> Option<u32> {
        b.iter().try_fold(0u32, |v, &c| {
            let d = c.wrapping_sub(b'0');
            (d <= 9).then_some(v.saturating_mul(10).saturating_add(d as u32))
        })
    }
    #[inline(always)]
    fn parse_delta_seconds(b: &[u8]) -> Option<u32> {
        if b.is_empty() {
            None
        } else if b.len() <= 9 {
            let mut v = 0u32;
            for &c in b {
                let d = c.wrapping_sub(b'0');
                if d > 9 {
                    return None;
                }
                v = v * 10 + d as u32;
            }
            Some(v)
        } else {
            parse_delta_seconds_long(b)
        }
    }
    #[cold]
    #[inline(never)]
    fn parse_cc_quoted(input: &[u8], i: usize) -> Result<(&[u8], usize), CondError> {
        let end = crate::simd::scan_quoted_string_end(input, i).ok_or(CondError::InvalidCacheControl)?;
        Ok((&input[i..end], end + 1))
    }
    #[inline(always)]
    fn scan_cc_val(input: &[u8], mut i: usize) -> Result<(Option<u32>, bool, usize), CondError> {
        let len = input.len();
        ensure!(i < len, CondError::InvalidCacheControl);
        if input[i] == b'"' {
            let (q, ni) = parse_cc_quoted(input, i + 1)?;
            return Ok((parse_delta_seconds(q), true, ni));
        }
        let (vs, mut v, lim) = (i, 0u32, len.min(i + 9));
        while i < lim {
            let d = input[i].wrapping_sub(b'0');
            if d > 9 {
                break;
            }
            v = v * 10 + d as u32;
            i += 1;
        }
        if i == len || matches!(input[i], b',' | b' ' | b'\t') {
            ensure!(i > vs, CondError::InvalidCacheControl);
            return Ok((Some(v), true, i));
        }
        let end = crate::simd::scan_token_end(input, i);
        ensure!(end > vs, CondError::InvalidCacheControl);
        Ok((if i == lim && i > vs { parse_delta_seconds_long(&input[vs..end]) } else { None }, true, end))
    }
    #[doc = "Parses an RFC 9111 §5.2 `Cache-Control` header value in O(N) time and O(1) stack space."]
    pub fn parse_cache_control(input: &[u8]) -> Result<CacheControl, CondError> {
        let (mut cc, mut i, len) = (CacheControl::default(), 0usize, input.len());
        while i < len {
            i = crate::skip_ows_sep(input, i, b',');
            if i >= len {
                break;
            }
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
            i = crate::skip_ows(input, i);
            if i < len {
                ensure!(input[i] == b',', CondError::InvalidCacheControl);
                i += 1;
            }
            match name.len() {
                6 if crate::eq_ascii_4(name, 0, b"publ") && crate::eq_ascii_4(name, 2, b"blic") => cc.flags |= CC_PUBLIC,
                7 if crate::eq_ascii_4(name, 0, b"priv") && crate::eq_ascii_4(name, 3, b"vate") => cc.flags |= CC_PRIVATE,
                7 if crate::eq_ascii_4(name, 0, b"max-") && crate::eq_ascii_4(name, 3, b"-age") => {
                    if let Some(d) = num_val {
                        cc.max_age = Some(d);
                    }
                }
                8 if crate::eq_ascii_8(name, 0, b"no-cache") => cc.flags |= CC_NO_CACHE,
                8 if crate::eq_ascii_8(name, 0, b"no-store") => cc.flags |= CC_NO_STORE,
                8 if crate::eq_ascii_8(name, 0, b"s-maxage") => {
                    if let Some(d) = num_val {
                        cc.s_maxage = Some(d);
                    }
                }
                9 if crate::eq_ascii_8(name, 0, b"immutabl") && (name[8] | 0x20) == b'e' => cc.flags |= CC_IMMUTABLE,
                9 if crate::eq_ascii_8(name, 0, b"min-fres") && (name[8] | 0x20) == b'h' => {
                    if let Some(d) = num_val {
                        cc.min_fresh = Some(d);
                    }
                }
                9 if crate::eq_ascii_8(name, 0, b"max-stal") && (name[8] | 0x20) == b'e' => {
                    cc.flags |= CC_MAX_STALE;
                    cc.max_stale = if has_val { num_val.or(cc.max_stale) } else { None };
                }
                12 if crate::eq_ascii_8(name, 0, b"no-trans") && crate::eq_ascii_4(name, 8, b"form") => cc.flags |= CC_NO_TRANSFORM,
                14 if crate::eq_ascii_8(name, 0, b"only-if-") && crate::eq_ascii_8(name, 6, b"f-cached") => cc.flags |= CC_ONLY_IF_CACHED,
                14 if crate::eq_ascii_8(name, 0, b"stale-if") && crate::eq_ascii_8(name, 6, b"if-error") => {
                    if let Some(d) = num_val {
                        cc.stale_if_error = Some(d);
                    }
                }
                15 if crate::eq_ascii_8(name, 0, b"must-rev") && crate::eq_ascii_8(name, 7, b"validate") => cc.flags |= CC_MUST_REVALIDATE,
                15 if crate::eq_ascii_8(name, 0, b"must-und") && crate::eq_ascii_8(name, 7, b"derstand") => cc.flags |= CC_MUST_UNDERSTAND,
                16 if crate::eq_ascii_8(name, 0, b"proxy-re") && crate::eq_ascii_8(name, 8, b"validate") => cc.flags |= CC_PROXY_REVALIDATE,
                22 if crate::eq_ascii_8(name, 0, b"stale-wh") && crate::eq_ascii_8(name, 8, b"ile-reva") && crate::eq_ascii_8(name, 14, b"validate") => {
                    if let Some(d) = num_val {
                        cc.stale_while_revalidate = Some(d);
                    }
                }
                _ => {}
            }
        }
        Ok(cc)
    }
}

/// Zero-allocation RFC 6266 / RFC 8187 `Content-Disposition` parser, encoder, and structured builder.
///
/// Re-exports all items from [`marbhttp_header_secure::content_disposition`] and adds
/// [`content_disposition::ContentDispositionBuilder`] and [`content_disposition::encode_rfc8187_utf8`] for injection-safe header construction.
///
/// ```
/// use marbhttp_header::content_disposition::{
///     parse_content_disposition, ContentDispositionBuilder, DispositionType,
/// };
/// use marbhttp_header::SliceSink;
///
/// let mut buf = [0u8; 128];
/// let n = ContentDispositionBuilder::attachment()
///     .filename(b"report.pdf")
///     .filename_utf8("résumé.pdf")
///     .format_into(&mut buf)
///     .unwrap();
/// let parsed = parse_content_disposition(&buf[..n]).unwrap();
/// assert_eq!(parsed.kind, DispositionType::Attachment);
/// assert_eq!(parsed.filename, Some(b"report.pdf".as_slice()));
/// let mut decoded = [0u8; 32];
/// let mut sink = SliceSink::new(&mut decoded);
/// parsed.filename_ext.unwrap().decode(&mut sink).unwrap();
/// assert_eq!(sink.as_slice(), "résumé.pdf".as_bytes());
/// ```
pub mod content_disposition {
    pub use marbhttp_header_secure::content_disposition::*;
    use marbhttp_header_secure::{as_dyn_sink, is_tchar_byte, ByteSink, SliceSink};

    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

    #[inline(always)]
    const fn is_encode_ctl(b: u8) -> bool {
        b < 0x20 || b == 0x7f
    }

    #[inline(always)]
    const fn is_attr_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
    }

    #[inline(always)]
    const fn is_lang_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'-'
    }

    #[inline]
    fn write_quoted_param_dyn(key: &[u8], val: &[u8], out: &mut dyn ByteSink) -> Result<(), DispositionError> {
        for &b in val {
            if is_encode_ctl(b) {
                return Err(DispositionError::ControlChar);
            }
        }
        out.try_extend_from_slice(b"; ")?;
        out.try_extend_from_slice(key)?;
        out.try_extend_from_slice(b"=\"")?;
        for &b in val {
            if b == b'"' || b == b'\\' {
                out.try_push(b'\\')?;
            }
            out.try_push(b)?;
        }
        out.try_push(b'"')?;
        Ok(())
    }

    #[inline(never)]
    fn encode_rfc8187_utf8_dyn(value: &str, language: Option<&str>, out: &mut dyn ByteSink) -> Result<usize, DispositionError> {
        let lang = language.unwrap_or("").as_bytes();
        if !lang.is_empty() && (lang[0] == b'-' || lang[lang.len() - 1] == b'-') {
            return Err(DispositionError::InvalidExtValue);
        }
        for &b in lang {
            if is_encode_ctl(b) {
                return Err(DispositionError::ControlChar);
            }
            if !is_lang_char(b) {
                return Err(DispositionError::InvalidExtValue);
            }
        }
        let bytes = value.as_bytes();
        for &b in bytes {
            if is_encode_ctl(b) {
                return Err(DispositionError::ControlChar);
            }
        }
        let start = out.len();
        let mut write = || -> Result<(), DispositionError> {
            out.try_extend_from_slice(b"UTF-8'")?;
            if !lang.is_empty() {
                out.try_extend_from_slice(lang)?;
            }
            out.try_push(b'\'')?;
            for &b in bytes {
                if is_attr_char(b) {
                    out.try_push(b)?;
                } else {
                    out.try_extend_from_slice(&[b'%', HEX_UPPER[(b >> 4) as usize], HEX_UPPER[(b & 0x0f) as usize]])?;
                }
            }
            Ok(())
        };
        if let Err(e) = write() {
            out.truncate(start);
            return Err(e);
        }
        Ok(out.len() - start)
    }

    /// Encodes a UTF-8 value as an RFC 8187 `ext-value` (`UTF-8'<lang>'<percent-encoded>`) into `out`.
    ///
    /// Rejects CR, LF, NUL, and all ASCII control characters (`< 0x20` or `0x7F`) with
    /// [`DispositionError::ControlChar`], and rolls back `out` atomically on error.
    #[inline(always)]
    pub fn encode_rfc8187_utf8<S: ByteSink + ?Sized>(value: &str, language: Option<&str>, out: &mut S) -> Result<usize, DispositionError> {
        encode_rfc8187_utf8_dyn(value, language, &mut as_dyn_sink(out))
    }

    /// Structured, injection-safe RFC 6266 / RFC 8187 `Content-Disposition` header builder.
    ///
    /// Rejects CR, LF, NUL, and control characters in all fields, escapes quotes/backslashes in
    /// `name` and `filename`, and RFC 8187 percent-encodes `filename*` (`UTF-8''...`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ContentDispositionBuilder<'a> {
        kind: DispositionType<'a>,
        name: Option<&'a [u8]>,
        filename: Option<&'a [u8]>,
        filename_utf8: Option<&'a str>,
        language: Option<&'a str>,
    }

    impl<'a> ContentDispositionBuilder<'a> {
        /// Starts a builder with `inline` disposition.
        #[inline(always)]
        pub const fn inline() -> Self {
            Self::new(DispositionType::Inline)
        }

        /// Starts a builder with `attachment` disposition.
        #[inline(always)]
        pub const fn attachment() -> Self {
            Self::new(DispositionType::Attachment)
        }

        /// Starts a builder with `form-data` disposition (RFC 7578).
        #[inline(always)]
        pub const fn form_data() -> Self {
            Self::new(DispositionType::FormData)
        }

        /// Starts a builder with a custom RFC 9110 disposition type token.
        #[inline(always)]
        pub const fn custom(kind: &'a [u8]) -> Self {
            Self::new(DispositionType::Other(kind))
        }

        /// Starts a builder with an explicit [`DispositionType`].
        #[inline(always)]
        pub const fn new(kind: DispositionType<'a>) -> Self {
            Self { kind, name: None, filename: None, filename_utf8: None, language: None }
        }

        /// Sets the quoted `name` parameter (commonly used with `form-data`).
        #[inline(always)]
        pub const fn name(mut self, name: &'a [u8]) -> Self {
            self.name = Some(name);
            self
        }

        /// Sets the ASCII fallback `filename` quoted-string parameter.
        #[inline(always)]
        pub const fn filename(mut self, filename: &'a [u8]) -> Self {
            self.filename = Some(filename);
            self
        }

        /// Sets the RFC 8187 UTF-8 `filename*` parameter (percent-encoded on encode).
        #[inline(always)]
        pub const fn filename_utf8(mut self, filename: &'a str) -> Self {
            self.filename_utf8 = Some(filename);
            self.language = None;
            self
        }

        /// Sets the RFC 8187 UTF-8 `filename*` parameter with a BCP 47 language tag.
        #[inline(always)]
        pub const fn filename_utf8_with_lang(mut self, filename: &'a str, language: &'a str) -> Self {
            self.filename_utf8 = Some(filename);
            self.language = Some(language);
            self
        }

        #[inline(never)]
        fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, DispositionError> {
            let kind = self.kind.as_bytes();
            if kind.is_empty() {
                return Err(DispositionError::InvalidType);
            }
            for &b in kind {
                if is_encode_ctl(b) {
                    return Err(DispositionError::ControlChar);
                }
                if !is_tchar_byte(b) {
                    return Err(DispositionError::InvalidType);
                }
            }
            let start = out.len();
            let mut write = || -> Result<(), DispositionError> {
                out.try_extend_from_slice(kind)?;
                if let Some(name) = self.name {
                    write_quoted_param_dyn(b"name", name, out)?;
                }
                if let Some(filename) = self.filename {
                    write_quoted_param_dyn(b"filename", filename, out)?;
                }
                if let Some(fname_utf8) = self.filename_utf8 {
                    out.try_extend_from_slice(b"; filename*=")?;
                    encode_rfc8187_utf8_dyn(fname_utf8, self.language, out)?;
                }
                Ok(())
            };
            if let Err(e) = write() {
                out.truncate(start);
                return Err(e);
            }
            Ok(out.len() - start)
        }

        /// Encodes this `Content-Disposition` header value into `out` atomically without allocation.
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            self.encode_dyn(&mut as_dyn_sink(out))
        }

        /// Formats this `Content-Disposition` header value into `dst` without allocation.
        #[inline]
        pub fn format_into(&self, dst: &mut [u8]) -> Result<usize, DispositionError> {
            self.encode(&mut SliceSink::new(dst))
        }

        /// Encodes this `Content-Disposition` header value into a newly allocated `String`.
        #[cfg(feature = "alloc")]
        #[inline]
        pub fn encode_to_string(&self) -> Result<alloc::string::String, DispositionError> {
            let mut buf = alloc::vec::Vec::new();
            self.encode(&mut buf)?;
            alloc::string::String::from_utf8(buf).map_err(|_| DispositionError::InvalidUtf8)
        }
    }
}

/// SIMD/SWAR-accelerated zero-copy RFC 9112 §3.2 request-target and RFC 3986 authority parser.
///
/// Re-exports `marbhttp_header_secure::uri` types, sink helpers (`Decoded`, `UriNormalizeError`,
/// `percent_decode_to_sink`, `normalize_path_to_sink`), slice helpers (`percent_decode_slice`,
/// `normalize_path_slice`), and under `alloc`, `percent_decode_cow` and `normalize_path_cow`, while
/// providing SIMD-accelerated `parse_*`, `is_clean_path`, `percent_decode`, `normalize_path`, and
/// the structured [`uri::QueryBuilder`] encoder.
///
/// ```
/// use marbhttp_header::uri::{parse_target_bytes, QueryBuilder, TargetForm};
/// use marbhttp_header::SliceSink;
///
/// let target = parse_target_bytes(b"/search?q=rust").unwrap();
/// assert_eq!(target.form, TargetForm::Origin);
///
/// let mut buf = [0u8; 64];
/// let mut sink = SliceSink::new(&mut buf);
/// let mut qb = QueryBuilder::with_leading_question_mark(&mut sink);
/// qb.append_pair(b"q", b"a&b=c").unwrap().append_pair(b"page", b"2").unwrap();
/// let n = qb.finish();
/// assert_eq!(&buf[..n], b"?q=a%26b%3Dc&page=2");
/// ```
pub mod uri {
    use core::fmt;
    pub use marbhttp_header_secure::uri::{
        form_decode, form_decode_slice, normalize_path as normalize_path_to_sink, normalize_path_slice, parse_authority, parse_authority_bytes, parse_path_and_query, percent_decode as percent_decode_to_sink,
        percent_decode_slice, percent_encode, percent_encode_slice, percent_encoded_len, resolve_parsed_reference, resolve_reference, resolve_reference_into, resolve_reference_slice, Authority, Decoded, EncodeSet,
        HostKind, ParsedTarget, PathAndQuery, QueryIter, TargetForm, UriBuildError, UriBuilder, UriNormalizeError, UriResolveError,
    };
    #[cfg(feature = "alloc")]
    pub use marbhttp_header_secure::uri::{form_decode_cow, normalize_path_cow, percent_decode_cow, percent_encode_cow, resolve_reference_vec};
    use marbhttp_header_secure::{as_dyn_sink, ByteSink, SecureError, SinkOverflow, SliceSink, Span};

    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn parse_origin_fast(ps: &[u8], off: u32, br: bool) -> Result<ParsedTarget, SecureError> {
        let pq = if ps.len() == 1 {
            PathAndQuery { path: Span { off, len: 1 }, query: None }
        } else if ps[1] == b'/' {
            return Err(SecureError::MalformedRequestTarget);
        } else {
            let q = crate::simd::scan_pq_origin(ps, br);
            if q == u32::MAX {
                return Err(SecureError::MalformedRequestTarget);
            }
            marbhttp_header_secure::uri::_make_pq(off, ps.len(), (q != u32::MAX - 1).then_some(q as usize))
        };
        Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(pq) })
    }
    #[inline(always)]
    fn parse_target_fallback(buf: &[u8], span: Span, br: bool) -> Result<ParsedTarget, SecureError> {
        #[cfg(target_arch = "x86_64")]
        {
            let ps = span.get(buf).ok_or(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid))?;
            if ps.is_empty() {
                return Err(SecureError::MalformedRequestTarget);
            }
            marbhttp_header_secure::uri::_parse_target_non_origin(ps, span.off, br)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            marbhttp_header_secure::uri::parse_target_with_browser(buf, span, br)
        }
    }
    #[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency."]
    #[inline(always)]
    pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
        #[cfg(target_arch = "x86_64")]
        if let Some(ps) = span.get(buf)
            && ps.first() == Some(&b'/')
        {
            return parse_origin_fast(ps, span.off, allow_browser_target);
        }
        parse_target_fallback(buf, span, allow_browser_target)
    }
    #[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules."]
    #[inline]
    pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> {
        parse_target_with_browser(buf, span, false)
    }
    #[doc = "Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`)."]
    #[inline(always)]
    pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> {
        parse_target(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedRequestTarget)? })
    }
    crate::def_err_enum!(#[doc = "Errors returned by [`percent_decode`] and [`normalize_path`]."] pub enum PathNormError { Empty => "empty URI path", InvalidPath => "invalid URI path", InvalidPercentEncoding => "invalid percent-encoding", EmbeddedNul => "embedded NUL byte in URI path", BufferTooSmall => "output buffer too small for normalized path", PathTraversal => "URI path traversal above root", PathTooDeep => "URI path exceeds maximum normalization depth" });
    impl From<UriNormalizeError> for PathNormError {
        #[inline]
        fn from(e: UriNormalizeError) -> Self {
            match e {
                UriNormalizeError::InvalidPercentEncoding => Self::InvalidPercentEncoding,
                UriNormalizeError::EmbeddedNul => Self::EmbeddedNul,
                UriNormalizeError::BufferTooSmall => Self::BufferTooSmall,
                UriNormalizeError::PathTraversal => Self::PathTraversal,
                UriNormalizeError::PathTooDeep => Self::PathTooDeep,
                _ => Self::InvalidPath,
            }
        }
    }
    #[doc = "Result of zero-copy URI path normalization or percent-decoding."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum NormalizedPath<'a> {
        #[doc = "Input was already clean/normalized and is borrowed zero-copy."]
        Borrowed(&'a [u8]),
        #[doc = "Input was decoded and/or normalized into the caller-supplied output buffer."]
        Normalized(&'a [u8]),
    }
    impl<'a> NormalizedPath<'a> {
        #[doc = "Returns the resulting path byte slice."]
        #[inline(always)]
        pub const fn as_bytes(&self) -> &'a [u8] {
            match *self {
                Self::Borrowed(b) | Self::Normalized(b) => b,
            }
        }
        #[doc = "Returns `true` if the fast path returned a zero-copy borrow of the original input."]
        #[inline(always)]
        pub const fn is_borrowed(&self) -> bool {
            matches!(*self, Self::Borrowed(_))
        }
    }
    #[doc = "Fast SWAR check returning `true` iff `path` starts with `'/'` and contains no NUL, `%`, `//`, or `.`/`..` dot-segments."]
    #[inline]
    pub fn is_clean_path(path: &[u8]) -> bool {
        marbhttp_header_secure::uri::_is_clean_path(path)
    }
    #[inline(always)]
    fn map_decoded<'a>(res: Result<Decoded<'a>, UriNormalizeError>, out: &'a [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
        match res.map_err(PathNormError::from)? {
            Decoded::Borrowed(s) => Ok(NormalizedPath::Borrowed(s)),
            Decoded::Written(n) => Ok(NormalizedPath::Normalized(&out[..n])),
        }
    }
    #[doc = "Percent-decodes `input` with a zero-copy fast path when no `%` is present, failing closed on `\\0`, `%00`, and malformed `%XX`."]
    #[inline]
    pub fn percent_decode<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
        map_decoded(marbhttp_header_secure::uri::percent_decode(input, &mut SliceSink::new(out)), out)
    }
    #[doc = "Percent-decodes and normalizes an origin-form URI path (`/`-prefixed) with a zero-copy fast path."]
    #[inline]
    pub fn normalize_path<'a>(input: &'a [u8], out: &'a mut [u8]) -> Result<NormalizedPath<'a>, PathNormError> {
        crate::ensure!(!input.is_empty(), PathNormError::Empty);
        crate::ensure!(input[0] == b'/', PathNormError::InvalidPath);
        map_decoded(marbhttp_header_secure::uri::normalize_path(input, &mut SliceSink::new(out)), out)
    }

    crate::def_err_enum!(#[doc = "Error returned when building a structured URI query string."] pub enum QueryBuildError {
        ControlChar => "query parameter contains a forbidden control character (CR/LF/NUL/CTL)",
        BufferTooSmall => "destination byte sink overflow while encoding query string",
    });

    impl From<SinkOverflow> for QueryBuildError {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::BufferTooSmall
        }
    }

    #[inline(always)]
    fn has_ctl_byte(bytes: &[u8]) -> bool {
        bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
    }

    #[inline]
    fn write_percent_encoded_dyn(bytes: &[u8], out: &mut dyn ByteSink) -> Result<(), QueryBuildError> {
        if let Decoded::Borrowed(raw) = percent_encode(bytes, EncodeSet::Unreserved, out)? {
            out.try_extend_from_slice(raw)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn append_query_entry_dyn(out: &mut dyn ByteSink, sep: Option<u8>, key: &[u8], value: Option<&[u8]>) -> Result<(), QueryBuildError> {
        if has_ctl_byte(key) || value.is_some_and(has_ctl_byte) {
            return Err(QueryBuildError::ControlChar);
        }
        let start = out.len();
        let mut write = || -> Result<(), QueryBuildError> {
            if let Some(s) = sep {
                out.try_push(s)?;
            }
            write_percent_encoded_dyn(key, out)?;
            if let Some(v) = value {
                out.try_push(b'=')?;
                write_percent_encoded_dyn(v, out)?;
            }
            Ok(())
        };
        if let Err(e) = write() {
            out.truncate(start);
            return Err(e);
        }
        Ok(())
    }

    /// Zero-allocation, injection-safe structured URI query string builder.
    ///
    /// Percent-encodes every key and value using [`EncodeSet::Unreserved`] so `&`, `=`, `+`, `#`,
    /// `%`, spaces, and non-ASCII bytes cannot smuggle additional parameters, and rejects CR, LF,
    /// NUL, and all ASCII control characters (`< 0x20` or `0x7F`).
    pub struct QueryBuilder<'a, S: ByteSink + ?Sized> {
        out: &'a mut S,
        start: usize,
        count: usize,
        leading_question_mark: bool,
    }

    impl<S: ByteSink + ?Sized> fmt::Debug for QueryBuilder<'_, S> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("QueryBuilder").field("written", &self.len()).field("count", &self.count).finish()
        }
    }

    impl<'a, S: ByteSink + ?Sized> QueryBuilder<'a, S> {
        /// Creates a new [`QueryBuilder`] writing bare `k=v&k2=v2` query pairs into `out`.
        #[inline(always)]
        pub fn new(out: &'a mut S) -> Self {
            let start = out.len();
            Self { out, start, count: 0, leading_question_mark: false }
        }

        /// Creates a new [`QueryBuilder`] that prefixes the first emitted entry with `?`.
        #[inline(always)]
        pub fn with_leading_question_mark(out: &'a mut S) -> Self {
            let start = out.len();
            Self { out, start, count: 0, leading_question_mark: true }
        }

        /// Appends a percent-encoded `key=value` pair, rejecting CR/LF/NUL/CTL bytes.
        ///
        /// On error, `out` is rolled back atomically to its length prior to this call.
        #[inline(always)]
        pub fn append_pair(&mut self, key: &[u8], value: &[u8]) -> Result<&mut Self, QueryBuildError> {
            let sep = if self.count > 0 {
                Some(b'&')
            } else if self.leading_question_mark {
                Some(b'?')
            } else {
                None
            };
            append_query_entry_dyn(&mut as_dyn_sink(self.out), sep, key, Some(value))?;
            self.count += 1;
            Ok(self)
        }

        /// Appends a percent-encoded bare `key` flag (without `=value`), rejecting CR/LF/NUL/CTL bytes.
        ///
        /// On error, `out` is rolled back atomically to its length prior to this call.
        #[inline(always)]
        pub fn append_flag(&mut self, key: &[u8]) -> Result<&mut Self, QueryBuildError> {
            let sep = if self.count > 0 {
                Some(b'&')
            } else if self.leading_question_mark {
                Some(b'?')
            } else {
                None
            };
            append_query_entry_dyn(&mut as_dyn_sink(self.out), sep, key, None)?;
            self.count += 1;
            Ok(self)
        }

        /// Returns the number of bytes written by this builder so far.
        #[inline(always)]
        pub fn len(&self) -> usize {
            self.out.len() - self.start
        }

        /// Returns `true` if no query entries have been appended yet.
        #[inline(always)]
        pub const fn is_empty(&self) -> bool {
            self.count == 0
        }

        /// Finishes building and returns the total number of bytes written to the sink.
        #[inline(always)]
        pub fn finish(self) -> usize {
            self.out.len() - self.start
        }
    }

    #[inline(never)]
    fn encode_query_pairs_dyn(pairs: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, QueryBuildError> {
        let start = out.len();
        for (idx, &(k, v)) in pairs.iter().enumerate() {
            if let Err(e) = append_query_entry_dyn(out, (idx > 0).then_some(b'&'), k, Some(v)) {
                out.truncate(start);
                return Err(e);
            }
        }
        Ok(out.len() - start)
    }

    /// Encodes a slice of `(key, value)` query pairs atomically into `out` without allocation.
    #[inline(always)]
    pub fn encode_query_pairs<S: ByteSink + ?Sized>(pairs: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, QueryBuildError> {
        encode_query_pairs_dyn(pairs, &mut as_dyn_sink(out))
    }

    /// Encodes a slice of `(key, value)` query pairs into `dst` and returns the ASCII `&str`.
    #[inline]
    pub fn encode_query_pairs_slice<'a>(pairs: &[(&[u8], &[u8])], dst: &'a mut [u8]) -> Result<&'a str, QueryBuildError> {
        let n = encode_query_pairs(pairs, &mut SliceSink::new(dst))?;
        // SAFETY: `percent_encode` with `EncodeSet::Unreserved`, `'='`, and `'&'` emits strictly 7-bit ASCII.
        Ok(unsafe { crate::simd::ascii_str_unchecked(&dst[..n]) })
    }

    /// Encodes a slice of `(key, value)` query pairs into a newly allocated `String`.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn encode_query_pairs_string(pairs: &[(&[u8], &[u8])]) -> Result<alloc::string::String, QueryBuildError> {
        let mut buf = alloc::vec::Vec::new();
        encode_query_pairs(pairs, &mut buf)?;
        // SAFETY: `encode_query_pairs` emits strictly 7-bit ASCII bytes.
        Ok(unsafe { alloc::string::String::from_utf8_unchecked(buf) })
    }
}
