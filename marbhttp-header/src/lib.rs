#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
//! A tiny, safe, speedy, zero-copy HTTP/1.x parser.
//! Derived from httparse (Copyright (c) 2015-2026 Sean McArthur and httparse contributors), MIT OR Apache-2.0.
//!
//! ## Safety Boundary
//! All `unsafe` code in this crate is strictly isolated inside the internal `simd` module
//! (which requires `unsafe` for target-feature SIMD intrinsics and raw-pointer header buffers)
//! and guarded by `#![deny(unsafe_op_in_unsafe_fn)]`. Every other module (`cache`, `lazy`,
//! `media`, `scalar`, `span`, and `kani_proofs`) enforces `#![forbid(unsafe_code)]`, and safe
//! public items in the crate root carry `#[forbid(unsafe_code)]`.
//!
//! ```
//! use marbhttp_header::{EMPTY_HEADER, ParserConfig, Request, Status};
//! let (raw, mut headers) = (b"GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n", [EMPTY_HEADER; 16]);
//! let mut req = Request::new(&mut headers);
//! assert_eq!(ParserConfig::default().parse_request(&mut req, raw), Ok(Status::Complete(raw.len())));
//! assert_eq!((req.method, req.path, req.headers[0].name), (Some("GET"), Some("/items"), "Host"));
//! ```
//!
//! Typed headers and security/protocol codecs re-exported from `marbhttp-header-secure` work in `#![no_std]`:
//!
//! ```
//! use marbhttp_header::{
//!     altsvc::AltSvc, csp::ContentSecurityPolicy, digest::ContentDigest, trace_context::Traceparent,
//!     ContentLength, Host, Method, StatusCode, TypedHeader,
//! };
//!
//! assert_eq!(Method::from_bytes(b"GET"), Some(Method::Get));
//! assert_eq!(StatusCode::from_u16(200).and_then(StatusCode::canonical_reason), Some("OK"));
//! assert_eq!(ContentLength::decode(b"42").unwrap().0, 42);
//! assert_eq!(Host::decode(b"api.example.com:8443").unwrap().as_bytes(), b"api.example.com:8443");
//! assert_eq!(AltSvc::parse(b"h3=\":443\"; ma=3600").unwrap().iter().count(), 1);
//! assert!(ContentSecurityPolicy::parse(b"default-src 'self'").is_ok());
//! assert_eq!(ContentDigest::parse(b"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:").unwrap().iter().count(), 1);
//! assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap().trace_flags, 1);
//! ```
#[cfg(feature = "alloc")]
extern crate alloc;
use core::{fmt, mem::MaybeUninit, result, str};
pub mod cache;
pub mod lazy;
pub mod media;
mod scalar;
mod simd;
pub mod span;
pub(crate) use marbhttp_header_secure::is_tchar_byte;
pub use marbhttp_header_secure::{
    altsvc, auth, browser_sec, canonical_reason, cdn_cache, classify_known_header, cond, content_disposition, cookie, cors, csp, decode_combined, digest, encode_http1_request_head, encode_http1_request_head_version,
    encode_http1_response_head, encode_http1_response_head_version, forwarded, host_valid, is_forbidden_trailer_name, link, parse_content_length, parse_hsts, sfv, te_chunked, trace_context, value_control_free,
    websocket, AcceptRanges, AccessControlAllowCredentials, AccessControlExposeHeaders, AccessControlMaxAge, ByteSink, CombinableTypedHeader, Connection, ContentLength, Expires, ExtensiblePriority, HeaderIndex, Host,
    HstsError, Http1EncodeError, IfModifiedSince, IfUnmodifiedSince, IndexedHeaderValuesIter, IndexingMode, KnownHeader, LastModified, Location, MaxForwards, ProxyAuthorization, Referer, RequestMethod, ResponseFraming,
    Server, SinkOverflow, SliceSink, StrictTransportSecurity, TransferEncoding, TypedHeader, TypedHeaderName, TypedInsertError, UserAgent,
};
#[cfg(feature = "alloc")]
pub use marbhttp_header_secure::{
    encode_http1_request_head_map, encode_http1_request_head_map_version, encode_http1_response_head_map, encode_http1_response_head_map_version, sanitize_hop_by_hop, BoundedVecSink, Entry, Extensions, HeaderKey,
    HeaderMap, HeaderMapAllValues, HeaderMapDrain, HeaderMapFlagsIter, HeaderMapIndexingIter, HeaderMapIntoIter, HeaderMapIter, HeaderMapKeys, HeaderMapStrValues, HeaderMapValues, OccupiedEntry, RequestHead,
    ResponseHead, VacantEntry,
};
use span::diagnostic::{scalar_headers, scalar_req_line, scalar_resp_line, DiagOutcome, HeaderSink};
pub use span::{is_connection_option, is_hop_by_hop_header, is_protected_forwarding_header};

#[cfg(feature = "simd-tier-override")]
#[doc(hidden)]
#[inline]
pub fn __set_simd_tier_cap(mask: u8) -> u8 {
    simd::set_simd_tier_cap(mask)
}
pub(crate) use marbhttp_header_secure::ensure;

macro_rules! def_err_enum {
    ($(#[$meta:meta])* $v:vis enum $n:ident { $($k:ident => $m:literal),* $(,)? }) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
        $v enum $n {
            $(#[doc = $m] $k,)*
        }
        impl fmt::Display for $n {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                static MSGS: &[&str] = &[$($m,)*];
                f.write_str(MSGS[*self as usize])
            }
        }
        impl core::error::Error for $n {}
    };
}
pub(crate) use def_err_enum;
macro_rules! for_each_compat_leniency_flag {
    ($cb:ident) => {
        $cb!(
            "Allow spaces/tabs between a response header name and `:`.",
            allow_spaces_after_header_name_in_responses / with_allow_spaces_after_header_name_in_responses / spaces_after_header_name_in_responses_are_allowed,
            "Allow obsolete multiline (`obs-fold`) continuation headers in responses.",
            allow_obsolete_multiline_headers_in_responses / with_allow_obsolete_multiline_headers_in_responses / obsolete_multiline_headers_in_responses_are_allowed,
            "Allow multiple spaces between request-line delimiters.",
            allow_multiple_spaces_in_request_line_delimiters / with_allow_multiple_spaces_in_request_line_delimiters / multiple_spaces_in_request_line_delimiters_are_allowed,
            "Allow multiple spaces between response status-line delimiters.",
            allow_multiple_spaces_in_response_status_delimiters / with_allow_multiple_spaces_in_response_status_delimiters / multiple_spaces_in_response_status_delimiters_are_allowed,
            "Allow leading whitespace before the first header name.",
            allow_space_before_first_header_name / with_allow_space_before_first_header_name / space_before_first_header_name_is_allowed,
            "Skip malformed header lines in responses instead of failing.",
            ignore_invalid_headers_in_responses / with_ignore_invalid_headers_in_responses / invalid_headers_in_responses_are_ignored,
            "Skip malformed header lines in requests instead of failing.",
            ignore_invalid_headers_in_requests / with_ignore_invalid_headers_in_requests / invalid_headers_in_requests_are_ignored
        );
    };
}
pub(crate) use for_each_compat_leniency_flag;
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
macro_rules! impl_typed_header {
    ($ty:ty, $err:ty, $kh:ident, |$v:ident| $dec:expr, |$s:ident, $o:ident| $enc:expr) => {
        impl<'a> crate::TypedHeader<'a> for $ty {
            type DecodeError = $err;
            type EncodeError = crate::SinkOverflow;
            const NAME: crate::TypedHeaderName = crate::TypedHeaderName::Known(crate::KnownHeader::$kh);
            #[inline]
            fn decode($v: &'a [u8]) -> core::result::Result<Self, Self::DecodeError> {
                $dec
            }
            #[inline]
            fn encode<S: crate::ByteSink + ?Sized>(&$s, $o: &mut S) -> core::result::Result<usize, Self::EncodeError> {
                $enc
            }
        }
    };
    ($ty:ty, $err:ty, $kh:ident, copy) => {
        crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(*self, out));
    };
    ($ty:ty, $err:ty, $kh:ident) => {
        crate::impl_typed_header!($ty, $err, $kh, |v| Self::parse(v), |self, out| Self::encode(self, out));
    };
}
pub(crate) use impl_typed_header;
#[inline(always)]
pub(crate) fn skip_ows(b: &[u8], i: usize) -> usize {
    marbhttp_header_secure::_swar::skip_ows(b, i)
}
def_err_enum!(
    #[doc = "Syntax error returned by the compatibility HTTP/1.x parser APIs."]
    pub enum Error {
        HeaderName => "invalid header name",
        HeaderValue => "invalid header value",
        NewLine => "invalid new line",
        Status => "invalid response status",
        Token => "invalid token",
        TooManyHeaders => "too many headers",
        Version => "invalid HTTP version",
    }
);
macro_rules! def_methods {
    ($($v:ident => $s:literal),* $(,)?) => {
        #[doc = "Standard RFC 9110 / RFC 5789 HTTP request method."]
        #[non_exhaustive]
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Method {
            $(#[doc = $s] $v,)*
        }
        impl Method {
            #[doc = "Returns the canonical uppercase method name as `&'static str`."]
            #[inline]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s,)*
                }
            }
        }
        impl From<Method> for cors::CorsMethod<'static> {
            #[inline]
            fn from(m: Method) -> Self {
                match m {
                    $(Method::$v => Self::$v,)*
                }
            }
        }
        impl<'a> TryFrom<cors::CorsMethod<'a>> for Method {
            type Error = cors::CorsError;
            #[inline]
            fn try_from(m: cors::CorsMethod<'a>) -> core::result::Result<Self, Self::Error> {
                match m {
                    $(cors::CorsMethod::$v => Ok(Self::$v),)*
                    cors::CorsMethod::Other(_) => Err(cors::CorsError::InvalidMethod),
                }
            }
        }
    };
}
def_methods!(
    Get => "GET",
    Head => "HEAD",
    Post => "POST",
    Put => "PUT",
    Delete => "DELETE",
    Connect => "CONNECT",
    Options => "OPTIONS",
    Trace => "TRACE",
    Patch => "PATCH",
);
impl Method {
    /// Parses a standard HTTP method token (case-sensitive per RFC 9110 §9.1).
    #[inline]
    pub const fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            b"GET" => Some(Self::Get),
            b"PUT" => Some(Self::Put),
            b"HEAD" => Some(Self::Head),
            b"POST" => Some(Self::Post),
            b"TRACE" => Some(Self::Trace),
            b"PATCH" => Some(Self::Patch),
            b"DELETE" => Some(Self::Delete),
            b"CONNECT" => Some(Self::Connect),
            b"OPTIONS" => Some(Self::Options),
            _ => None,
        }
    }
    /// Returns the canonical uppercase method name as `&'static [u8]`.
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
    /// Returns `true` if the method is safe per RFC 9110 §9.2.1 (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
    #[inline]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace)
    }
    /// Returns `true` if the method is idempotent per RFC 9110 §9.2.2 (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`).
    #[inline]
    pub const fn is_idempotent(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Put | Self::Delete | Self::Options | Self::Trace)
    }
}
impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl AsRef<str> for Method {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}
impl AsRef<[u8]> for Method {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl TryFrom<&[u8]> for Method {
    type Error = Error;
    #[inline]
    fn try_from(b: &[u8]) -> result::Result<Self, Error> {
        Self::from_bytes(b).ok_or(Error::Token)
    }
}
impl TryFrom<&str> for Method {
    type Error = Error;
    #[inline]
    fn try_from(s: &str) -> result::Result<Self, Error> {
        Self::from_bytes(s.as_bytes()).ok_or(Error::Token)
    }
}
impl str::FromStr for Method {
    type Err = Error;
    #[inline]
    fn from_str(s: &str) -> result::Result<Self, Error> {
        Self::try_from(s)
    }
}
impl PartialEq<str> for Method {
    #[inline]
    fn eq(&self, o: &str) -> bool {
        self.as_str() == o
    }
}
impl PartialEq<&str> for Method {
    #[inline]
    fn eq(&self, o: &&str) -> bool {
        self.as_str() == *o
    }
}
impl PartialEq<[u8]> for Method {
    #[inline]
    fn eq(&self, o: &[u8]) -> bool {
        self.as_bytes() == o
    }
}
impl PartialEq<&[u8]> for Method {
    #[inline]
    fn eq(&self, o: &&[u8]) -> bool {
        self.as_bytes() == *o
    }
}
impl From<Method> for marbhttp_header_secure::RequestMethod {
    #[inline]
    fn from(m: Method) -> Self {
        match m {
            Method::Head => Self::Head,
            Method::Connect => Self::Connect,
            _ => Self::Other,
        }
    }
}
pub(crate) use marbhttp_header_secure::_token_list::{display_raw_token_list, encode_mapped_tokens, encode_raw_token_list, format_raw_token_list, validate_token_list, TokenListIter};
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
macro_rules! impl_token_list_header {
    ($ty:ident, $iter:ident, $err:ty, $kh:ident, $parse_fn:ident, $parse_doc:literal, $iter_doc:literal, $enc_doc:literal, $fmt_doc:literal) => {
        impl<'a> $ty<'a> {
            #[doc = $parse_doc]
            #[inline]
            pub fn parse(input: &'a [u8]) -> core::result::Result<Self, $err> {
                $parse_fn(input)
            }
            #[doc = $iter_doc]
            #[inline(always)]
            pub const fn iter(&self) -> $iter<'a> {
                $iter(crate::TokenListIter::new(self.raw))
            }
            #[doc = $enc_doc]
            #[inline]
            pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> core::result::Result<usize, crate::SinkOverflow> {
                crate::encode_raw_token_list(self.raw, out)
            }
            #[doc = $fmt_doc]
            #[inline]
            pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
                crate::format_raw_token_list(self.raw, dst)
            }
        }
        crate::impl_typed_header!($ty<'a>, $err, $kh);
        impl core::fmt::Display for $ty<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::display_raw_token_list(self.raw, f)
            }
        }
    };
}
#[doc = "Parsed zero-allocation RFC 9110 §10.2.1 `Allow` header value (comma-separated HTTP method tokens)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Allow<'a> {
    raw: &'a [u8],
}
def_token_list_iter!("Zero-allocation iterator over validated HTTP method tokens in an [`Allow`] header value.", AllowIter);
impl_token_list_header!(
    Allow,
    AllowIter,
    Error,
    Allow,
    parse_allow,
    "Parses an RFC 9110 §10.2.1 `Allow` header value (empty value is permitted and denotes no allowed methods).",
    "Returns a zero-allocation iterator over listed method token slices.",
    "Encodes this `Allow` header value into `out` without allocation.",
    "Formats this `Allow` header value into `dst` without allocation, returning `None` if `dst` is too small."
);
impl<'a> Allow<'a> {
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
}
#[doc = "Parses an RFC 9110 §10.2.1 `Allow` header value (empty or comma-separated `token` list)."]
#[inline]
pub fn parse_allow(input: &[u8]) -> result::Result<Allow<'_>, Error> {
    let (raw, count, _) = validate_token_list(input, Error::Token)?;
    Ok(Allow { raw: if count == 0 { b"" } else { raw } })
}
#[inline]
fn method_bytes(m: &Method) -> &[u8] {
    m.as_bytes()
}
#[doc = "Encodes a slice of [`Method`] values as a comma-separated RFC 9110 `Allow` header into `out` without allocation."]
#[inline]
pub fn encode_allow<S: ByteSink + ?Sized>(methods: &[Method], out: &mut S) -> result::Result<usize, SinkOverflow> {
    encode_mapped_tokens(methods, method_bytes, out)
}
#[doc = "Formats a slice of [`Method`] values as a comma-separated RFC 9110 `Allow` header into `dst` without allocation."]
#[inline]
pub fn format_allow_into(methods: &[Method], dst: &mut [u8]) -> Option<usize> {
    encode_allow(methods, &mut SliceSink::new(dst)).ok()
}
#[doc = "Validated RFC 9110 HTTP status code (`100..=599`)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(u16);
macro_rules! def_status_consts {
    ($($c:ident = $v:literal => $doc:literal),* $(,)?) => {
        impl StatusCode {
            $(#[doc = $doc] pub const $c: Self = Self($v);)*
        }
    };
}
impl StatusCode {
    /// Validates and constructs a [`StatusCode`] if `code` is in `100..=599`.
    #[inline]
    pub const fn from_u16(code: u16) -> Option<Self> {
        if code >= 100 && code <= 599 {
            Some(Self(code))
        } else {
            None
        }
    }
    /// Parses a 3-digit ASCII HTTP status code (`100..=599`).
    #[inline]
    pub const fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 3 {
            return None;
        }
        let (d0, d1, d2) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'), b[2].wrapping_sub(b'0'));
        if d0 <= 9 && d1 <= 9 && d2 <= 9 {
            Self::from_u16((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
        } else {
            None
        }
    }
    /// Returns the numeric status code (`100..=599`).
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }
    /// Returns `true` for `1xx` informational status codes.
    #[inline]
    pub const fn is_informational(self) -> bool {
        self.0 < 200
    }
    /// Returns `true` for `2xx` success status codes.
    #[inline]
    pub const fn is_success(self) -> bool {
        self.0 >= 200 && self.0 < 300
    }
    /// Returns `true` for `3xx` redirection status codes.
    #[inline]
    pub const fn is_redirection(self) -> bool {
        self.0 >= 300 && self.0 < 400
    }
    /// Returns `true` for `4xx` client error status codes.
    #[inline]
    pub const fn is_client_error(self) -> bool {
        self.0 >= 400 && self.0 < 500
    }
    /// Returns `true` for `5xx` server error status codes.
    #[inline]
    pub const fn is_server_error(self) -> bool {
        self.0 >= 500
    }
    /// Returns the canonical IANA/RFC 9110 reason phrase for common status codes.
    #[inline]
    pub const fn canonical_reason(self) -> Option<&'static str> {
        let r = marbhttp_header_secure::canonical_reason(self.0);
        if r.is_empty() {
            None
        } else {
            Some(r)
        }
    }
}
def_status_consts!(
    CONTINUE = 100 => "`100 Continue`",
    SWITCHING_PROTOCOLS = 101 => "`101 Switching Protocols`",
    EARLY_HINTS = 103 => "`103 Early Hints`",
    OK = 200 => "`200 OK`",
    CREATED = 201 => "`201 Created`",
    ACCEPTED = 202 => "`202 Accepted`",
    NON_AUTHORITATIVE_INFORMATION = 203 => "`203 Non-Authoritative Information`",
    NO_CONTENT = 204 => "`204 No Content`",
    RESET_CONTENT = 205 => "`205 Reset Content`",
    PARTIAL_CONTENT = 206 => "`206 Partial Content`",
    MULTIPLE_CHOICES = 300 => "`300 Multiple Choices`",
    MOVED_PERMANENTLY = 301 => "`301 Moved Permanently`",
    FOUND = 302 => "`302 Found`",
    SEE_OTHER = 303 => "`303 See Other`",
    NOT_MODIFIED = 304 => "`304 Not Modified`",
    TEMPORARY_REDIRECT = 307 => "`307 Temporary Redirect`",
    PERMANENT_REDIRECT = 308 => "`308 Permanent Redirect`",
    BAD_REQUEST = 400 => "`400 Bad Request`",
    UNAUTHORIZED = 401 => "`401 Unauthorized`",
    PAYMENT_REQUIRED = 402 => "`402 Payment Required`",
    FORBIDDEN = 403 => "`403 Forbidden`",
    NOT_FOUND = 404 => "`404 Not Found`",
    METHOD_NOT_ALLOWED = 405 => "`405 Method Not Allowed`",
    NOT_ACCEPTABLE = 406 => "`406 Not Acceptable`",
    PROXY_AUTHENTICATION_REQUIRED = 407 => "`407 Proxy Authentication Required`",
    REQUEST_TIMEOUT = 408 => "`408 Request Timeout`",
    CONFLICT = 409 => "`409 Conflict`",
    GONE = 410 => "`410 Gone`",
    LENGTH_REQUIRED = 411 => "`411 Length Required`",
    PRECONDITION_FAILED = 412 => "`412 Precondition Failed`",
    PAYLOAD_TOO_LARGE = 413 => "`413 Payload Too Large`",
    URI_TOO_LONG = 414 => "`414 URI Too Long`",
    UNSUPPORTED_MEDIA_TYPE = 415 => "`415 Unsupported Media Type`",
    RANGE_NOT_SATISFIABLE = 416 => "`416 Range Not Satisfiable`",
    EXPECTATION_FAILED = 417 => "`417 Expectation Failed`",
    MISDIRECTED_REQUEST = 421 => "`421 Misdirected Request`",
    UNPROCESSABLE_ENTITY = 422 => "`422 Unprocessable Entity`",
    UPGRADE_REQUIRED = 426 => "`426 Upgrade Required`",
    PRECONDITION_REQUIRED = 428 => "`428 Precondition Required`",
    TOO_MANY_REQUESTS = 429 => "`429 Too Many Requests`",
    REQUEST_HEADER_FIELDS_TOO_LARGE = 431 => "`431 Request Header Fields Too Large`",
    UNAVAILABLE_FOR_LEGAL_REASONS = 451 => "`451 Unavailable For Legal Reasons`",
    INTERNAL_SERVER_ERROR = 500 => "`500 Internal Server Error`",
    NOT_IMPLEMENTED = 501 => "`501 Not Implemented`",
    BAD_GATEWAY = 502 => "`502 Bad Gateway`",
    SERVICE_UNAVAILABLE = 503 => "`503 Service Unavailable`",
    GATEWAY_TIMEOUT = 504 => "`504 Gateway Timeout`",
    HTTP_VERSION_NOT_SUPPORTED = 505 => "`505 HTTP Version Not Supported`",
    INSUFFICIENT_STORAGE = 507 => "`507 Insufficient Storage`",
    LOOP_DETECTED = 508 => "`508 Loop Detected`",
    NETWORK_AUTHENTICATION_REQUIRED = 511 => "`511 Network Authentication Required`",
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
struct CompatSliceSink<'a, 'h, 'b>(&'a mut simd::InitBuf<'h, Header<'b>>);
#[forbid(unsafe_code)]
impl<'b> HeaderSink<'b> for CompatSliceSink<'_, '_, 'b> {
    fn cap(&self) -> usize {
        self.0.cap()
    }
    fn push(&mut self, buf: &'b [u8], idx: usize, n: span::Span, v: span::Span) {
        self.0.push(idx, Header { name: simd::ascii_or_empty(n.as_slice(buf)), value: v.as_slice(buf) });
    }
    fn fold(&mut self, buf: &'b [u8], idx: usize, mut pos: usize, vend: usize) {
        let Some(prev) = self.0.get_mut(idx).map(|h| &mut h.value) else {
            return;
        };
        if prev.is_empty() {
            pos = skip_ows(&buf[..vend], pos);
            *prev = &buf[pos..vend];
        } else {
            let off = prev.as_ptr().addr() - buf.as_ptr().addr();
            if vend > off {
                *prev = &buf[off..vend];
            }
        }
    }
}
macro_rules! def_parser_config {
    ($($doc:literal, $s:ident / $w:ident / $g:ident),* $(,)?) => {
        #[doc = "Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs."]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct ParserConfig {
            $(pub(crate) $s: bool,)*
        }
        impl ParserConfig {
            #[doc = "Creates a strict `ParserConfig` with all leniency options disabled."]
            #[inline(always)]
            pub const fn new() -> Self {
                Self { $($s: false,)* }
            }
            $(
                #[doc = "Sets the corresponding parser leniency option in place."]
                pub fn $s(&mut self, value: bool) -> &mut Self {
                    self.$s = value;
                    self
                }
                #[doc = "Consuming builder setter for the corresponding parser leniency option."]
                #[inline(always)]
                pub const fn $w(mut self, value: bool) -> Self {
                    self.$s = value;
                    self
                }
                #[doc = "Returns whether the corresponding parser leniency option is enabled."]
                #[inline(always)]
                pub const fn $g(&self) -> bool {
                    self.$s
                }
            )*
        }
    };
}
for_each_compat_leniency_flag!(def_parser_config);
#[forbid(unsafe_code)]
impl ParserConfig {
    /// Parses an HTTP/1.x request using this configuration.
    pub fn parse_request<'b>(&self, req: &mut Request<'_, 'b>, buf: &'b [u8]) -> Result<usize> {
        req.parse_cfg(buf, &span::SpanConfig::from(self))
    }
    /// Parses an HTTP/1.x request into uninitialized header storage using this configuration.
    pub fn parse_request_with_uninit_headers<'h, 'b>(&self, req: &mut Request<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        req.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h)
    }
    /// Parses an HTTP/1.x response using this configuration.
    pub fn parse_response<'b>(&self, resp: &mut Response<'_, 'b>, buf: &'b [u8]) -> Result<usize> {
        resp.parse_cfg(buf, &span::SpanConfig::from(self))
    }
    /// Parses an HTTP/1.x response into uninitialized header storage using this configuration.
    pub fn parse_response_with_uninit_headers<'h, 'b>(&self, resp: &mut Response<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        resp.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h)
    }
}
macro_rules! def_strict_msg {
    (
        $doc:literal, $ty:ident, $Head:ty, $($disp:ident)::+, $is_resp:expr,
        ($($fdoc:literal, $f:ident : $ft:ty),*),
        |$ns:ident, $nb:ident, $no:ident, $nr:ident| $native:expr,
        |$fs:ident, $fb:ident, $fc:ident, $fh:ident, $fa:ident| $fast:expr,
        |$s:ident, $b:ident, $c:ident| $line:expr
    ) => {
        #[doc = $doc]
        #[derive(Debug, Eq, PartialEq)]
        pub struct $ty<'headers, 'buf> {
            $(#[doc = $fdoc] pub $f: Option<$ft>,)*
            #[doc = "Slice of parsed headers referencing `buf`."]
            pub headers: &'headers mut [Header<'buf>],
        }
        #[forbid(unsafe_code)]
        impl<'h, 'b> $ty<'h, 'b> {
            #[doc = "Creates a new message backed by `headers`."]
            #[inline]
            pub fn new(headers: &'h mut [Header<'b>]) -> Self {
                Self { $($f: None,)* headers }
            }
            #[cold]
            #[inline(never)]
            fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: &mut simd::InitBuf<'_, Header<'b>>) -> Result<(usize, usize)> {
                $(self.$f = None;)*
                dst.clear();
                let ($s, mut sink) = (self, CompatSliceSink(dst));
                DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None)))
            }
            #[inline]
            fn parse_core<const RESTORE_ON_ERR: bool>(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, out: &mut simd::InitBuf<'_, Header<'b>>) -> Result<(usize, usize)> {
                if $fb.len() <= simd::MAX_TOTAL {
                    let mut $fh = <$Head>::default();
                    match $($disp)::+::<RESTORE_ON_ERR>($fb, &mut $fh, out) {
                        Ok((pos, $fa)) => {
                            let $fs = self;
                            $fast;
                            return Ok(Status::Complete((pos, $fh.count)));
                        }
                        Err(span::Error::Incomplete) => {
                            $(self.$f = None;)*
                            return Ok(Status::Partial);
                        }
                        Err(_) => {}
                    }
                }
                self.parse_core_slow($fb, $fc, out)
            }
            #[inline(always)]
            fn finish_slice(&mut self, orig: &'h mut [Header<'b>], res: Result<(usize, usize)>) -> Result<usize> {
                match res {
                    Ok(Status::Complete((pos, c))) => {
                        self.headers = &mut orig[..c];
                        Ok(Status::Complete(pos))
                    }
                    r => {
                        self.headers = orig;
                        r.map(|_| Status::Partial)
                    }
                }
            }
            #[inline(always)]
            fn finish_uninit(&mut self, ib: simd::InitBuf<'h, Header<'b>>, res: Result<(usize, usize)>) -> Result<usize> {
                match res? {
                    Status::Complete((pos, _)) => {
                        self.headers = ib.into_init_mut();
                        Ok(Status::Complete(pos))
                    }
                    Status::Partial => Ok(Status::Partial),
                }
            }
            #[inline]
            fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> {
                let o = core::mem::take(&mut self.headers);
                let mut ib = simd::InitBuf::from_slice(o);
                let r = self.parse_core::<true>(buf, cfg, &mut ib);
                self.finish_slice(o, r)
            }
            #[inline]
            fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
                self.parse_uninit_cfg_ib(buf, cfg, simd::InitBuf::new(h))
            }
            #[inline]
            fn parse_uninit_cfg_ib(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, mut ib: simd::InitBuf<'h, Header<'b>>) -> Result<usize> {
                let r = self.parse_core::<false>(buf, cfg, &mut ib);
                self.finish_uninit(ib, r)
            }
            #[cold]
            #[inline(never)]
            fn parse_slow_slice(&mut self, buf: &'b [u8], orig: &'h mut [Header<'b>]) -> Result<usize> {
                let mut ib = simd::InitBuf::from_slice(orig);
                let r = self.parse_core_slow(buf, &span::SpanConfig::new(), &mut ib);
                self.finish_slice(orig, r)
            }
            #[cold]
            #[inline(never)]
            fn parse_slow_uninit_ib(&mut self, buf: &'b [u8], mut ib: simd::InitBuf<'h, Header<'b>>) -> Result<usize> {
                let r = self.parse_core_slow(buf, &span::SpanConfig::new(), &mut ib);
                self.finish_uninit(ib, r)
            }
            #[doc = "Parses an HTTP/1.x message from `buf` using default strict rules."]
            #[inline]
            pub fn parse(&mut self, $nb: &'b [u8]) -> Result<usize> {
                let orig = core::mem::take(&mut self.headers);
                let $ns = self;
                let mut ib = simd::InitBuf::from_slice(&mut *orig);
                let $no = &mut ib;
                const $nr: bool = true;
                match $native {
                    Some(Ok((pos, c))) => {
                        $ns.headers = &mut orig[..c];
                        return Ok(Status::Complete(pos));
                    }
                    Some(Err(span::Error::Incomplete)) => {
                        $($ns.$f = None;)*
                        $ns.headers = orig;
                        return Ok(Status::Partial);
                    }
                    Some(Err(_)) => return $ns.parse_slow_slice($nb, orig),
                    None => {}
                }
                $ns.headers = orig;
                $ns.parse_cfg($nb, &span::SpanConfig::new())
            }
            #[doc = "Parses an HTTP/1.x message into uninitialized header storage using default strict rules."]
            #[inline]
            pub fn parse_with_uninit_headers(&mut self, $nb: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
                let $ns = self;
                let mut ib = simd::InitBuf::new(h);
                let $no = &mut ib;
                const $nr: bool = false;
                match $native {
                    Some(Ok((pos, _))) => {
                        $ns.headers = ib.into_init_mut();
                        return Ok(Status::Complete(pos));
                    }
                    Some(Err(span::Error::Incomplete)) => {
                        $($ns.$f = None;)*
                        return Ok(Status::Partial);
                    }
                    Some(Err(_)) => {
                        ib.clear();
                        return $ns.parse_slow_uninit_ib($nb, ib);
                    }
                    None => {}
                }
                $ns.parse_uninit_cfg_ib($nb, &span::SpanConfig::new(), ib)
            }
        }
    };
}
#[inline(always)]
fn dispatch_req_compat<'b, const RESTORE_ON_ERR: bool>(b: &'b [u8], h: &mut span::RequestHead, o: &mut simd::InitBuf<'_, Header<'b>>) -> result::Result<(usize, (&'b str, &'b str)), span::Error> {
    simd::dispatch_parse_compat::<RESTORE_ON_ERR>(b, h, o).map(|(p, m, path)| (p, (m, path)))
}
def_strict_msg!(
    "Parsed HTTP/1.x request referencing slices of the input buffer.",
    Request,
    span::RequestHead,
    dispatch_req_compat,
    false,
    ("Parsed HTTP request method (e.g. `\"GET\"`).", method: &'buf str, "Parsed HTTP request target/path.", path: &'buf str, "HTTP/1.x minor version (`0` or `1`).", version: u8),
    |r, b, o, R| simd::try_parse_request_compat_native::<R>(b, o).map(|res| res.map(|(m, p, v, pos, c)| { (r.method, r.path, r.version) = (Some(m), Some(p), Some(v)); (pos, c) })),
    |r, _b, _c, h, mp| {
        let (method, path) = mp;
        (r.method, r.path, r.version) = (Some(method), Some(path), Some(h.version));
    },
    |r, b, c| {
        scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| {
            (r.method, r.path, r.version) = (Some(simd::ascii_or_empty(ms.as_slice(b))), Some(str::from_utf8(ps.as_slice(b)).unwrap_or("")), Some(v));
            p
        })
    }
);
def_strict_msg!(
    "Parsed HTTP/1.x response referencing slices of the input buffer.",
    Response,
    span::ResponseHead,
    simd::dispatch_parse_response_compat,
    true,
    ("HTTP/1.x minor version (`0` or `1`).", version: u8, "Three-digit HTTP status code (e.g. `200`).", code: u16, "ASCII reason phrase (empty if non-ASCII).", reason: &'buf str),
    |r, b, o, R| simd::try_parse_response_compat_native::<R>(b, o).map(|res| res.map(|(v, code, rs, pos, c)| { (r.version, r.code, r.reason) = (Some(v), Some(code), Some(rs)); (pos, c) })),
    |r, _b, c, h, reason_in| {
        let mut reason = reason_in;
        if c.allow_multiple_spaces_in_response_status_delimiters {
            while let Some(rest) = reason.strip_prefix(' ') {
                reason = rest;
            }
        }
        (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(reason));
    },
    |r, b, c| {
        scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| {
            (r.version, r.code, r.reason) = (Some(v), Some(co), Some(simd::ascii_or_empty(rs.as_slice(b))));
            p
        })
    }
);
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
#[forbid(unsafe_code)]
#[cold]
#[inline(never)]
fn parse_headers_slow<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
    let mut u = simd::InitBuf::from_slice(dst);
    let mut sink = CompatSliceSink(&mut u);
    match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? {
        Status::Complete((pos, _count)) => Ok(Status::Complete((pos, u.into_init()))),
        Status::Partial => Ok(Status::Partial),
    }
}
#[forbid(unsafe_code)]
#[doc = "Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration."]
#[inline]
pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
    if src.len() <= simd::MAX_TOTAL {
        match simd::dispatch_parse_headers_compat(src, dst) {
            Ok((pos, count)) => return Ok(Status::Complete((pos, &dst[..count]))),
            Err(span::Error::Incomplete) => return Ok(Status::Partial),
            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
        }
    }
    parse_headers_slow(src, dst)
}
#[inline(always)]
fn parse_chunk_size_inner(buf: &[u8], max_ext: Option<usize>) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
    match marbhttp_header_secure::_chunk::parse_chunk_size(buf, max_ext) {
        Ok(Some(v)) => Ok(Status::Complete(v)),
        Ok(None) => Ok(Status::Partial),
        Err(_) => Err(InvalidChunkSize),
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
/// Re-exports canonical codecs from [`marbhttp_header_secure::range`] with SIMD-accelerated `parse_byte_ranges_into`.
///
/// ```
/// use marbhttp_header::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};
/// let (mut specs, mut out) = ([ByteRangeSpec::From(0); 4], [ResolvedByteRange { start: 0, end: 0 }; 4]);
/// let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs).unwrap();
/// assert_eq!((resolve_byte_ranges(&specs[..n], 100, &mut out).unwrap(), out[0], out[1]), (2, ResolvedByteRange { start: 0, end: 9 }, ResolvedByteRange { start: 95, end: 99 }));
/// ```
#[forbid(unsafe_code)]
pub mod range {
    #[doc(hidden)]
    pub(crate) use marbhttp_header_secure::range::{_swar_dec4_le as swar_dec4_le, _swar_dec8_le as swar_dec8_le};
    pub use marbhttp_header_secure::range::{
        coalesce_byte_ranges, format_content_range, format_unsatisfied_content_range, parse_content_range, parse_if_range, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced, ByteRangeIter,
        ByteRangeSpec, ContentRange, IfRange, RangeError, ResolvedByteRange,
    };

    /// Parses a `Range` header value into `out`, returning the number of specs written.
    #[inline]
    pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if input.len() >= 16 && marbhttp_header_secure::range::_has_bytes_eq_fast(input) {
            #[cfg(target_arch = "x86_64")]
            return match crate::simd::parse_byte_ranges_fast_x86(input, out) {
                Ok(n) => Ok(n),
                Err((at, cnt)) => marbhttp_header_secure::range::_parse_byte_ranges_slow(input, at, cnt, out),
            };
            #[cfg(target_arch = "aarch64")]
            return match crate::simd::parse_byte_ranges_fast_neon(input, out) {
                Ok(n) => Ok(n),
                Err((at, cnt)) => marbhttp_header_secure::range::_parse_byte_ranges_slow(input, at, cnt, out),
            };
        }
        marbhttp_header_secure::range::parse_byte_ranges_into(input, out)
    }
}

/// SIMD/SWAR-accelerated zero-copy RFC 9112 §3.2 request-target and RFC 3986 authority parser.
///
/// Re-exports canonical codecs from [`marbhttp_header_secure::uri`] with SIMD-accelerated `parse_target*` fast paths.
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
#[forbid(unsafe_code)]
pub mod uri {
    pub use marbhttp_header_secure::uri::{
        encode_query_pairs_checked as encode_query_pairs, encode_query_pairs_slice, form_decode, form_decode_slice, is_clean_path, normalize_path as normalize_path_to_sink, normalize_path_norm as normalize_path,
        normalize_path_slice, parse_authority, parse_authority_bytes, parse_path_and_query, percent_decode as percent_decode_to_sink, percent_decode_norm as percent_decode, percent_decode_slice, percent_encode,
        percent_encode_slice, percent_encoded_len, resolve_parsed_reference, resolve_reference, resolve_reference_into, resolve_reference_slice, Authority, Decoded, EncodeSet, HostKind, NormalizedPath, ParsedTarget,
        PathAndQuery, PathNormError, QueryBuildError, QueryIter, SinkQueryBuilder as QueryBuilder, TargetForm, UriBuildError, UriBuilder, UriNormalizeError, UriResolveError,
    };
    #[cfg(feature = "alloc")]
    pub use marbhttp_header_secure::uri::{encode_query_pairs_string, form_decode_cow, normalize_path_cow, percent_decode_cow, percent_encode_cow, resolve_reference_vec};
    use marbhttp_header_secure::{SecureError, Span};

    #[cold]
    #[inline(never)]
    fn parse_target_slow(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
        marbhttp_header_secure::uri::parse_target_with_browser(buf, span, allow_browser_target)
    }
    #[inline(always)]
    fn parse_target_fast(buf: &[u8], span: Span, ps: &[u8], allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
        let len = ps.len();
        if len == 0 {
            return Err(SecureError::MalformedRequestTarget);
        }
        if ps[0] == b'/' {
            if len == 1 {
                return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(PathAndQuery { path: Span { off: span.off, len: 1 }, query: None }) });
            }
            if ps[1] == b'/' {
                return Err(SecureError::MalformedRequestTarget);
            }
            if let Some(pq) = crate::simd::scan_uri_pq_fast(ps, span.off) {
                return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(pq) });
            }
        } else if let Some(parsed) = crate::simd::scan_abs_http_uri_fast(ps, span.off) {
            return Ok(parsed);
        }
        parse_target_slow(buf, span, allow_browser_target)
    }
    #[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency."]
    #[inline(always)]
    pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
        let start = span.off as usize;
        let end = start.checked_add(span.len as usize).ok_or(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid))?;
        let ps = buf.get(start..end).ok_or(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid))?;
        parse_target_fast(buf, span, ps, allow_browser_target)
    }
    #[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules."]
    #[inline(always)]
    pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> {
        parse_target_with_browser(buf, span, false)
    }
    #[doc = "Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`)."]
    #[inline(always)]
    pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> {
        let len = u32::try_from(bytes.len()).map_err(|_| SecureError::Parse(marbhttp_header_secure::ParseError::Invalid))?;
        parse_target_fast(bytes, Span { off: 0, len }, bytes, false)
    }
}
