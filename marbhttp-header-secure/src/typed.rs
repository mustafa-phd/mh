//! Zero-dependency, `no_std`-compatible [`TypedHeader`] bridge for [`crate::HeaderIndex`], `HeaderMap`, `RequestHead`, and `ResponseHead`.

use crate::{
    auth::{parse_authorization, AuthError, Credentials},
    content_disposition::{ContentDisposition, DispositionError},
    cookie::{Cookie, CookieError, HttpDate, SetCookie},
    cors::{AccessControlAllowOrigin, CorsError, CorsHeaderList, CorsMethod, CorsMethods, CorsRequestHeaders, Origin},
    forwarded::{ForwardedElement, ForwardedError, ViaHop},
    hsts::{HstsError, StrictTransportSecurity},
    link::{Link, LinkError},
    priority::{sfv::SfvError, ExtensiblePriority},
    range::{ContentRange, RangeError},
    websocket::{SecWebSocketAccept, SecWebSocketExtensions, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Upgrade, WebSocketError},
    ByteSink, KnownHeader, SecureError, SinkOverflow,
};

#[doc = "Canonical header name for a [`TypedHeader`] implementation."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypedHeaderName {
    #[doc = "One of the 70 pre-indexed [`KnownHeader`] variants (O(1) lookup on [`crate::HeaderIndex`] and `HeaderMap`)."]
    Known(KnownHeader),
    #[doc = "A custom lowercase ASCII header name (e.g. `b\"x-custom\"`)."]
    Custom(&'static [u8]),
}
impl TypedHeaderName {
    #[doc = "Returns the canonical lowercase ASCII header name bytes."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'static [u8] {
        match *self {
            Self::Known(kh) => kh.as_bytes(),
            Self::Custom(name) => name,
        }
    }
    #[doc = "Returns the [`KnownHeader`] variant if this name is pre-indexed."]
    #[inline(always)]
    pub const fn as_known(&self) -> Option<KnownHeader> {
        match *self {
            Self::Known(kh) => Some(kh),
            Self::Custom(_) => None,
        }
    }
}
#[doc = "Error returned when encoding and inserting/appending a [`TypedHeader`] into a header container."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypedInsertError<E> {
    #[doc = "Encoding the typed header value into a [`ByteSink`] failed."]
    Encode(E),
    #[doc = "Inserting the encoded header into the map failed validation or capacity limits."]
    Header(SecureError),
}
impl<E: core::fmt::Display> core::fmt::Display for TypedInsertError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encode(e) => core::fmt::Display::fmt(e, f),
            Self::Header(e) => core::fmt::Display::fmt(e, f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for TypedInsertError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Encode(e) => Some(e),
            Self::Header(e) => Some(e),
        }
    }
}
/// Strongly-typed HTTP header codec bridging raw wire slices and structured header types.
///
/// ```
/// use marbhttp_header_secure::{SliceSink, StrictTransportSecurity, TypedHeader};
/// let hsts = StrictTransportSecurity::decode(b"max-age=31536000; includeSubDomains").unwrap();
/// assert_eq!((hsts.max_age, hsts.include_sub_domains), (31_536_000, true));
/// let mut buf = [0u8; 64];
/// let mut sink = SliceSink::new(&mut buf);
/// TypedHeader::encode(&hsts, &mut sink).unwrap();
/// assert_eq!(sink.as_slice(), b"max-age=31536000; includeSubDomains");
/// ```
pub trait TypedHeader<'a>: Sized {
    #[doc = "Error returned when decoding a raw header value into `Self`."]
    type DecodeError;
    #[doc = "Error returned when encoding `Self` into a [`ByteSink`]."]
    type EncodeError;
    #[doc = "Canonical header name associated with this type."]
    const NAME: TypedHeaderName;
    #[doc = "Decodes a single raw header field value slice into `Self`."]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError>;
    #[doc = "Encodes `self` into `out`, returning the number of bytes written."]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError>;
}
#[doc = "Extension of [`TypedHeader`] for headers whose multiple wire field lines can be combined per RFC 9110 §5.3."]
pub trait CombinableTypedHeader<'a>: TypedHeader<'a> {
    #[doc = "Combines a subsequent raw wire field value into `self` in header order."]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError>;
}
#[doc = "Decodes and combines all raw header field values yielded by `values` into a single [`CombinableTypedHeader`]."]
#[inline]
pub fn decode_combined<'a, H: CombinableTypedHeader<'a>>(mut values: impl Iterator<Item = &'a [u8]>) -> Option<Result<H, H::DecodeError>> {
    let mut acc = match H::decode(values.next()?) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    for next in values {
        if let Err(e) = acc.combine_value(next) {
            return Some(Err(e));
        }
    }
    Some(Ok(acc))
}

macro_rules! impl_typed_headers { ($($ty:ty => ($name:expr, $de:ty, $ee:ty, $dec:expr, $enc:expr);)+) => { $(
        impl<'a> TypedHeader<'a> for $ty {
            type DecodeError = $de; type EncodeError = $ee; const NAME: TypedHeaderName = $name;
            #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { ($dec)(value) }
            #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { ($enc)(self, out) }
        }
    )+ }; }
impl_typed_headers! {
    StrictTransportSecurity => (TypedHeaderName::Known(KnownHeader::StrictTransportSecurity), HstsError, SinkOverflow, Self::parse, Self::encode);
    ExtensiblePriority => (TypedHeaderName::Custom(b"priority"), SfvError, SinkOverflow, |v| Self::parse(v).ok_or(SfvError::InvalidSyntax), |s: &Self, o| Self::encode(*s, o));
    Credentials<'a> => (TypedHeaderName::Known(KnownHeader::Authorization), AuthError, AuthError, parse_authorization, Self::encode);
    Cookie<'a> => (TypedHeaderName::Known(KnownHeader::Cookie), CookieError, CookieError, Self::parse, Self::encode);
    SetCookie<'a> => (TypedHeaderName::Known(KnownHeader::SetCookie), CookieError, CookieError, Self::parse, Self::encode);
    HttpDate => (TypedHeaderName::Known(KnownHeader::Date), CookieError, SinkOverflow, Self::_parse_rfc9110, |s: &Self, o| Self::encode(*s, o));
    ContentDisposition<'a> => (TypedHeaderName::Known(KnownHeader::ContentDisposition), DispositionError, DispositionError, Self::parse, Self::encode);
    Origin<'a> => (TypedHeaderName::Known(KnownHeader::Origin), CorsError, CorsError, crate::cors::parse_origin, Self::encode);
    AccessControlAllowOrigin<'a> => (TypedHeaderName::Known(KnownHeader::AccessControlAllowOrigin), CorsError, CorsError, crate::cors::parse_allow_origin, Self::encode);
    CorsMethod<'a> => (TypedHeaderName::Known(KnownHeader::AccessControlRequestMethod), CorsError, CorsError, crate::cors::parse_request_method, Self::encode);
    CorsMethods<'a> => (TypedHeaderName::Known(KnownHeader::AccessControlAllowMethods), CorsError, CorsError, crate::cors::parse_allow_methods, Self::encode);
    CorsRequestHeaders<'a> => (TypedHeaderName::Known(KnownHeader::AccessControlRequestHeaders), CorsError, CorsError, crate::cors::parse_request_headers, Self::encode);
    CorsHeaderList<'a> => (TypedHeaderName::Known(KnownHeader::AccessControlAllowHeaders), CorsError, CorsError, crate::cors::parse_allow_headers, Self::encode);
    ForwardedElement<'a> => (TypedHeaderName::Known(KnownHeader::Forwarded), ForwardedError, ForwardedError, Self::parse, Self::encode);
    ViaHop<'a> => (TypedHeaderName::Known(KnownHeader::Via), ForwardedError, ForwardedError, Self::parse, Self::encode);
    Upgrade<'a> => (TypedHeaderName::Known(KnownHeader::Upgrade), WebSocketError, SinkOverflow, Self::parse, Self::encode);
    SecWebSocketKey => (TypedHeaderName::Known(KnownHeader::SecWebSocketKey), WebSocketError, SinkOverflow, Self::parse, Self::encode);
    SecWebSocketAccept => (TypedHeaderName::Known(KnownHeader::SecWebSocketAccept), WebSocketError, SinkOverflow, Self::parse, Self::encode);
    SecWebSocketVersion => (TypedHeaderName::Known(KnownHeader::SecWebSocketVersion), WebSocketError, SinkOverflow, Self::parse, Self::encode);
    SecWebSocketProtocol<'a> => (TypedHeaderName::Known(KnownHeader::SecWebSocketProtocol), WebSocketError, SinkOverflow, Self::parse, Self::encode);
    ContentRange => (TypedHeaderName::Known(KnownHeader::ContentRange), RangeError, SinkOverflow, Self::parse, Self::encode);
    Link<'a> => (TypedHeaderName::Known(KnownHeader::Link), LinkError, LinkError, Self::parse, Self::encode);
    SecWebSocketExtensions<'a> => (TypedHeaderName::Known(KnownHeader::SecWebSocketExtensions), WebSocketError, SinkOverflow, Self::parse, Self::encode);
}
impl<'a> CombinableTypedHeader<'a> for ExtensiblePriority {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.merge(value).ok_or(SfvError::InvalidSyntax)
    }
}
#[cfg(feature = "alloc")]
impl_typed_headers! {
    crate::cookie::Cookies<'a> => (TypedHeaderName::Known(KnownHeader::Cookie), CookieError, CookieError, Self::parse, Self::encode);
}
#[cfg(feature = "alloc")]
impl<'a> CombinableTypedHeader<'a> for crate::cookie::Cookies<'a> {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.combine(value)
    }
}

macro_rules! def_known_newtype {
    (
        $(#[$m:meta])*
        pub struct $ty:ident ($inner:ty) => $kh:ident, $de:ty, $ee:ty, $dec:expr, $enc:expr;
    ) => {
        $(#[$m])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty(pub $inner);

        impl $ty {
            /// Parses a raw header value into `Self`.
            #[inline]
            pub fn parse(value: &[u8]) -> Result<Self, $de> {
                ($dec)(value).map(Self)
            }

            /// Transactionally encodes `self` into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, $ee> {
                ($enc)(&self.0, out)
            }
        }

        impl<'a> TypedHeader<'a> for $ty {
            type DecodeError = $de;
            type EncodeError = $ee;
            const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::$kh);

            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }

            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
        }
    };
}

macro_rules! def_known_ref_newtype {
    (
        $(#[$m:meta])*
        pub struct $ty:ident <'a> ($inner:ty) => $kh:ident, $de:ty, $ee:ty, $dec:expr, $enc:expr;
    ) => {
        $(#[$m])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct $ty<'a>(pub $inner);

        impl<'a> $ty<'a> {
            /// Parses a raw header value into `Self`.
            #[inline]
            pub fn parse(value: &'a [u8]) -> Result<Self, $de> {
                ($dec)(value).map(Self)
            }

            /// Transactionally encodes `self` into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, $ee> {
                ($enc)(&self.0, out)
            }
        }

        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = $de;
            type EncodeError = $ee;
            const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::$kh);

            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }

            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
        }
    };
}

macro_rules! def_validated_slice_header {
    (
        $(#[$m:meta])*
        pub struct $ty:ident => $kh:ident, $validate:expr;
    ) => {
        $(#[$m])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty<'a>(&'a [u8]);

        impl<'a> $ty<'a> {
            /// Parses and validates a raw header value into `Self` (trimming HTTP OWS).
            #[inline]
            pub fn parse(value: &'a [u8]) -> Result<Self, SecureError> {
                let s = crate::trim_ows(value);
                ($validate)(s)?;
                Ok(Self(s))
            }

            /// Returns the validated, OWS-trimmed wire byte slice.
            #[inline(always)]
            pub const fn as_bytes(&self) -> &'a [u8] {
                self.0
            }

            /// Transactionally encodes the validated wire bytes into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                crate::sink::write_atomic(out, |s| s.try_extend_from_slice(self.0))
            }
        }

        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = SecureError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::$kh);

            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }

            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
        }
    };
}

#[inline]
fn validate_uri_ref_header(s: &[u8]) -> Result<(), SecureError> {
    crate::ensure!(!s.is_empty() && crate::value_control_free(s) && !s.iter().any(|&b| b == b' ' || b == b'\t'), SecureError::MalformedHeaderValue);
    Ok(())
}

#[inline]
fn validate_text_header(s: &[u8]) -> Result<(), SecureError> {
    crate::ensure!(!s.is_empty() && crate::value_control_free(s), SecureError::MalformedHeaderValue);
    Ok(())
}

#[inline]
fn validate_tchar_header(s: &[u8]) -> Result<(), SecureError> {
    crate::ensure!(crate::is_tchar(s), SecureError::MalformedHeaderValue);
    Ok(())
}

#[inline]
fn validate_host_header(s: &[u8]) -> Result<(), SecureError> {
    let _ = crate::uri::parse_authority_bytes(s)?;
    Ok(())
}

def_validated_slice_header! {
    /// Typed RFC 9110 §7.2 `Host` header (`host[:port]` or `[IPv6][:port]`).
    pub struct Host => Host, validate_host_header;
}

impl<'a> Host<'a> {
    /// Parses the validated `Host` header into its [`crate::uri::Authority`] components.
    #[inline]
    pub fn authority(&self) -> Result<crate::uri::Authority, SecureError> {
        crate::uri::parse_authority_bytes(self.0)
    }
}

def_known_newtype! {
    /// Typed RFC 9110 §8.6 `Content-Length` header.
    pub struct ContentLength(u64) => ContentLength, SecureError, SinkOverflow,
        |v: &[u8]| crate::parse_content_length(crate::trim_ows(v)).ok_or(SecureError::MalformedContentLength),
        |n: &u64, out: &mut S| crate::sink::write_atomic(out, |s| crate::write_u64_sink(*n, s));
}

def_known_newtype! {
    /// Typed RFC 9110 §8.8.2 `Last-Modified` header.
    pub struct LastModified(HttpDate) => LastModified, CookieError, SinkOverflow,
        HttpDate::_parse_rfc9110,
        |d: &HttpDate, out: &mut S| HttpDate::encode(*d, out);
}

def_known_newtype! {
    /// Typed RFC 9111 §5.3 `Expires` header.
    pub struct Expires(HttpDate) => Expires, CookieError, SinkOverflow,
        HttpDate::_parse_rfc9110,
        |d: &HttpDate, out: &mut S| HttpDate::encode(*d, out);
}

def_known_newtype! {
    /// Typed RFC 9110 §13.1.3 `If-Modified-Since` header.
    pub struct IfModifiedSince(HttpDate) => IfModifiedSince, CookieError, SinkOverflow,
        HttpDate::_parse_rfc9110,
        |d: &HttpDate, out: &mut S| HttpDate::encode(*d, out);
}

def_known_newtype! {
    /// Typed RFC 9110 §13.1.4 `If-Unmodified-Since` header.
    pub struct IfUnmodifiedSince(HttpDate) => IfUnmodifiedSince, CookieError, SinkOverflow,
        HttpDate::_parse_rfc9110,
        |d: &HttpDate, out: &mut S| HttpDate::encode(*d, out);
}

def_known_ref_newtype! {
    /// Typed RFC 9110 §11.7.2 `Proxy-Authorization` header.
    pub struct ProxyAuthorization<'a>(Credentials<'a>) => ProxyAuthorization, AuthError, AuthError,
        parse_authorization,
        |c: &Credentials<'a>, out: &mut S| c.encode(out);
}

impl core::fmt::Debug for ProxyAuthorization<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ProxyAuthorization").field(&self.0).finish()
    }
}

def_known_newtype! {
    /// Typed Fetch `Access-Control-Allow-Credentials` header (`true`).
    pub struct AccessControlAllowCredentials(bool) => AccessControlAllowCredentials, CorsError, CorsError,
        crate::cors::parse_allow_credentials,
        |b: &bool, out: &mut S| crate::cors::encode_allow_credentials(*b, out);
}

def_known_newtype! {
    /// Typed Fetch `Access-Control-Max-Age` header (seconds).
    pub struct AccessControlMaxAge(u64) => AccessControlMaxAge, CorsError, CorsError,
        crate::cors::parse_max_age,
        |secs: &u64, out: &mut S| crate::cors::encode_max_age(*secs, out);
}

def_known_ref_newtype! {
    /// Typed Fetch `Access-Control-Expose-Headers` header.
    pub struct AccessControlExposeHeaders<'a>(CorsHeaderList<'a>) => AccessControlExposeHeaders, CorsError, CorsError,
        crate::cors::parse_expose_headers,
        |list: &CorsHeaderList<'a>, out: &mut S| list.encode(out);
}

impl core::fmt::Debug for AccessControlExposeHeaders<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("AccessControlExposeHeaders").field(&self.0).finish()
    }
}

def_validated_slice_header! {
    /// Typed RFC 9110 §14.3 `Accept-Ranges` header (`bytes`, `none`, or valid range-unit token).
    pub struct AcceptRanges => AcceptRanges, validate_tchar_header;
}

def_validated_slice_header! {
    /// Typed RFC 9110 §10.2.2 `Location` URI-reference header.
    pub struct Location => Location, validate_uri_ref_header;
}

def_validated_slice_header! {
    /// Typed RFC 9110 §10.1.3 `Referer` URI-reference header.
    pub struct Referer => Referer, validate_uri_ref_header;
}

def_validated_slice_header! {
    /// Typed RFC 9110 §10.1.5 `User-Agent` header.
    pub struct UserAgent => UserAgent, validate_text_header;
}

def_validated_slice_header! {
    /// Typed RFC 9110 §10.2.4 `Server` header.
    pub struct Server => Server, validate_text_header;
}

def_known_newtype! {
    /// Typed RFC 9110 §7.6.2 `Max-Forwards` header.
    pub struct MaxForwards(u64) => MaxForwards, SecureError, SinkOverflow,
        |v: &[u8]| crate::parse_u64_decimal(crate::trim_ows(v), SecureError::MalformedHeaderValue, SecureError::MalformedHeaderValue),
        |n: &u64, out: &mut S| crate::sink::write_atomic(out, |s| crate::write_u64_sink(*n, s));
}

const MAX_COMBINED_LINES: usize = 8;

#[inline]
fn validate_connection_line(raw: &[u8]) -> Result<&[u8], SecureError> {
    let s = crate::trim_ows(raw);
    crate::ensure!(!s.is_empty(), SecureError::MalformedHeaderValue);
    let mut count = 0usize;
    for part in s.split(|&b| b == b',') {
        let tok = crate::trim_ows(part);
        if tok.is_empty() {
            continue;
        }
        crate::ensure!(crate::is_tchar(tok), SecureError::MalformedHeaderValue);
        count += 1;
    }
    crate::ensure!(count > 0, SecureError::MalformedHeaderValue);
    Ok(s)
}

/// Typed RFC 9110 §7.6.1 `Connection` header supporting RFC 9110 §5.3 multi-line combination without allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Connection<'a> {
    lines: [&'a [u8]; MAX_COMBINED_LINES],
    len: u8,
}

impl<'a> Connection<'a> {
    /// Parses and validates a single `Connection` header field value.
    #[inline]
    pub fn parse(value: &'a [u8]) -> Result<Self, SecureError> {
        let s = validate_connection_line(value)?;
        let mut lines = [b"".as_slice(); MAX_COMBINED_LINES];
        lines[0] = s;
        Ok(Self { lines, len: 1 })
    }

    /// Returns the validated header line slices combined in this `Connection` header.
    #[inline(always)]
    pub fn lines(&self) -> &[&'a [u8]] {
        &self.lines[..self.len as usize]
    }

    /// Returns `true` if any combined `Connection` option matches `token` ASCII case-insensitively.
    #[inline]
    pub fn contains(&self, token: &[u8]) -> bool {
        for &line in self.lines() {
            for part in line.split(|&b| b == b',') {
                let tok = crate::trim_ows(part);
                if !tok.is_empty() && crate::eq_ascii_ci_fast(tok, token) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if `close` is present in the combined `Connection` options.
    #[inline]
    pub fn has_close(&self) -> bool {
        self.contains(b"close")
    }

    /// Returns `true` if `keep-alive` is present in the combined `Connection` options.
    #[inline]
    pub fn has_keep_alive(&self) -> bool {
        self.contains(b"keep-alive")
    }

    /// Returns `true` if `upgrade` is present in the combined `Connection` options.
    #[inline]
    pub fn has_upgrade(&self) -> bool {
        self.contains(b"upgrade")
    }

    /// Transactionally encodes the combined `Connection` header value into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        crate::sink::write_atomic(out, |s| {
            for (idx, &line) in self.lines().iter().enumerate() {
                if idx > 0 {
                    s.try_extend_from_slice(b", ")?;
                }
                s.try_extend_from_slice(line)?;
            }
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for Connection<'a> {
    type DecodeError = SecureError;
    type EncodeError = SinkOverflow;
    const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::Connection);

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

impl<'a> CombinableTypedHeader<'a> for Connection<'a> {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        let s = validate_connection_line(value)?;
        let n = self.len as usize;
        crate::ensure!(n < MAX_COMBINED_LINES, SecureError::TooLarge);
        self.lines[n] = s;
        self.len = (n + 1) as u8;
        Ok(())
    }
}

/// Typed RFC 9112 §6.1 `Transfer-Encoding` header supporting RFC 9110 §5.3 multi-line combination without allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransferEncoding<'a> {
    lines: [&'a [u8]; MAX_COMBINED_LINES],
    len: u8,
    chunked: bool,
}

impl<'a> TransferEncoding<'a> {
    /// Parses and validates a single `Transfer-Encoding` header field value using [`crate::te_chunked`].
    #[inline]
    pub fn parse(value: &'a [u8]) -> Result<Self, SecureError> {
        let chunked = crate::te_list_line(value).ok_or(SecureError::MalformedTransferEncoding)?;
        let mut lines = [b"".as_slice(); MAX_COMBINED_LINES];
        lines[0] = crate::trim_ows(value);
        Ok(Self { lines, len: 1, chunked })
    }

    /// Returns `true` if `chunked` is the final transfer coding.
    #[inline(always)]
    pub const fn is_chunked(&self) -> bool {
        self.chunked
    }

    /// Returns the validated header line slices combined in this `Transfer-Encoding` header.
    #[inline(always)]
    pub fn lines(&self) -> &[&'a [u8]] {
        &self.lines[..self.len as usize]
    }

    /// Transactionally encodes the combined `Transfer-Encoding` header value into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        crate::sink::write_atomic(out, |s| {
            for (idx, &line) in self.lines().iter().enumerate() {
                if idx > 0 {
                    s.try_extend_from_slice(b", ")?;
                }
                s.try_extend_from_slice(line)?;
            }
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for TransferEncoding<'a> {
    type DecodeError = SecureError;
    type EncodeError = SinkOverflow;
    const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::TransferEncoding);

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

impl<'a> CombinableTypedHeader<'a> for TransferEncoding<'a> {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        crate::ensure!(!self.chunked, SecureError::MalformedTransferEncoding);
        let chunked = crate::te_list_line(value).ok_or(SecureError::MalformedTransferEncoding)?;
        let n = self.len as usize;
        crate::ensure!(n < MAX_COMBINED_LINES, SecureError::TooLarge);
        self.lines[n] = crate::trim_ows(value);
        self.len = (n + 1) as u8;
        self.chunked = chunked;
        Ok(())
    }
}
