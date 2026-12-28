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
