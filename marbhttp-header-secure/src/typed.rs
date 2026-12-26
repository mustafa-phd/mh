//! Zero-dependency, `no_std`-compatible [`TypedHeader`] bridge for [`crate::HeaderIndex`],
//! `HeaderMap`, `RequestHead`, and `ResponseHead`.

use crate::{
    compact_items,
    content_disposition::{ContentDisposition, DispositionError},
    cookie::{CookieError, SetCookie},
    cors::{AccessControlAllowOrigin, CorsError, CorsMethods, Origin},
    hsts::{HstsError, StrictTransportSecurity},
    priority::{sfv::SfvError, ExtensiblePriority},
    websocket::{SecWebSocketAccept, SecWebSocketExtensions, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Upgrade, WebSocketError},
    ByteSink, KnownHeader, SecureError, SinkOverflow,
};

compact_items! {
    /// Canonical header name for a [`TypedHeader`] implementation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TypedHeaderName {
        /// One of the 70 pre-indexed [`KnownHeader`] variants (O(1) lookup on [`crate::HeaderIndex`] and `HeaderMap`).
        Known(KnownHeader),
        /// A custom lowercase ASCII header name (e.g. `b"x-custom"`).
        Custom(&'static [u8]),
    }

    impl TypedHeaderName {
        /// Returns the canonical lowercase ASCII header name bytes.
        #[inline(always)]
        pub const fn as_bytes(&self) -> &'static [u8] {
            match *self {
                Self::Known(kh) => kh.as_bytes(),
                Self::Custom(name) => name,
            }
        }
        /// Returns the [`KnownHeader`] variant if this name is pre-indexed.
        #[inline(always)]
        pub const fn as_known(&self) -> Option<KnownHeader> {
            match *self {
                Self::Known(kh) => Some(kh),
                Self::Custom(_) => None,
            }
        }
    }

    /// Error returned when encoding and inserting/appending a [`TypedHeader`] into a header container.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TypedInsertError<E> {
        /// Encoding the typed header value into a [`ByteSink`] failed.
        Encode(E),
        /// Inserting the encoded header into the map failed validation or capacity limits.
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
    ///
    /// let hsts = StrictTransportSecurity::decode(b"max-age=31536000; includeSubDomains").unwrap();
    /// assert_eq!(hsts.max_age, 31_536_000);
    /// assert!(hsts.include_sub_domains);
    /// let mut buf = [0u8; 64];
    /// let mut sink = SliceSink::new(&mut buf);
    /// TypedHeader::encode(&hsts, &mut sink).unwrap();
    /// assert_eq!(sink.as_slice(), b"max-age=31536000; includeSubDomains");
    /// ```
    pub trait TypedHeader<'a>: Sized {
        /// Error returned when decoding a raw header value into `Self`.
        type DecodeError;
        /// Error returned when encoding `Self` into a [`ByteSink`].
        type EncodeError;
        /// Canonical header name associated with this type.
        const NAME: TypedHeaderName;
        /// Decodes a single raw header field value slice into `Self`.
        fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError>;
        /// Encodes `self` into `out`, returning the number of bytes written.
        fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError>;
    }

    /// Extension of [`TypedHeader`] for headers whose multiple wire field lines can be combined per RFC 9110 §5.3.
    pub trait CombinableTypedHeader<'a>: TypedHeader<'a> {
        /// Combines a subsequent raw wire field value into `self` in header order.
        fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError>;
    }

    /// Decodes and combines all raw header field values yielded by `values` into a single [`CombinableTypedHeader`].
    #[inline]
    pub fn decode_combined<'a, H: CombinableTypedHeader<'a>>(mut values: impl Iterator<Item = &'a [u8]>) -> Option<Result<H, H::DecodeError>> {
        let first = values.next()?;
        let mut acc = match H::decode(first) { Ok(v) => v, Err(e) => return Some(Err(e)) };
        for next in values {
            if let Err(e) = acc.combine_value(next) { return Some(Err(e)); }
        }
        Some(Ok(acc))
    }

    impl<'a> TypedHeader<'a> for StrictTransportSecurity {
        type DecodeError = HstsError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::StrictTransportSecurity);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for ExtensiblePriority {
        type DecodeError = SfvError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Custom(b"priority");
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value).ok_or(SfvError::InvalidSyntax) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(*self, out) }
    }

    impl<'a> CombinableTypedHeader<'a> for ExtensiblePriority {
        #[inline] fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> { self.merge(value).ok_or(SfvError::InvalidSyntax) }
    }

    impl<'a> TypedHeader<'a> for SetCookie<'a> {
        type DecodeError = CookieError;
        type EncodeError = CookieError;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SetCookie);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for ContentDisposition<'a> {
        type DecodeError = DispositionError;
        type EncodeError = DispositionError;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::ContentDisposition);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for Origin<'a> {
        type DecodeError = CorsError;
        type EncodeError = CorsError;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::Origin);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { crate::cors::parse_origin(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for AccessControlAllowOrigin<'a> {
        type DecodeError = CorsError;
        type EncodeError = CorsError;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::AccessControlAllowOrigin);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { crate::cors::parse_allow_origin(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for CorsMethods<'a> {
        type DecodeError = CorsError;
        type EncodeError = CorsError;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::AccessControlAllowMethods);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { crate::cors::parse_allow_methods(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for Upgrade<'a> {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::Upgrade);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for SecWebSocketKey {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SecWebSocketKey);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for SecWebSocketAccept {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SecWebSocketAccept);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for SecWebSocketVersion {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SecWebSocketVersion);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for SecWebSocketProtocol<'a> {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SecWebSocketProtocol);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }

    impl<'a> TypedHeader<'a> for SecWebSocketExtensions<'a> {
        type DecodeError = WebSocketError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::SecWebSocketExtensions);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }
}
