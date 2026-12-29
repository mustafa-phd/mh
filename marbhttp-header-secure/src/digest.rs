//! Zero-copy, `no_std`-compatible RFC 9530 HTTP Digest headers (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`) built directly on [`crate::sfv`].
//!
//! All headers in this module use [`TypedHeaderName::Custom`] so [`crate::KnownHeader::COUNT`] remains unchanged.
//!
//! ```
//! use marbhttp_header_secure::digest::{ContentDigest, WantContentDigest};
//! use marbhttp_header_secure::TypedHeader;
//!
//! let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:").unwrap();
//! assert_eq!(cd.get(b"sha-256"), Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()));
//! let want = WantContentDigest::parse(b"sha-512=3, sha-256=10").unwrap();
//! assert_eq!((want.get(b"sha-512"), want.get(b"sha-256")), (Some(3), Some(10)));
//! assert_eq!(ContentDigest::NAME.as_bytes(), b"content-digest");
//! ```

use core::fmt;

use crate::{
    ensure,
    sfv::{self, BareItem, DictIter, ListMember, SfvError},
    sink::write_atomic,
    ByteSink, SinkOverflow, TypedHeader, TypedHeaderName,
};

/// Error returned when parsing or encoding RFC 9530 digest headers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestError {
    /// Digest header value was empty.
    Empty,
    /// Underlying RFC 9651 Structured Field Value syntax or encoding error.
    Sfv(SfvError),
    /// `Content-Digest` / `Repr-Digest` dictionary member was not an SFV Byte Sequence (`:base64:`).
    InvalidDigestValue,
    /// `Want-Content-Digest` / `Want-Repr-Digest` preference was not an SFV integer in `0..=10`.
    InvalidPreference,
    /// Destination [`ByteSink`] overflowed.
    Overflow,
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("empty RFC 9530 digest header"),
            Self::Sfv(e) => fmt::Display::fmt(&e, f),
            Self::InvalidDigestValue => f.write_str("RFC 9530 digest member must be an SFV byte sequence"),
            Self::InvalidPreference => f.write_str("RFC 9530 digest preference must be an integer in 0..=10"),
            Self::Overflow => f.write_str("RFC 9530 digest sink overflow"),
        }
    }
}

impl core::error::Error for DigestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Sfv(e) => Some(e),
            _ => None,
        }
    }
}

impl From<SfvError> for DigestError {
    #[inline(always)]
    fn from(e: SfvError) -> Self {
        match e {
            SfvError::Overflow => Self::Overflow,
            other => Self::Sfv(other),
        }
    }
}

impl From<SinkOverflow> for DigestError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}

/// Single parsed or constructed RFC 9530 digest dictionary entry (`algorithm=:base64:`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestEntry<'a> {
    /// Hash algorithm SFV key (e.g. `b"sha-256"`, `b"sha-512"`).
    pub algorithm: &'a [u8],
    /// Base64-encoded digest bytes (without surrounding `:` delimiters).
    pub value: &'a [u8],
}

/// Single parsed or constructed RFC 9530 digest preference entry (`algorithm=0..=10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestPreference<'a> {
    /// Hash algorithm SFV key (e.g. `b"sha-256"`, `b"sha-512"`).
    pub algorithm: &'a [u8],
    /// Preference weight in `0..=10`.
    pub weight: u8,
}

/// Zero-copy fused iterator over validated [`DigestEntry`] items in a `Content-Digest` or `Repr-Digest` header.
#[derive(Clone, Debug)]
pub struct DigestIter<'a> {
    inner: DictIter<'a>,
}

impl<'a> Iterator for DigestIter<'a> {
    type Item = DigestEntry<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let Ok((algorithm, ListMember::Item(item))) = self.inner.next()? else {
            return None;
        };
        let BareItem::ByteSequence(value) = item.bare else {
            return None;
        };
        Some(DigestEntry { algorithm, value })
    }
}

impl core::iter::FusedIterator for DigestIter<'_> {}

/// Zero-copy fused iterator over validated [`DigestPreference`] items in a `Want-Content-Digest` or `Want-Repr-Digest` header.
#[derive(Clone, Debug)]
pub struct WantDigestIter<'a> {
    inner: DictIter<'a>,
}

impl<'a> Iterator for WantDigestIter<'a> {
    type Item = DigestPreference<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let Ok((algorithm, ListMember::Item(item))) = self.inner.next()? else {
            return None;
        };
        let BareItem::Integer(w) = item.bare else {
            return None;
        };
        let weight = u8::try_from(w).ok()?;
        Some(DigestPreference { algorithm, weight })
    }
}

impl core::iter::FusedIterator for WantDigestIter<'_> {}

fn validate_digest_dict(input: &[u8]) -> Result<(), DigestError> {
    let mut count = 0usize;
    for member in sfv::parse_dict(input) {
        let (_, val) = member?;
        match val {
            ListMember::Item(item) if matches!(item.bare, BareItem::ByteSequence(_)) => {
                count += 1;
            }
            _ => return Err(DigestError::InvalidDigestValue),
        }
    }
    ensure!(count > 0, DigestError::Empty);
    Ok(())
}

fn validate_want_digest_dict(input: &[u8]) -> Result<(), DigestError> {
    let mut count = 0usize;
    for member in sfv::parse_dict(input) {
        let (_, val) = member?;
        match val {
            ListMember::Item(item) => match item.bare {
                BareItem::Integer(w) if (0..=10).contains(&w) => {
                    count += 1;
                }
                _ => return Err(DigestError::InvalidPreference),
            },
            ListMember::InnerList(_) => return Err(DigestError::InvalidPreference),
        }
    }
    ensure!(count > 0, DigestError::Empty);
    Ok(())
}

macro_rules! def_digest_header {
    ($(#[$m:meta])* pub struct $ty:ident ($hdr_name:literal);) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty<'a> {
            raw: &'a [u8],
        }

        impl<'a> $ty<'a> {
            /// Parses and validates an RFC 9530 digest dictionary in a single pass.
            #[inline]
            pub fn parse(input: &'a [u8]) -> Result<Self, DigestError> {
                validate_digest_dict(input)?;
                Ok(Self { raw: input })
            }

            /// Returns the validated raw wire bytes of this digest header.
            #[inline(always)]
            pub const fn as_bytes(&self) -> &'a [u8] {
                self.raw
            }

            /// Returns a zero-copy fused iterator over `(algorithm, value)` [`DigestEntry`] items.
            #[inline(always)]
            pub const fn iter(&self) -> DigestIter<'a> {
                DigestIter { inner: sfv::parse_dict(self.raw) }
            }

            /// Looks up `algorithm`, returning the last matching base64 digest value per RFC 9651 §3.2 dictionary rules.
            #[inline]
            pub fn get(&self, algorithm: &[u8]) -> Option<&'a [u8]> {
                let mut found = None;
                for entry in self.iter() {
                    if entry.algorithm == algorithm {
                        found = Some(entry.value);
                    }
                }
                found
            }

            /// Transactionally encodes the validated digest wire bytes into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                write_atomic(out, |s| s.try_extend_from_slice(self.raw))
            }
        }

        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = DigestError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);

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

macro_rules! def_want_digest_header {
    ($(#[$m:meta])* pub struct $ty:ident ($hdr_name:literal);) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty<'a> {
            raw: &'a [u8],
        }

        impl<'a> $ty<'a> {
            /// Parses and validates an RFC 9530 `Want-*` digest preference dictionary in a single pass.
            #[inline]
            pub fn parse(input: &'a [u8]) -> Result<Self, DigestError> {
                validate_want_digest_dict(input)?;
                Ok(Self { raw: input })
            }

            /// Returns the validated raw wire bytes of this header.
            #[inline(always)]
            pub const fn as_bytes(&self) -> &'a [u8] {
                self.raw
            }

            /// Returns a zero-copy fused iterator over [`DigestPreference`] items.
            #[inline(always)]
            pub const fn iter(&self) -> WantDigestIter<'a> {
                WantDigestIter { inner: sfv::parse_dict(self.raw) }
            }

            /// Looks up `algorithm`, returning the last matching preference weight (`0..=10`) per RFC 9651 §3.2 dictionary rules.
            #[inline]
            pub fn get(&self, algorithm: &[u8]) -> Option<u8> {
                let mut found = None;
                for pref in self.iter() {
                    if pref.algorithm == algorithm {
                        found = Some(pref.weight);
                    }
                }
                found
            }

            /// Transactionally encodes the validated wire bytes into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                write_atomic(out, |s| s.try_extend_from_slice(self.raw))
            }
        }

        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = DigestError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);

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

def_digest_header! {
    /// Zero-copy validated RFC 9530 §2 `Content-Digest` header value.
    pub struct ContentDigest (b"content-digest");
}

def_digest_header! {
    /// Zero-copy validated RFC 9530 §3 `Repr-Digest` header value.
    pub struct ReprDigest (b"repr-digest");
}

def_want_digest_header! {
    /// Zero-copy validated RFC 9530 §4 `Want-Content-Digest` header value.
    pub struct WantContentDigest (b"want-content-digest");
}

def_want_digest_header! {
    /// Zero-copy validated RFC 9530 §4 `Want-Repr-Digest` header value.
    pub struct WantReprDigest (b"want-repr-digest");
}

/// Transactionally encodes a non-empty slice of [`DigestEntry`] items as an RFC 9530 SFV dictionary into `out`.
pub fn encode_digests<S: ByteSink + ?Sized>(entries: &[DigestEntry<'_>], out: &mut S) -> Result<usize, DigestError> {
    ensure!(!entries.is_empty(), DigestError::Empty);
    write_atomic(out, |s| {
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            sfv::encode_dict(&[(entry.algorithm, BareItem::ByteSequence(entry.value), &[])], s)?;
        }
        Ok(())
    })
}

/// Transactionally encodes a non-empty slice of [`DigestPreference`] items (`0..=10`) as an RFC 9530 SFV dictionary into `out`.
pub fn encode_want_digests<S: ByteSink + ?Sized>(prefs: &[DigestPreference<'_>], out: &mut S) -> Result<usize, DigestError> {
    ensure!(!prefs.is_empty(), DigestError::Empty);
    write_atomic(out, |s| {
        for (idx, pref) in prefs.iter().enumerate() {
            ensure!(pref.weight <= 10, DigestError::InvalidPreference);
            if idx > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            sfv::encode_dict(&[(pref.algorithm, BareItem::Integer(pref.weight as i64), &[])], s)?;
        }
        Ok(())
    })
}
