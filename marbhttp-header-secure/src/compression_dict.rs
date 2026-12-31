//! Zero-copy, `no_std`, allocation-free RFC 9842 Compression Dictionary Transport header codecs
//! (`Use-As-Dictionary`, `Available-Dictionary`, and `Dictionary-ID`) built on [`crate::sfv`].
//!
//! All headers in this module use [`TypedHeaderName::Custom`] so [`crate::KnownHeader::COUNT`] remains unchanged.
//!
//! ```
//! use marbhttp_header_secure::compression_dict::{AvailableDictionary, DictionaryId, UseAsDictionary};
//! use marbhttp_header_secure::{SliceSink, TypedHeader};
//!
//! let uad = UseAsDictionary::parse(b"match=\"/app/*.js\", match-dest=(\"script\"), id=\"app-v1\", type=raw").unwrap();
//! assert_eq!((uad.match_pattern, uad.id, uad.dict_type), (b"/app/*.js".as_slice(), Some(b"app-v1".as_slice()), Some(b"raw".as_slice())));
//! assert_eq!(UseAsDictionary::NAME.as_bytes(), b"use-as-dictionary");
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! AvailableDictionary::encode_hash(&[0xab; 32], &mut sink).unwrap();
//! let avail = AvailableDictionary::parse(sink.as_slice()).unwrap();
//! assert_eq!(avail.decode_hash().unwrap(), [0xab; 32]);
//!
//! let did = DictionaryId::parse(b"\"app-v1\"").unwrap();
//! assert_eq!(did.id, b"app-v1");
//! ```

use crate::{
    base64, doc_err_enum, ensure,
    sfv::{self, BareItem, InnerList, InnerListIter, ListMember, SfvError},
    sink::write_atomic,
    trim_ows, ByteSink, TypedHeader, TypedHeaderName,
};

/// Maximum `id` string length permitted by RFC 9842 §2.1.3 / §2.3 (1024 bytes).
pub const MAX_DICTIONARY_ID_LEN: usize = 1024;

doc_err_enum! {
    /// Error returned when parsing or encoding RFC 9842 Compression Dictionary Transport headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CompressionDictError {
        Empty => "Header value was empty.", "empty RFC 9842 compression dictionary header";
        InvalidSyntax => "Header violated RFC 9651 Structured Field syntax.", "invalid RFC 9842 structured-field syntax";
        MissingMatch => "`Use-As-Dictionary` header was missing the required `match` member.", "missing required match member in Use-As-Dictionary";
        InvalidValue => "Member value had an invalid RFC 9651 type or violated RFC 9842 constraints.", "invalid RFC 9842 compression dictionary value";
        InvalidHashLength => "`Available-Dictionary` SHA-256 byte sequence was not exactly 32 bytes.", "Available-Dictionary hash must be 32 bytes";
        IdTooLong => "Dictionary identifier exceeded RFC 9842 1024-byte limit.", "RFC 9842 dictionary id exceeds 1024 bytes";
        Overflow => "Destination [`ByteSink`] overflowed.", "RFC 9842 header sink overflow";
    }
}

crate::impl_from_sink_overflow!(CompressionDictError => Overflow);

impl From<SfvError> for CompressionDictError {
    #[inline]
    fn from(e: SfvError) -> Self {
        match e {
            SfvError::Overflow => Self::Overflow,
            SfvError::NumberOutOfRange | SfvError::InvalidValue => Self::InvalidValue,
            _ => Self::InvalidSyntax,
        }
    }
}

/// Zero-copy iterator over `match-dest` destination strings in [`UseAsDictionary`].
#[derive(Clone, Debug)]
pub struct MatchDestIter<'a> {
    inner: Option<InnerListIter<'a>>,
}

impl<'a> Iterator for MatchDestIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let it = self.inner.as_mut()?;
        match it.next()?.bare {
            BareItem::String(s) => Some(s),
            _ => None,
        }
    }
}

impl core::iter::FusedIterator for MatchDestIter<'_> {}

/// Zero-copy parsed RFC 9842 §2.1 `Use-As-Dictionary` Structured Field Dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UseAsDictionary<'a> {
    /// Required `match="..."` URL Pattern string.
    pub match_pattern: &'a [u8],
    /// Optional `match-dest=(...)` Inner List of Fetch destination strings.
    pub match_dest: Option<InnerList<'a>>,
    /// Optional `id="..."` server-assigned dictionary identifier (`<= 1024` bytes).
    pub id: Option<&'a [u8]>,
    /// Optional `type=<token>` dictionary format (RFC 9842 default is `raw`).
    pub dict_type: Option<&'a [u8]>,
}

impl<'a> UseAsDictionary<'a> {
    /// Creates a new [`UseAsDictionary`] with the required `match` URL pattern and all optional fields unset.
    #[inline(always)]
    pub const fn new(match_pattern: &'a [u8]) -> Self {
        Self { match_pattern, match_dest: None, id: None, dict_type: None }
    }

    /// Sets the optional `id` member.
    #[inline(always)]
    pub const fn with_id(mut self, id: &'a [u8]) -> Self {
        self.id = Some(id);
        self
    }

    /// Sets the optional `type` token member (e.g. `b"raw"`).
    #[inline(always)]
    pub const fn with_type(mut self, dict_type: &'a [u8]) -> Self {
        self.dict_type = Some(dict_type);
        self
    }

    /// Returns a zero-copy iterator over the `match-dest` destination strings (empty if unset).
    #[inline(always)]
    pub const fn match_dest_iter(&self) -> MatchDestIter<'a> {
        MatchDestIter {
            inner: match self.match_dest {
                Some(list) => Some(list.iter()),
                None => None,
            },
        }
    }

    /// Parses and validates an RFC 9842 §2.1 `Use-As-Dictionary` Structured Field Dictionary.
    pub fn parse(input: &'a [u8]) -> Result<Self, CompressionDictError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CompressionDictError::Empty);
        let mut match_pattern: Option<&'a [u8]> = None;
        let mut match_dest: Option<InnerList<'a>> = None;
        let mut id: Option<&'a [u8]> = None;
        let mut dict_type: Option<&'a [u8]> = None;

        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let Some(&first) = key.first() else {
                continue;
            };
            match (key.len(), first) {
                (2, b'i') if key == b"id" => match member {
                    ListMember::Item(item) => match item.bare {
                        BareItem::String(v) => {
                            ensure!(v.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
                            id = Some(v);
                        }
                        _ => return Err(CompressionDictError::InvalidValue),
                    },
                    ListMember::InnerList(_) => return Err(CompressionDictError::InvalidValue),
                },
                (4, b't') if key == b"type" => match member {
                    ListMember::Item(item) => match item.bare {
                        BareItem::Token(t) => dict_type = Some(t),
                        _ => return Err(CompressionDictError::InvalidValue),
                    },
                    ListMember::InnerList(_) => return Err(CompressionDictError::InvalidValue),
                },
                (5, b'm') if key == b"match" => match member {
                    ListMember::Item(item) => match item.bare {
                        BareItem::String(v) => {
                            ensure!(!v.is_empty(), CompressionDictError::InvalidValue);
                            match_pattern = Some(v);
                        }
                        _ => return Err(CompressionDictError::InvalidValue),
                    },
                    ListMember::InnerList(_) => return Err(CompressionDictError::InvalidValue),
                },
                (10, b'm') if key == b"match-dest" => match member {
                    ListMember::InnerList(list) => {
                        for item in list.iter() {
                            ensure!(matches!(item.bare, BareItem::String(_)), CompressionDictError::InvalidValue);
                        }
                        match_dest = Some(list);
                    }
                    ListMember::Item(_) => return Err(CompressionDictError::InvalidValue),
                },
                _ => {}
            }
        }
        let match_pattern = match_pattern.ok_or(CompressionDictError::MissingMatch)?;
        Ok(Self { match_pattern, match_dest, id, dict_type })
    }

    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, CompressionDictError> {
        ensure!(!self.match_pattern.is_empty(), CompressionDictError::InvalidValue);
        if let Some(id) = self.id {
            ensure!(id.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        }
        if out.is_unbounded() {
            let est = self.match_pattern.len().saturating_add(self.id.map_or(0, <[u8]>::len)).saturating_add(48);
            out.reserve(est);
        }
        write_atomic(out, |s| {
            s.try_extend_from_slice(b"match=")?;
            let _ = sfv::encode_item(BareItem::String(self.match_pattern), &[], s)?;
            if let Some(list) = self.match_dest {
                s.try_extend_from_slice(b", match-dest=(")?;
                for (idx, item) in list.iter().enumerate() {
                    if idx > 0 {
                        s.try_push(b' ')?;
                    }
                    let _ = item.encode_parsed(s)?;
                }
                s.try_push(b')')?;
            }
            if let Some(id) = self.id {
                s.try_extend_from_slice(b", id=")?;
                let _ = sfv::encode_item(BareItem::String(id), &[], s)?;
            }
            if let Some(t) = self.dict_type {
                s.try_extend_from_slice(b", type=")?;
                let _ = sfv::encode_item(BareItem::Token(t), &[], s)?;
            }
            Ok(())
        })
    }

    /// Transactionally encodes this [`UseAsDictionary`] header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

impl<'a> TypedHeader<'a> for UseAsDictionary<'a> {
    type DecodeError = CompressionDictError;
    type EncodeError = CompressionDictError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"use-as-dictionary");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

/// Zero-copy parsed RFC 9842 §2.2 `Available-Dictionary` header (32-byte SHA-256 SFV Byte Sequence).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AvailableDictionary<'a> {
    /// Validated 44-byte standard Base64 encoding of the 32-byte SHA-256 dictionary hash.
    pub hash_b64: &'a [u8],
}

impl<'a> AvailableDictionary<'a> {
    /// Parses and validates an RFC 9842 §2.2 `Available-Dictionary` header value.
    pub fn parse(input: &'a [u8]) -> Result<Self, CompressionDictError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CompressionDictError::Empty);
        let item = sfv::parse_item(s)?;
        let BareItem::ByteSequence(b64) = item.bare else {
            return Err(CompressionDictError::InvalidValue);
        };
        let pad = base64::pad_len(b64).ok_or(CompressionDictError::InvalidValue)?;
        let decoded_len = (b64.len() / 4).saturating_mul(3).saturating_sub(pad);
        ensure!(decoded_len == 32, CompressionDictError::InvalidHashLength);
        Ok(Self { hash_b64: b64 })
    }

    /// Constant-time decodes the 32-byte SHA-256 dictionary hash.
    #[inline]
    pub fn decode_hash(&self) -> Result<[u8; 32], CompressionDictError> {
        let mut out = [0u8; 32];
        let (n, bad) = base64::decode_standard_ct(self.hash_b64, &mut out).ok_or(CompressionDictError::InvalidValue)?;
        ensure!(bad == 0 && n == 32, CompressionDictError::InvalidHashLength);
        Ok(out)
    }

    /// Encodes a raw 32-byte SHA-256 hash directly as an `Available-Dictionary` SFV Byte Sequence (`:base64:`).
    #[inline]
    pub fn encode_hash<S: ByteSink + ?Sized>(hash: &[u8; 32], out: &mut S) -> Result<usize, CompressionDictError> {
        let mut buf = [0u8; 46];
        buf[0] = b':';
        let n = base64::encode_standard(hash, &mut buf[1..45]);
        buf[1 + n] = b':';
        write_atomic(out, |s| Ok(s.try_extend_from_slice(&buf[..n + 2])?))
    }

    /// Transactionally encodes this validated `Available-Dictionary` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        ensure!(base64::is_valid_standard(self.hash_b64, true), CompressionDictError::InvalidValue);
        let pad = base64::pad_len(self.hash_b64).ok_or(CompressionDictError::InvalidValue)?;
        ensure!((self.hash_b64.len() / 4).saturating_mul(3).saturating_sub(pad) == 32, CompressionDictError::InvalidHashLength);
        if out.is_unbounded() {
            out.reserve(self.hash_b64.len().saturating_add(2));
        }
        write_atomic(out, |s| {
            s.try_push(b':')?;
            s.try_extend_from_slice(self.hash_b64)?;
            s.try_push(b':')?;
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for AvailableDictionary<'a> {
    type DecodeError = CompressionDictError;
    type EncodeError = CompressionDictError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"available-dictionary");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

/// Zero-copy parsed RFC 9842 §2.3 `Dictionary-ID` header (SFV String `<= 1024` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DictionaryId<'a> {
    /// Raw SFV String bytes (without surrounding quotes).
    pub id: &'a [u8],
}

impl<'a> DictionaryId<'a> {
    /// Creates a new [`DictionaryId`] wrapping `id`.
    #[inline(always)]
    pub const fn new(id: &'a [u8]) -> Self {
        Self { id }
    }

    /// Parses and validates an RFC 9842 §2.3 `Dictionary-ID` SFV String header value.
    pub fn parse(input: &'a [u8]) -> Result<Self, CompressionDictError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CompressionDictError::Empty);
        let item = sfv::parse_item(s)?;
        let BareItem::String(id) = item.bare else {
            return Err(CompressionDictError::InvalidValue);
        };
        ensure!(id.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        Ok(Self { id })
    }

    /// Transactionally encodes this [`DictionaryId`] as an RFC 9651 String into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        ensure!(self.id.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        if out.is_unbounded() {
            out.reserve(self.id.len().saturating_add(2));
        }
        write_atomic(out, |s| {
            let _ = sfv::encode_item(BareItem::String(self.id), &[], s)?;
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for DictionaryId<'a> {
    type DecodeError = CompressionDictError;
    type EncodeError = CompressionDictError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"dictionary-id");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}
