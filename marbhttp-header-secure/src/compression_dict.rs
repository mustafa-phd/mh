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
    sfv::{self, BareItem, InnerList, InnerListIter, SfvError},
    sink::{stage_atomic, write_atomic_slice, write_wrapped_slice},
    trim_ows, ByteSink, TypedHeaderName,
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
        self.inner.as_mut()?.next()?.bare.as_string()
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

    crate::const_setters! {
        /// Sets the optional `id` member.
        with_id(id: &'a [u8]) => id = Some(id),
        /// Sets the optional `type` token member (e.g. `b"raw"`).
        with_type(dict_type: &'a [u8]) => dict_type = Some(dict_type),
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
        let (mut match_pattern, mut match_dest, mut id, mut dict_type) = (None, None, None, None);

        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let Some(&first) = key.first() else {
                continue;
            };
            let bad = CompressionDictError::InvalidValue;
            match (key.len(), first) {
                (2, b'i') if key == b"id" => {
                    let v = member.as_bare().and_then(BareItem::as_string).ok_or(bad)?;
                    ensure!(v.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
                    id = Some(v);
                }
                (4, b't') if key == b"type" => dict_type = Some(member.as_bare().and_then(BareItem::as_token).ok_or(bad)?),
                (5, b'm') if key == b"match" => {
                    let v = member.as_bare().and_then(BareItem::as_string).ok_or(bad)?;
                    ensure!(!v.is_empty(), bad);
                    match_pattern = Some(v);
                }
                (10, b'm') if key == b"match-dest" => {
                    let list = member.as_inner_list().ok_or(bad)?;
                    ensure!(sfv::is_string_inner_list(list), bad);
                    match_dest = Some(list);
                }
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
        let est = self.match_pattern.len().saturating_add(self.id.map_or(0, <[u8]>::len)).saturating_add(48);
        stage_atomic::<128, _>(out, est, |s| {
            s.try_extend_from_slice(b"match=")?;
            sfv::write_bare_item(BareItem::String(self.match_pattern), s)?;
            if let Some(list) = self.match_dest {
                s.try_extend_from_slice(b", match-dest=(")?;
                for (i, item) in list.iter().enumerate() {
                    if i > 0 {
                        s.try_push(b' ')?;
                    }
                    sfv::write_parsed_item(&item, s)?;
                }
                s.try_push(b')')?;
            }
            if let Some(id) = self.id {
                s.try_extend_from_slice(b", id=")?;
                sfv::write_bare_item(BareItem::String(id), s)?;
            }
            if let Some(t) = self.dict_type {
                s.try_extend_from_slice(b", type=")?;
                sfv::write_bare_item(BareItem::Token(t), s)?;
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
        let b64 = sfv::parse_item(s)?.bare.as_byte_seq().ok_or(CompressionDictError::InvalidValue)?;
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
        write_atomic_slice(out, &buf[..n + 2])
    }

    /// Transactionally encodes this validated `Available-Dictionary` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        ensure!(base64::is_valid_standard(self.hash_b64, true), CompressionDictError::InvalidValue);
        let pad = base64::pad_len(self.hash_b64).ok_or(CompressionDictError::InvalidValue)?;
        ensure!((self.hash_b64.len() / 4).saturating_mul(3).saturating_sub(pad) == 32, CompressionDictError::InvalidHashLength);
        write_wrapped_slice(out, b':', self.hash_b64, b':')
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
        let id = sfv::parse_item(s)?.bare.as_string().ok_or(CompressionDictError::InvalidValue)?;
        ensure!(id.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        Ok(Self { id })
    }

    /// Transactionally encodes this [`DictionaryId`] as an RFC 9651 String into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        ensure!(self.id.len() <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), self.id.len().saturating_add(2), |s| Ok(sfv::write_bare_item(BareItem::String(self.id), s)?))
    }
}

crate::typed::impl_typed_headers! {
    UseAsDictionary<'a> => (TypedHeaderName::Custom(b"use-as-dictionary"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
    AvailableDictionary<'a> => (TypedHeaderName::Custom(b"available-dictionary"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
    DictionaryId<'a> => (TypedHeaderName::Custom(b"dictionary-id"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
}

/// Default maximum `match` URL pattern length accepted by [`DictionaryMatchPolicy`].
pub const DEFAULT_MAX_PATTERN_LEN: usize = 2048;

/// RFC 9842 §2.1 / §4.1 Compression Dictionary matching policy.
///
/// Evaluates whether a stored dictionary described by [`UseAsDictionary`] is eligible for a
/// request target under same-origin enforcement, `type=raw` filtering, `match-dest` Fetch
/// destination matching, and bounded wildcard URL pattern matching (`*`).
///
/// ```
/// use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};
///
/// let uad = UseAsDictionary::parse(b"match=\"/app/*.js\", match-dest=(\"script\"), type=raw").unwrap();
/// let policy = DictionaryMatchPolicy::new();
/// assert!(policy.matches_request(
///     &uad,
///     b"https://example.com/dict.bin",
///     b"https://example.com/app/bundle.js",
///     Some(b"script"),
/// ));
/// assert!(!policy.matches_request(
///     &uad,
///     b"https://example.com/dict.bin",
///     b"https://other.example/app/bundle.js",
///     Some(b"script"),
/// ));
/// assert!(!policy.matches_request(
///     &uad,
///     b"https://example.com/dict.bin",
///     b"https://example.com/app/bundle.js",
///     Some(b"style"),
/// ));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DictionaryMatchPolicy {
    /// Require the dictionary URI and request URI to share the same origin (RFC 9842 §2.1.1).
    pub require_same_origin: bool,
    /// Require `type` to be omitted or `raw` (RFC 9842 §2.1.4).
    pub require_raw_type: bool,
    /// Maximum `match` pattern length accepted before failing closed.
    pub max_pattern_len: usize,
}

crate::impl_default!(DictionaryMatchPolicy => Self::new());

impl DictionaryMatchPolicy {
    /// Creates a strict RFC 9842 [`DictionaryMatchPolicy`] (same-origin, `raw` type only).
    #[inline(always)]
    pub const fn new() -> Self {
        Self { require_same_origin: true, require_raw_type: true, max_pattern_len: DEFAULT_MAX_PATTERN_LEN }
    }

    crate::const_setters! {
        /// Configures whether same-origin enforcement is required.
        with_require_same_origin(require: bool) => require_same_origin = require,
        /// Configures whether only `type=raw` (or omitted `type`) dictionaries are accepted.
        with_require_raw_type(require: bool) => require_raw_type = require,
        /// Configures the maximum accepted `match` URL pattern length.
        with_max_pattern_len(max_len: usize) => max_pattern_len = max_len,
    }

    /// Returns `true` if `dict`'s `type` member is permitted by this policy.
    #[inline(always)]
    pub fn is_supported_type(&self, dict: &UseAsDictionary<'_>) -> bool {
        !self.require_raw_type || matches!(dict.dict_type, None | Some(b"raw"))
    }

    /// Returns `true` if `request_dest` satisfies `dict`'s `match-dest` filter (RFC 9842 §2.1.2).
    ///
    /// An omitted or empty `match-dest` matches every destination.
    #[inline]
    pub fn matches_dest(&self, dict: &UseAsDictionary<'_>, request_dest: Option<&[u8]>) -> bool {
        let mut iter = dict.match_dest_iter();
        let Some(first) = iter.next() else {
            return true;
        };
        let Some(dest) = request_dest else {
            return false;
        };
        first == dest || iter.any(|d| d == dest)
    }

    /// Matches `target` against `pattern` supporting `*` wildcards in bounded time and O(1) space.
    #[inline]
    pub fn matches_url_pattern(&self, pattern: &[u8], target: &[u8]) -> bool {
        if pattern.is_empty() || pattern.len() > self.max_pattern_len {
            return false;
        }
        wildcard_match_bounded(pattern, target)
    }

    /// Evaluates whether `dict` (served from `dict_uri`) matches `request_uri` and `request_dest`.
    pub fn matches_request(&self, dict: &UseAsDictionary<'_>, dict_uri: &[u8], request_uri: &[u8], request_dest: Option<&[u8]>) -> bool {
        if !self.is_supported_type(dict) || !self.matches_dest(dict, request_dest) {
            return false;
        }
        if self.require_same_origin && crate::redirect::same_origin(dict_uri, request_uri) != Ok(true) {
            return false;
        }
        let req_no_frag = strip_fragment(request_uri);
        let target = if has_scheme_prefix(dict.match_pattern) { req_no_frag } else { extract_path_and_query(req_no_frag) };
        self.matches_url_pattern(dict.match_pattern, target)
    }
}

#[inline]
fn strip_fragment(uri: &[u8]) -> &[u8] {
    &uri[..crate::find_byte_from(uri, 0, b'#')]
}

#[inline]
fn has_scheme_prefix(s: &[u8]) -> bool {
    let colon = crate::find_byte_from(s, 0, b':');
    colon > 0 && s.get(colon..colon + 3) == Some(b"://")
}

#[inline]
fn extract_path_and_query(uri: &[u8]) -> &[u8] {
    let colon = crate::find_byte_from(uri, 0, b':');
    if colon > 0 && uri.get(colon..colon + 3) == Some(b"://") {
        let rest = &uri[colon + 3..];
        let sl = crate::find_byte_from(rest, 0, b'/');
        let q = crate::find_byte_from(rest, 0, b'?');
        let start = sl.min(q);
        if start < rest.len() {
            &rest[start..]
        } else {
            b"/"
        }
    } else {
        uri
    }
}

fn wildcard_match_bounded(pattern: &[u8], text: &[u8]) -> bool {
    let max_steps = pattern.len().saturating_add(text.len()).saturating_mul(4).max(64);
    let (mut pi, mut ti, mut steps) = (0usize, 0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < text.len() {
        steps += 1;
        if steps > max_steps {
            return false;
        }
        if pi < pattern.len() && pattern[pi] == b'*' {
            while pi < pattern.len() && pattern[pi] == b'*' {
                pi += 1;
            }
            star_p = Some(pi);
            star_t = ti;
        } else if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            star_t += 1;
            ti = star_t;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}
