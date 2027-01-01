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
                    ensure!(sfv::unescaped_string_len(v)? <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
                    id = Some(v);
                }
                (4, b't') if key == b"type" => dict_type = Some(member.as_bare().and_then(BareItem::as_token).ok_or(bad)?),
                (5, b'm') if key == b"match" => {
                    let v = member.as_bare().and_then(BareItem::as_string).ok_or(bad)?;
                    ensure!(sfv::unescaped_string_len(v)? > 0, bad);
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
            let logical_len = sfv::unescaped_string_len(id).unwrap_or(id.len());
            ensure!(logical_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        }
        let est = self.match_pattern.len().saturating_add(self.id.map_or(0, <[u8]>::len)).saturating_add(48);
        stage_atomic::<128, _>(out, est, |s| {
            s.try_extend_from_slice(b"match=")?;
            write_sfv_string_compat(self.match_pattern, s)?;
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
                write_sfv_string_compat(id, s)?;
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
        ensure!(sfv::unescaped_string_len(id)? <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        Ok(Self { id })
    }

    /// Transactionally encodes this [`DictionaryId`] as an RFC 9651 String into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        let logical_len = sfv::unescaped_string_len(self.id).unwrap_or(self.id.len());
        ensure!(logical_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), self.id.len().saturating_add(2), |s| write_sfv_string_compat(self.id, s))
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
#[non_exhaustive]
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
        sfv::unescaped_string_eq(first, dest) == Ok(true) || iter.any(|d| sfv::unescaped_string_eq(d, dest) == Ok(true))
    }

    /// Matches `target` against `pattern` supporting `*` wildcards in O(N + M) time and O(1) space.
    ///
    /// Rejects patterns containing unescaped custom URLPattern regex groups `(...)` per RFC 9842 §2.1.1.
    #[inline]
    pub fn matches_url_pattern(&self, pattern: &[u8], target: &[u8]) -> bool {
        if pattern.is_empty() || pattern.len() > self.max_pattern_len || has_custom_regex_group(pattern) {
            return false;
        }
        wildcard_match_linear(pattern, target)
    }

    /// Evaluates whether `dict` (served from `dict_uri`) matches `request_uri` and `request_dest`.
    ///
    /// Resolves relative `match` URL patterns against `dict_uri`, enforces RFC 9842 §2.1.1
    /// same-origin and custom-regex-group rejection, handles optional URLPattern query matching,
    /// and executes wildcard matching in strictly linear O(N + M) time.
    pub fn matches_request(&self, dict: &UseAsDictionary<'_>, dict_uri: &[u8], request_uri: &[u8], request_dest: Option<&[u8]>) -> bool {
        if !self.is_supported_type(dict) || !self.matches_dest(dict, request_dest) {
            return false;
        }
        if self.require_same_origin && crate::redirect::same_origin(dict_uri, request_uri) != Ok(true) {
            return false;
        }
        let mut unesc_buf = [0u8; DEFAULT_MAX_PATTERN_LEN];
        let raw_pat = if crate::_swar::find_byte_swar(dict.match_pattern, b'\\').is_some() {
            let mut sink = crate::SliceSink::new(&mut unesc_buf);
            match sfv::unescape_string(dict.match_pattern, &mut sink) {
                Ok(n) => &unesc_buf[..n],
                Err(_) => dict.match_pattern,
            }
        } else {
            dict.match_pattern
        };
        let pat_no_frag = strip_fragment(raw_pat);
        if pat_no_frag.is_empty() || pat_no_frag.len() > self.max_pattern_len || has_custom_regex_group(pat_no_frag) {
            return false;
        }
        let req_no_frag = strip_fragment(request_uri);
        if has_scheme_prefix(pat_no_frag) {
            let (pat_base, pat_query) = split_query(pat_no_frag);
            let (req_base, req_query) = split_query(req_no_frag);
            return wildcard_match_linear(pat_base, req_base) && pat_query.is_none_or(|pq| wildcard_match_linear(pq, req_query.unwrap_or(b"")));
        }
        if let Some(after_slashes) = pat_no_frag.strip_prefix(b"//") {
            let Some(scheme_end) = scheme_colon_index(dict_uri) else {
                return false;
            };
            let mut full_buf = [0u8; DEFAULT_MAX_PATTERN_LEN];
            let needed = scheme_end + 1 + 2 + after_slashes.len();
            if needed > full_buf.len() || needed > self.max_pattern_len {
                return false;
            }
            full_buf[..scheme_end].copy_from_slice(&dict_uri[..scheme_end]);
            full_buf[scheme_end] = b':';
            full_buf[scheme_end + 1..scheme_end + 3].copy_from_slice(b"//");
            full_buf[scheme_end + 3..needed].copy_from_slice(after_slashes);
            let full_pat = &full_buf[..needed];
            let (pat_base, pat_query) = split_query(full_pat);
            let (req_base, req_query) = split_query(req_no_frag);
            return wildcard_match_linear(pat_base, req_base) && pat_query.is_none_or(|pq| wildcard_match_linear(pq, req_query.unwrap_or(b"")));
        }
        let req_pq = extract_path_and_query(req_no_frag);
        let (req_path, req_query) = split_query(req_pq);
        let (pat_path_raw, pat_query) = split_query(pat_no_frag);
        let mut resolved_buf = [0u8; DEFAULT_MAX_PATTERN_LEN];
        let pat_path: &[u8] = if pat_path_raw.is_empty() && pat_query.is_some() {
            // Query-only pattern like "?v=*" inherits the dictionary's path.
            split_query(extract_path_and_query(strip_fragment(dict_uri))).0
        } else if pat_path_raw.starts_with(b"/") {
            if has_dot_segment(pat_path_raw) {
                let Some(n) = resolve_dot_segments(pat_path_raw, &mut resolved_buf) else {
                    return false;
                };
                &resolved_buf[..n]
            } else {
                pat_path_raw
            }
        } else {
            let dict_path = split_query(extract_path_and_query(strip_fragment(dict_uri))).0;
            let dir_end = dict_path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
            let dir = if dir_end > 0 { &dict_path[..dir_end] } else { b"/".as_slice() };
            let Some(n) = resolve_relative_path(dir, pat_path_raw, &mut resolved_buf) else {
                return false;
            };
            if n > self.max_pattern_len {
                return false;
            }
            &resolved_buf[..n]
        };
        wildcard_match_linear(pat_path, req_path) && pat_query.is_none_or(|pq| wildcard_match_linear(pq, req_query.unwrap_or(b"")))
    }
}

#[inline]
fn write_sfv_string_compat(val: &[u8], s: &mut dyn ByteSink) -> Result<(), CompressionDictError> {
    let bare = if sfv::unescaped_string_len(val).is_ok() { BareItem::RawString(val) } else { BareItem::String(val) };
    sfv::write_bare_item(bare, s)?;
    Ok(())
}

#[inline]
fn strip_fragment(uri: &[u8]) -> &[u8] {
    &uri[..crate::find_byte_from(uri, 0, b'#')]
}

#[inline]
fn split_query(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    let q = crate::find_byte_from(s, 0, b'?');
    if q < s.len() {
        (&s[..q], Some(&s[q + 1..]))
    } else {
        (s, None)
    }
}

#[inline]
fn scheme_colon_index(s: &[u8]) -> Option<usize> {
    let colon = crate::find_byte_from(s, 0, b':');
    if colon > 0 && s.get(colon..colon + 3) == Some(b"://") {
        Some(colon)
    } else {
        None
    }
}

#[inline]
fn has_scheme_prefix(s: &[u8]) -> bool {
    scheme_colon_index(s).is_some()
}

/// Returns `true` if `pattern` contains an unescaped URLPattern custom regular expression group `(...)`.
#[inline]
fn has_custom_regex_group(pattern: &[u8]) -> bool {
    let mut i = 0usize;
    while i < pattern.len() {
        let b = pattern[i];
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == b'(' {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn has_dot_segment(path: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 1 < path.len() {
        if path[i] == b'/' && path[i + 1] == b'.' {
            return true;
        }
        i += 1;
    }
    false
}

fn resolve_relative_path(base_dir: &[u8], rel: &[u8], out: &mut [u8]) -> Option<usize> {
    let combined_len = base_dir.len().checked_add(rel.len())?;
    if combined_len > out.len() {
        return None;
    }
    if !has_dot_segment(base_dir) && !rel.starts_with(b".") && !has_dot_segment(rel) {
        out[..base_dir.len()].copy_from_slice(base_dir);
        out[base_dir.len()..combined_len].copy_from_slice(rel);
        return Some(combined_len);
    }
    let mut tmp = [0u8; DEFAULT_MAX_PATTERN_LEN];
    if combined_len > tmp.len() {
        return None;
    }
    tmp[..base_dir.len()].copy_from_slice(base_dir);
    tmp[base_dir.len()..combined_len].copy_from_slice(rel);
    resolve_dot_segments(&tmp[..combined_len], out)
}

/// RFC 3986 §5.2.4 `remove_dot_segments` into a fixed stack buffer.
fn resolve_dot_segments(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        let leading_slash = input[i] == b'/';
        if leading_slash {
            i += 1;
        }
        let seg_start = i;
        while i < input.len() && input[i] != b'/' {
            i += 1;
        }
        let seg = &input[seg_start..i];
        if seg == b"." {
            if i == input.len() && (len == 0 || out[len - 1] != b'/') {
                if len >= out.len() {
                    return None;
                }
                out[len] = b'/';
                len += 1;
            }
        } else if seg == b".." {
            if len > 0 && out[len - 1] == b'/' {
                len -= 1;
            }
            while len > 0 && out[len - 1] != b'/' {
                len -= 1;
            }
            if len > 0 && out[len - 1] == b'/' {
                len -= 1;
            }
            if i == input.len() {
                if len >= out.len() {
                    return None;
                }
                out[len] = b'/';
                len += 1;
            }
        } else {
            if leading_slash || len == 0 {
                if len >= out.len() {
                    return None;
                }
                out[len] = b'/';
                len += 1;
            }
            if len.checked_add(seg.len())? > out.len() {
                return None;
            }
            out[len..len + seg.len()].copy_from_slice(seg);
            len += seg.len();
        }
    }
    if len == 0 {
        if out.is_empty() {
            return None;
        }
        out[0] = b'/';
        len = 1;
    }
    Some(len)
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

/// Strictly linear-time O(N + M) wildcard matcher (`*` matches any byte sequence) with O(1) space.
fn wildcard_match_linear(pattern: &[u8], text: &[u8]) -> bool {
    let Some(first_star) = crate::_swar::find_byte_swar(pattern, b'*') else {
        return pattern == text;
    };
    let prefix = &pattern[..first_star];
    if !text.starts_with(prefix) {
        return false;
    }
    let mut rem_text = &text[prefix.len()..];
    let mut last_star = pattern.len();
    while last_star > first_star {
        last_star -= 1;
        if pattern[last_star] == b'*' {
            break;
        }
    }
    let suffix = &pattern[last_star + 1..];
    if !rem_text.ends_with(suffix) {
        return false;
    }
    rem_text = &rem_text[..rem_text.len() - suffix.len()];
    if first_star == last_star {
        return true;
    }
    let mut middle = &pattern[first_star + 1..last_star];
    while !middle.is_empty() {
        let (seg, next_mid) = match crate::_swar::find_byte_swar(middle, b'*') {
            Some(i) => (&middle[..i], &middle[i + 1..]),
            None => (middle, b"".as_slice()),
        };
        middle = next_mid;
        if seg.is_empty() {
            continue;
        }
        let Some(pos) = find_subslice_two_way(rem_text, seg) else {
            return false;
        };
        rem_text = &rem_text[pos + seg.len()..];
    }
    true
}

/// Computes the maximal suffix of `needle` under either normal (`REVERSE == false`) or reversed
/// (`REVERSE == true`) byte ordering for Crochemore-Perrin Two-Way string matching.
#[inline]
fn maximal_suffix<const REVERSE: bool>(needle: &[u8]) -> (usize, usize) {
    let (mut ms, mut j, mut k, mut p) = (usize::MAX, 0usize, 1usize, 1usize);
    while j + k < needle.len() {
        let a = needle[j + k];
        let b = needle[ms.wrapping_add(k)];
        let lt = if REVERSE { a > b } else { a < b };
        if lt {
            j += k;
            k = 1;
            p = j.wrapping_sub(ms);
        } else if a == b {
            if k != p {
                k += 1;
            } else {
                j += p;
                k = 1;
            }
        } else {
            ms = j;
            j = ms.wrapping_add(1);
            k = 1;
            p = 1;
        }
    }
    (ms.wrapping_add(1), p)
}

/// O(N + M) worst-case, O(1)-space Crochemore-Perrin Two-Way substring search.
fn find_subslice_two_way(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 {
        return Some(0);
    }
    if n > haystack.len() {
        return None;
    }
    if n == 1 {
        return crate::_swar::find_byte_swar(haystack, needle[0]);
    }
    let (s1, p1) = maximal_suffix::<false>(needle);
    let (s2, p2) = maximal_suffix::<true>(needle);
    let (split, mut period) = if s1 >= s2 { (s1, p1) } else { (s2, p2) };
    let is_periodic = needle[..split] == needle[period..period + split];
    if !is_periodic {
        period = split.max(n - split) + 1;
    }
    let mut pos = 0usize;
    let mut memory = 0usize;
    let limit = haystack.len() - n;
    while pos <= limit {
        let mut i = split.max(memory);
        while i < n && needle[i] == haystack[pos + i] {
            i += 1;
        }
        if i < n {
            pos += i - split + 1;
            memory = 0;
            continue;
        }
        let mut j = split;
        while j > memory && needle[j - 1] == haystack[pos + j - 1] {
            j -= 1;
        }
        if j <= memory {
            return Some(pos);
        }
        pos += period;
        memory = if is_periodic { n - period } else { 0 };
    }
    None
}
