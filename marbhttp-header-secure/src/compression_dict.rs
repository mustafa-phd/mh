//! Zero-copy, `no_std`, allocation-free RFC 9842 Compression Dictionary Transport header codecs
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

use crate::sfv::{self, BareItem, InnerList, InnerListIter, SfvError};
use crate::sink::{stage_atomic, write_atomic_slice, write_wrapped_slice};
use crate::{base64, doc_err_enum, ensure, trim_ows, ByteSink, TypedHeaderName};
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
crate::impl_from!(SfvError => CompressionDictError: |e| match e { SfvError::Overflow => Self::Overflow, SfvError::NumberOutOfRange | SfvError::InvalidValue => Self::InvalidValue, _ => Self::InvalidSyntax });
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
crate::doc_struct! {
    /// Zero-copy parsed RFC 9842 §2.1 `Use-As-Dictionary` Structured Field Dictionary.
    #[derive(Clone, Copy, Debug)]
    pub struct UseAsDictionary<'a> {
        "Required `match=\"...\"` URL Pattern string." => pub match_pattern: &'a [u8],
        "Optional `match-dest=(...)` Inner List of Fetch destination strings." => pub match_dest: Option<InnerList<'a>>,
        "Optional `id=\"...\"` server-assigned dictionary identifier (`<= 1024` bytes)." => pub id: Option<&'a [u8]>,
        "Optional `type=<token>` dictionary format (RFC 9842 default is `raw`)." => pub dict_type: Option<&'a [u8]>,
        "Per-field bitmask tracking SFV String slices that came from parsed wire input containing escapes." => raw_wire_fields: u8,
    }
}
impl PartialEq for UseAsDictionary<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        (self.match_pattern, self.match_dest, self.id, self.dict_type) == (other.match_pattern, other.match_dest, other.id, other.dict_type)
    }
}
impl Eq for UseAsDictionary<'_> {}
impl core::hash::Hash for UseAsDictionary<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        (self.match_pattern, self.match_dest, self.id, self.dict_type).hash(state);
    }
}
impl<'a> UseAsDictionary<'a> {
    const RAW_MATCH: u8 = 1 << 0;
    const RAW_ID: u8 = 1 << 1;
    crate::pub_getters! {
    #[inline(always)] const fn new(match_pattern: &'a [u8]) -> Self =>
                Self { match_pattern, match_dest: None, id: None, dict_type: None, raw_wire_fields: 0 }, "Creates a new [`UseAsDictionary`] with the required `match` URL pattern and all optional fields unset.";
    }
    #[doc = "Sets the optional `id` member."]
    #[inline]
    pub const fn with_id(mut self, id: &'a [u8]) -> Self {
        self.id = Some(id);
        self.raw_wire_fields &= !Self::RAW_ID;
        self
    }
    crate::pub_getters! {
    #[inline(always)] const fn match_dest_iter(&self) -> MatchDestIter<'a> =>
                MatchDestIter { inner: match self.match_dest { Some(list) => Some(list.iter()), None => None, }, }, "Returns a zero-copy iterator over the `match-dest` destination strings (empty if unset).";
    }
    crate::const_setters! {
        /// Sets the optional `type` token member (e.g. `b"raw"`).
        with_type(dict_type: &'a [u8]) => dict_type = Some(dict_type),
    }
    /// Parses and validates an RFC 9842 §2.1 `Use-As-Dictionary` Structured Field Dictionary.
    pub fn parse(input: &'a [u8]) -> Result<Self, CompressionDictError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CompressionDictError::Empty);
        let (mut match_pattern, mut match_dest, mut id, mut dict_type, mut raw_wire_fields) = (None, None, None, None, 0u8);
        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let Some(&first) = key.first() else {
                continue;
            };
            let bad = CompressionDictError::InvalidValue;
            match (key.len(), first) {
                (2, b'i') if key == b"id" => {
                    let v = member.as_bare().and_then(BareItem::as_string).ok_or(bad)?;
                    let unesc_len = sfv::unescaped_string_len(v)?;
                    ensure!(unesc_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
                    id = Some(v);
                    raw_wire_fields = (raw_wire_fields & !Self::RAW_ID) | if unesc_len < v.len() { Self::RAW_ID } else { 0 };
                }
                (4, b't') if key == b"type" => dict_type = Some(member.as_bare().and_then(BareItem::as_token).ok_or(bad)?),
                (5, b'm') if key == b"match" => {
                    let v = member.as_bare().and_then(BareItem::as_string).ok_or(bad)?;
                    let unesc_len = sfv::unescaped_string_len(v)?;
                    ensure!(unesc_len > 0, bad);
                    match_pattern = Some(v);
                    raw_wire_fields = (raw_wire_fields & !Self::RAW_MATCH) | if unesc_len < v.len() { Self::RAW_MATCH } else { 0 };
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
        Ok(Self { match_pattern, match_dest, id, dict_type, raw_wire_fields })
    }
    crate::impl_encode_dyn! {
        "Transactionally encodes this [`UseAsDictionary`] header into `out`." => (&self, out) -> Result<usize, CompressionDictError> {
            ensure!(!self.match_pattern.is_empty(), CompressionDictError::InvalidValue);
            if let Some(id) = self.id {
                let logical_len = if (self.raw_wire_fields & Self::RAW_ID) != 0 { sfv::unescaped_string_len(id)? } else { id.len() };
                ensure!(logical_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
            }
            let est = self.match_pattern.len().saturating_add(self.id.map_or(0, <[u8]>::len)).saturating_add(48);
            stage_atomic::<128, _>(out, est, |s| {
                s.try_extend_from_slice(b"match=")?;
                write_sfv_string(self.match_pattern, (self.raw_wire_fields & Self::RAW_MATCH) != 0, s)?;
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
                    write_sfv_string(id, (self.raw_wire_fields & Self::RAW_ID) != 0, s)?;
                }
                if let Some(t) = self.dict_type {
                    s.try_extend_from_slice(b", type=")?;
                    sfv::write_bare_item(BareItem::Token(t), s)?;
                }
                Ok(())
            })
        }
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
#[derive(Clone, Copy, Debug)]
pub struct DictionaryId<'a> {
    /// Raw SFV String bytes (without surrounding quotes).
    pub id: &'a [u8],
    /// `true` when `id` was parsed from an SFV wire string containing backslash escapes.
    raw_wire: bool,
}
impl PartialEq for DictionaryId<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}
impl Eq for DictionaryId<'_> {}
impl core::hash::Hash for DictionaryId<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}
impl<'a> DictionaryId<'a> {
    crate::pub_getters! {
        #[inline(always)] const fn new(id: &'a [u8]) -> Self => Self { id, raw_wire: false }, "Creates a new [`DictionaryId`] wrapping `id`.";
    }
    /// Parses and validates an RFC 9842 §2.3 `Dictionary-ID` SFV String header value.
    pub fn parse(input: &'a [u8]) -> Result<Self, CompressionDictError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CompressionDictError::Empty);
        let id = sfv::parse_item(s)?.bare.as_string().ok_or(CompressionDictError::InvalidValue)?;
        let unesc_len = sfv::unescaped_string_len(id)?;
        ensure!(unesc_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        Ok(Self { id, raw_wire: unesc_len < id.len() })
    }
    /// Transactionally encodes this [`DictionaryId`] as an RFC 9651 String into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CompressionDictError> {
        let logical_len = if self.raw_wire { sfv::unescaped_string_len(self.id)? } else { self.id.len() };
        ensure!(logical_len <= MAX_DICTIONARY_ID_LEN, CompressionDictError::IdTooLong);
        stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), self.id.len().saturating_add(2), |s| write_sfv_string(self.id, self.raw_wire, s))
    }
}
crate::typed::impl_typed_headers! {
    UseAsDictionary<'a> => (TypedHeaderName::Custom(b"use-as-dictionary"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
    AvailableDictionary<'a> => (TypedHeaderName::Custom(b"available-dictionary"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
    DictionaryId<'a> => (TypedHeaderName::Custom(b"dictionary-id"), CompressionDictError, CompressionDictError, Self::parse, Self::encode);
}
/// Default maximum `match` URL pattern length accepted by [`DictionaryMatchPolicy`].
pub const DEFAULT_MAX_PATTERN_LEN: usize = 2048;
crate::doc_struct! {
    /// RFC 9842 §2.1 / §4.1 Compression Dictionary matching policy.
    ///
    /// ```
    /// use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};
    ///
    /// let uad = UseAsDictionary::parse(b"match=\"/app/*.js\", match-dest=(\"script\"), type=raw").unwrap(); let policy = DictionaryMatchPolicy::new(); assert!(policy.matches_request( &uad,
    /// b"https://example.com/dict.bin", b"https://example.com/app/bundle.js", Some(b"script"), )); assert!(!policy.matches_request( &uad, b"https://example.com/dict.bin",
    /// b"https://other.example/app/bundle.js", Some(b"script"), )); assert!(!policy.matches_request( &uad, b"https://example.com/dict.bin", b"https://example.com/app/bundle.js", Some(b"style"), ));
    /// ```
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct DictionaryMatchPolicy {
        require_same_origin: bool => "Require the dictionary URI and request URI to share the same origin (RFC 9842 §2.1.1).";
        require_raw_type: bool => "Require `type` to be omitted or `raw` (RFC 9842 §2.1.4).";
        max_pattern_len: usize => "Maximum `match` pattern length accepted before failing closed.";
    }
}
crate::impl_default!(DictionaryMatchPolicy => Self::new());
impl DictionaryMatchPolicy {
    crate::pub_getters! {
        #[inline(always)] const fn new() -> Self =>
            Self { require_same_origin: true, require_raw_type: true, max_pattern_len: DEFAULT_MAX_PATTERN_LEN }, "Creates a strict RFC 9842 [`DictionaryMatchPolicy`] (same-origin, `raw` type only).";
        #[inline(always)] fn is_supported_type(&self, dict: &UseAsDictionary<'_>) -> bool =>
            !self.require_raw_type || matches!(dict.dict_type, None | Some(b"raw")), "Returns `true` if `dict`'s `type` member is permitted by this policy.";
    }
    crate::const_setters! {
        /// Configures whether same-origin enforcement is required.
        with_require_same_origin(require: bool) => require_same_origin = require,
        /// Configures whether only `type=raw` (or omitted `type`) dictionaries are accepted.
        with_require_raw_type(require: bool) => require_raw_type = require,
        /// Configures the maximum accepted `match` URL pattern length.
        with_max_pattern_len(max_len: usize) => max_pattern_len = max_len,
    }
    /// Returns `true` if `request_dest` satisfies `dict`'s `match-dest` filter (RFC 9842 §2.1.2).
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
    /// Matches `target` against `pattern` supporting `*` wildcards, backslash escapes, and URLPattern `:name` segments.
    #[inline]
    pub fn matches_url_pattern(&self, pattern: &[u8], target: &[u8]) -> bool {
        crate::ret_if!(pattern.is_empty() || pattern.len() > self.max_pattern_len || has_invalid_url_pattern_syntax(pattern), false);
        url_pattern_match(pattern, target)
    }
    #[cold]
    #[inline(never)]
    fn matches_request_unescaped(&self, raw_match: &[u8], dict_uri: &[u8], request_uri: &[u8]) -> bool {
        crate::ret_if!(raw_match.is_empty() || raw_match.len().div_ceil(2) > self.max_pattern_len, false);
        let mut unesc_buf = crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new();
        crate::ret_if!(sfv::unescape_string(raw_match, &mut unesc_buf).is_err() || unesc_buf.as_slice().len() > self.max_pattern_len, false);
        self.matches_request_pattern(unesc_buf.as_slice(), dict_uri, request_uri)
    }
    #[cold]
    #[inline(never)]
    fn matches_request_resolve_dot_path(&self, raw_path: &[u8], pat_query: Option<&[u8]>, req_path: &[u8], req_query: Option<&[u8]>) -> bool {
        let mut resolved_buf = crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new();
        crate::ret_if!(!resolve_path_into(raw_path, b"", false, &mut resolved_buf), false);
        match_path_query(resolved_buf.as_slice(), pat_query, req_path, req_query)
    }
    #[cold]
    #[inline(never)]
    fn matches_request_resolve_relative(&self, pat_path_raw: &[u8], pat_query: Option<&[u8]>, dict_uri: &[u8], req_path: &[u8], req_query: Option<&[u8]>) -> bool {
        let (mut resolved_buf, dict_path) = (crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new(), extract_path_and_query_parts(strip_fragment(dict_uri)).0);
        let dir_end = dict_path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let dir = if dir_end > 0 { &dict_path[..dir_end] } else { b"/".as_slice() };
        crate::ret_if!(!resolve_path_into(dir, pat_path_raw, crate::uri::slice_has_dot_segment(pat_path_raw), &mut resolved_buf), false);
        let pat_path = resolved_buf.as_slice();
        crate::ret_if!(pat_path.len() > self.max_pattern_len, false);
        match_path_query(pat_path, pat_query, req_path, req_query)
    }
    #[inline]
    fn matches_request_paths(&self, pat_path_raw: &[u8], pat_query: Option<&[u8]>, dict_uri: &[u8], req_path: &[u8], req_query: Option<&[u8]>) -> bool {
        let pat_path: &[u8] = if pat_path_raw.is_empty() && pat_query.is_some() {
            let dict_path = extract_path_and_query_parts(strip_fragment(dict_uri)).0;
            crate::ret_if!(crate::uri::slice_has_dot_segment(dict_path), self.matches_request_resolve_dot_path(dict_path, pat_query, req_path, req_query));
            dict_path
        } else if pat_path_raw.starts_with(b"/") {
            crate::ret_if!(crate::uri::slice_has_dot_segment(pat_path_raw), self.matches_request_resolve_dot_path(pat_path_raw, pat_query, req_path, req_query));
            pat_path_raw
        } else {
            return self.matches_request_resolve_relative(pat_path_raw, pat_query, dict_uri, req_path, req_query);
        };
        match_path_query(pat_path, pat_query, req_path, req_query)
    }
    #[cold]
    #[inline(never)]
    fn matches_request_req_dots(&self, pat_path_raw: &[u8], pat_query: Option<&[u8]>, dict_uri: &[u8], req_path_raw: &[u8], req_query: Option<&[u8]>) -> bool {
        let mut req_path_buf = crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new();
        crate::ret_if!(!resolve_path_into(req_path_raw, b"", false, &mut req_path_buf), false);
        self.matches_request_paths(pat_path_raw, pat_query, dict_uri, req_path_buf.as_slice(), req_query)
    }
    #[inline]
    fn matches_request_pattern(&self, raw_pat: &[u8], dict_uri: &[u8], request_uri: &[u8]) -> bool {
        let pat_no_frag = strip_pattern_fragment(raw_pat);
        crate::ret_if!(pat_no_frag.is_empty() || pat_no_frag.len() > self.max_pattern_len || has_invalid_url_pattern_syntax(pat_no_frag), false);
        let req_no_frag = strip_fragment(request_uri);
        if let Some(scheme_end) = scheme_colon_index(pat_no_frag) {
            let Some(req_scheme_end) = scheme_colon_index(req_no_frag) else {
                return false;
            };
            return self.match_full_uri(&pat_no_frag[..scheme_end], &pat_no_frag[scheme_end + 3..], &req_no_frag[..req_scheme_end], &req_no_frag[req_scheme_end + 3..]);
        }
        if let Some(after_slashes) = pat_no_frag.strip_prefix(b"//") {
            let Some(dict_scheme_end) = scheme_colon_index(dict_uri) else {
                return false;
            };
            let Some(req_scheme_end) = scheme_colon_index(req_no_frag) else {
                return false;
            };
            return self.match_full_uri(&dict_uri[..dict_scheme_end], after_slashes, &req_no_frag[..req_scheme_end], &req_no_frag[req_scheme_end + 3..]);
        }
        let (req_path_raw, req_query) = extract_path_and_query_parts(req_no_frag);
        let (pat_path_raw, pat_query) = split_pattern_query(pat_no_frag);
        crate::ret_if!(crate::uri::slice_has_dot_segment(req_path_raw), self.matches_request_req_dots(pat_path_raw, pat_query, dict_uri, req_path_raw, req_query));
        self.matches_request_paths(pat_path_raw, pat_query, dict_uri, req_path_raw, req_query)
    }
    /// Evaluates whether `dict` (served from `dict_uri`) matches `request_uri` and `request_dest`.
    pub fn matches_request(&self, dict: &UseAsDictionary<'_>, dict_uri: &[u8], request_uri: &[u8], request_dest: Option<&[u8]>) -> bool {
        crate::ret_if!(!self.is_supported_type(dict) || !self.matches_dest(dict, request_dest), false);
        crate::ret_if!(self.require_same_origin && crate::redirect::same_origin(dict_uri, request_uri) != Ok(true), false);
        crate::ret_if!((dict.raw_wire_fields & UseAsDictionary::RAW_MATCH) != 0, self.matches_request_unescaped(dict.match_pattern, dict_uri, request_uri));
        self.matches_request_pattern(dict.match_pattern, dict_uri, request_uri)
    }
    fn match_full_uri(&self, pat_scheme: &[u8], pat_rest: &[u8], req_scheme: &[u8], req_rest: &[u8]) -> bool {
        let mut pat_buf = crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new();
        let Some(pat_query) = normalize_full_uri(pat_scheme, pat_rest, true, &mut pat_buf) else {
            return false;
        };
        let pat_base = pat_buf.as_slice();
        let total_pat_len = pat_base.len().saturating_add(pat_query.map_or(0, |q| 1 + q.len()));
        crate::ret_if!(total_pat_len > self.max_pattern_len, false);
        let mut req_buf = crate::sink::StackSpillBuf::<DEFAULT_MAX_PATTERN_LEN>::new();
        let Some(req_query) = normalize_full_uri(req_scheme, req_rest, false, &mut req_buf) else {
            return false;
        };
        match_path_query(pat_base, pat_query, req_buf.as_slice(), req_query)
    }
}
#[inline]
fn match_path_query(pat_path: &[u8], pat_query: Option<&[u8]>, req_path: &[u8], req_query: Option<&[u8]>) -> bool {
    url_pattern_match(pat_path, req_path) && pat_query.is_none_or(|pq| url_pattern_match(pq, req_query.unwrap_or(b"")))
}
#[inline]
fn write_sfv_string(val: &[u8], raw_wire: bool, s: &mut dyn ByteSink) -> Result<(), CompressionDictError> {
    let bare = if raw_wire { BareItem::RawString(val) } else { BareItem::String(val) };
    sfv::write_bare_item(bare, s)?;
    Ok(())
}
#[inline]
fn find_unescaped_byte(s: &[u8], needle: u8) -> usize {
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        crate::ret_if!(b == needle, i);
        i += 1;
    }
    s.len()
}
#[inline]
fn strip_fragment(uri: &[u8]) -> &[u8] {
    &uri[..crate::find_byte_from(uri, 0, b'#')]
}
#[inline]
fn strip_pattern_fragment(pat: &[u8]) -> &[u8] {
    &pat[..find_unescaped_byte(pat, b'#')]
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
fn split_pattern_query(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    let q = find_unescaped_byte(s, b'?');
    if q < s.len() {
        (&s[..q], Some(&s[q + 1..]))
    } else {
        (s, None)
    }
}
#[inline]
fn split_authority_host_port(authority: &[u8]) -> (&[u8], &[u8], Option<&[u8]>) {
    let at = crate::find_byte_from(authority, 0, b'@');
    let (userinfo, hostport) = if at < authority.len() { (&authority[..=at], &authority[at + 1..]) } else { (b"".as_slice(), authority) };
    if hostport.starts_with(b"[") {
        let close = crate::find_byte_from(hostport, 1, b']');
        if close < hostport.len() {
            let after = &hostport[close + 1..];
            if let Some(port) = after.strip_prefix(b":") {
                return (userinfo, &hostport[..=close], Some(port));
            }
            return (userinfo, hostport, None);
        }
    }
    let colon = crate::find_byte_from(hostport, 0, b':');
    if colon < hostport.len() {
        (userinfo, &hostport[..colon], Some(&hostport[colon + 1..]))
    } else {
        (userinfo, hostport, None)
    }
}
/// Normalizes a full URI (`scheme`, `rest` after `://`) into `out` (`scheme://authority/path`), returning the optional query slice without `?`.
fn normalize_full_uri<'a, const N: usize>(scheme: &[u8], rest: &'a [u8], is_pattern: bool, out: &mut crate::sink::StackSpillBuf<N>) -> Option<Option<&'a [u8]>> {
    for &b in scheme {
        out.try_push(b.to_ascii_lowercase()).ok()?;
    }
    out.try_extend_from_slice(b"://").ok()?;
    let sl = if is_pattern { find_unescaped_byte(rest, b'/') } else { crate::find_byte_from(rest, 0, b'/') };
    let q = if is_pattern { find_unescaped_byte(rest, b'?') } else { crate::find_byte_from(rest, 0, b'?') };
    let auth_end = sl.min(q);
    let authority = &rest[..auth_end];
    crate::ret_if!(authority.is_empty(), None);
    let (userinfo, host, port_opt) = split_authority_host_port(authority);
    if !userinfo.is_empty() {
        out.try_extend_from_slice(userinfo).ok()?;
    }
    for &b in host {
        out.try_push(b.to_ascii_lowercase()).ok()?;
    }
    if let Some(port) = port_opt
        && !port.is_empty()
    {
        let def = crate::uri::default_port_for_scheme(scheme);
        if let Some((Some(pnum), end)) = crate::uri::_parse_port_tail(port, 0, false)
            && end == port.len()
        {
            if def != Some(pnum) {
                out.try_push(b':').ok()?;
                crate::write_u64_sink(u64::from(pnum), out).ok()?;
            }
        } else {
            out.try_push(b':').ok()?;
            out.try_extend_from_slice(port).ok()?;
        }
    }
    let path_raw = if sl < q { &rest[sl..q] } else { b"/".as_slice() };
    let query = if q < rest.len() { Some(&rest[q + 1..]) } else { None };
    if crate::uri::slice_has_dot_segment(path_raw) {
        crate::ret_if!(!resolve_path_into(path_raw, b"", true, out), None);
    } else if path_raw.is_empty() {
        out.try_push(b'/').ok()?;
    } else {
        out.try_extend_from_slice(path_raw).ok()?;
    }
    Some(query)
}
#[inline]
fn scheme_colon_index(s: &[u8]) -> Option<usize> {
    let colon = crate::find_byte_from(s, 0, b':');
    if colon > 0 && s.get(colon..colon + 3) == Some(b"://") && crate::uri::scheme_valid(&s[..colon]) {
        Some(colon)
    } else {
        None
    }
}
/// Returns `true` if `pattern` contains forbidden URLPattern syntax (custom regex group `(...)`, dangling `\`, or unbalanced `{}` / `)`).
#[inline]
fn has_invalid_url_pattern_syntax(pattern: &[u8]) -> bool {
    let (mut i, mut brace_depth) = (0usize, 0usize);
    while i < pattern.len() {
        let b = pattern[i];
        if b == b'\\' {
            crate::ret_if!(i + 1 >= pattern.len(), true);
            i += 2;
            continue;
        }
        match b {
            b'(' | b')' => return true,
            b'{' => brace_depth += 1,
            b'}' => {
                crate::ret_if!(brace_depth == 0, true);
                brace_depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    brace_depth != 0
}
/// Returns `true` if `pattern` contains URLPattern escape or named-group/grouping metacharacters.
#[inline]
fn has_url_pattern_specials(pattern: &[u8]) -> bool {
    pattern.iter().any(|&b| matches!(b, b'\\' | b':' | b'{' | b'}'))
}
#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}
#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}
/// Matches `text` against an RFC 9842 / WHATWG URLPattern `pattern`, supporting `*`, backslash escapes (`\*`, `\?`, `\#`, `\\`, `\:`, `\{`, `\}`), `:name` single-segment parameters, and `{...}` grouping.
#[inline]
fn url_pattern_match(pattern: &[u8], text: &[u8]) -> bool {
    crate::ret_if!(!has_url_pattern_specials(pattern), wildcard_match_linear(pattern, text));
    url_pattern_match_slow(pattern, text)
}
fn url_pattern_match_slow(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti, mut star_p, mut star_t) = (0usize, 0usize, usize::MAX, 0usize);
    while pi < pattern.len() || ti < text.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                b'{' | b'}' => {
                    pi += 1;
                    continue;
                }
                b'*' => {
                    star_p = pi;
                    star_t = ti;
                    pi += 1;
                    continue;
                }
                b'\\' => {
                    crate::ret_if!(pi + 1 >= pattern.len(), false);
                    let lit = pattern[pi + 1];
                    if ti < text.len() && text[ti] == lit {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                b':' if pattern.get(pi + 1).is_some_and(|&c| is_ident_start(c)) => {
                    let mut name_end = pi + 2;
                    while name_end < pattern.len() && is_ident_cont(pattern[name_end]) {
                        name_end += 1;
                    }
                    // Named segment `:name` matches 1+ non-'/' bytes; advance greedily to next '/' or end,
                    // backtracking if needed via recursion/bounded loop on the remaining suffix.
                    let seg_start = ti;
                    let mut seg_end = ti;
                    while seg_end < text.len() && text[seg_end] != b'/' {
                        seg_end += 1;
                    }
                    if seg_end > seg_start {
                        let rest_pat = &pattern[name_end..];
                        // Try matching from longest segment down to length 1 so `:id.js` matches `foo.js`.
                        let mut k = seg_end;
                        while k > seg_start {
                            if url_pattern_match_slow(rest_pat, &text[k..]) {
                                return true;
                            }
                            k -= 1;
                        }
                    }
                }
                b => {
                    if ti < text.len() && text[ti] == b {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }
        if star_p != usize::MAX && star_t < text.len() {
            star_t += 1;
            ti = star_t;
            pi = star_p + 1;
        } else {
            return false;
        }
    }
    true
}
/// Streams RFC 3986 §5.2.4 `remove_dot_segments` directly into `out`, ensuring at least `/`.
fn resolve_path_into(a: &[u8], b: &[u8], b_dots: bool, out: &mut dyn ByteSink) -> bool {
    let start = out.len();
    crate::ret_if!(crate::uri::remove_dot_segments_pair(a, b, b_dots, out).is_err(), false);
    !(out.len() == start && out.try_push(b'/').is_err())
}
#[inline]
fn extract_path_and_query_parts(uri: &[u8]) -> (&[u8], Option<&[u8]>) {
    if let Some(colon) = scheme_colon_index(uri) {
        let rest = &uri[colon + 3..];
        let sl = crate::find_byte_from(rest, 0, b'/');
        let q = crate::find_byte_from(rest, 0, b'?');
        let path = if sl < q { &rest[sl..q] } else { b"/".as_slice() };
        let query = if q < rest.len() { Some(&rest[q + 1..]) } else { None };
        (path, query)
    } else {
        let (path, query) = split_query(uri);
        (if path.is_empty() { b"/".as_slice() } else { path }, query)
    }
}
/// Strictly linear-time O(N + M) wildcard matcher (`*` matches any byte sequence) with O(1) space.
fn wildcard_match_linear(pattern: &[u8], text: &[u8]) -> bool {
    let Some(first_star) = crate::_swar::find_byte_swar(pattern, b'*') else {
        return pattern == text;
    };
    let prefix = &pattern[..first_star];
    crate::ret_if!(!text.starts_with(prefix), false);
    let (mut rem_text, mut last_star) = (&text[prefix.len()..], pattern.len());
    while last_star > first_star {
        last_star -= 1;
        crate::brk_if!(pattern[last_star] == b'*');
    }
    let suffix = &pattern[last_star + 1..];
    crate::ret_if!(!rem_text.ends_with(suffix), false);
    rem_text = &rem_text[..rem_text.len() - suffix.len()];
    crate::ret_if!(first_star == last_star, true);
    let mut middle = &pattern[first_star + 1..last_star];
    while !middle.is_empty() {
        let (seg, next_mid) = crate::_swar::find_byte_swar(middle, b'*').map_or((middle, b"".as_slice()), |i| (&middle[..i], &middle[i + 1..]));
        middle = next_mid;
        crate::cont_if!(seg.is_empty());
        let Some(pos) = find_subslice_two_way(rem_text, seg) else {
            return false;
        };
        rem_text = &rem_text[pos + seg.len()..];
    }
    true
}
/// Computes the maximal suffix of `needle` under either normal (`REVERSE == false`) or reversed (`REVERSE == true`) byte ordering for Crochemore-Perrin Two-Way string matching.
#[inline]
fn maximal_suffix<const REVERSE: bool>(needle: &[u8]) -> (usize, usize) {
    let (mut ms, mut j, mut k, mut p) = (usize::MAX, 0usize, 1usize, 1usize);
    while j + k < needle.len() {
        let (a, b) = (needle[j + k], needle[ms.wrapping_add(k)]);
        let lt = if REVERSE { a > b } else { a < b };
        if lt {
            j += k;
            (k, p) = (1, j.wrapping_sub(ms));
        } else if a == b {
            if k != p {
                k += 1;
            } else {
                j += p;
                k = 1;
            }
        } else {
            ms = j;
            (j, k) = (ms.wrapping_add(1), 1);
            p = 1;
        }
    }
    (ms.wrapping_add(1), p)
}
/// O(N + M) worst-case, O(1)-space Crochemore-Perrin Two-Way substring search.
fn find_subslice_two_way(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    crate::ret_if!(n == 0, Some(0));
    crate::ret_if!(n > haystack.len(), None);
    crate::ret_if!(n == 1, crate::_swar::find_byte_swar(haystack, needle[0]));
    let (s1, p1) = maximal_suffix::<false>(needle);
    let (s2, p2) = maximal_suffix::<true>(needle);
    let (split, mut period) = if s1 >= s2 { (s1, p1) } else { (s2, p2) };
    let is_periodic = needle[..split] == needle[period..period + split];
    if !is_periodic {
        period = split.max(n - split) + 1;
    }
    let (mut pos, mut memory, limit) = (0usize, 0usize, haystack.len() - n);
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
        crate::ret_if!(j <= memory, Some(pos));
        pos += period;
        memory = if is_periodic { n - period } else { 0 };
    }
    None
}
