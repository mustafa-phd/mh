//! RFC 9110 §8.8.3 / §14 and RFC 9111 §5.2.1.6 / §5.2.2.6 transcode header mutation and guard helpers.
//!
//! Ensures intermediaries transforming message representations respect `Cache-Control: no-transform`,
//! weaken strong `ETag` validators, strip conflicting byte-range headers, and update or clear
//! `Content-Encoding`, `Content-Length`, `Content-Range`, and representation digests safely.
//!
//! ```
//! use marbhttp_header_secure::transcode::{
//!     allows_transcode, has_no_transform, is_valid_etag, is_weak_etag, weaken_etag,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! assert!(has_no_transform(b"public, no-transform, max-age=60"));
//! assert!(!allows_transcode(None, Some(b"no-transform")));
//! assert!(allows_transcode(Some(b"max-age=0"), Some(b"public, max-age=60")));
//!
//! assert!(is_valid_etag(b"\"abc123\""));
//! assert!(!is_weak_etag(b"\"abc123\""));
//! let mut buf = [0u8; 32];
//! let mut sink = SliceSink::new(&mut buf);
//! weaken_etag(b"\"abc123\"", &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"W/\"abc123\"");
//! ```

use crate::{doc_err_enum, ensure, eq_ascii_ci_fast, sink::write_atomic, trim_ows, ByteSink};

doc_err_enum! {
    /// Error returned by RFC transcode guard and header mutation helpers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TranscodeError {
        NoTransformForbidden => "Request or response `Cache-Control` contained `no-transform` (RFC 9111 §5.2.1.6 / §5.2.2.6).", "transcode forbidden by Cache-Control: no-transform";
        InvalidETag => "`ETag` header value violated RFC 9110 §8.8.3 entity-tag syntax.", "invalid RFC 9110 ETag";
        InvalidHeaderValue => "Replacement header value violated RFC 9110 field-value security rules.", "invalid replacement header value";
        InvalidAcceptEncoding => "`Accept-Encoding` header value violated RFC 9110 §12.5.3 syntax.", "invalid Accept-Encoding header";
        UnsupportedEncoding => "No mutually acceptable supported content encoding could be negotiated.", "unsupported content encoding";
        Overflow => "Destination [`ByteSink`] overflowed.", "transcode header sink overflow";
    }
}

crate::impl_from_sink_overflow!(TranscodeError => Overflow);

/// Classification of the transformation performed by an intermediary on a response representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscodeMode {
    /// Representation encoding changed (e.g., compression, decompression, or re-encoding) while preserving semantics.
    RepresentationChange,
    /// Lossy or semantic transformation (e.g., image recompression or format conversion).
    SemanticChange,
}

/// Returns `true` if `cache_control` contains the RFC 9111 `no-transform` directive (ASCII case-insensitive),
/// properly skipping quoted-string parameter values.
pub fn has_no_transform(cache_control: &[u8]) -> bool {
    let len = cache_control.len();
    if len < 12 {
        return false;
    }
    let mut i = 0usize;
    while i < len {
        while i < len && matches!(cache_control[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if len - i < 12 {
            return false;
        }
        let start = i;
        while i + 8 <= len {
            let w = crate::read_le_u64(cache_control, i);
            let m = crate::_swar::word_has_mask(w, b',') | crate::_swar::word_has_mask(w, b'=') | crate::_swar::word_has_mask(w, b' ') | crate::_swar::word_has_mask(w, b'\t');
            if m != 0 {
                i += (m.trailing_zeros() >> 3) as usize;
                break;
            }
            i += 8;
        }
        while i < len && !matches!(cache_control[i], b',' | b'=' | b' ' | b'\t') {
            i += 1;
        }
        let name = &cache_control[start..i];
        while i < len && matches!(cache_control[i], b' ' | b'\t') {
            i += 1;
        }
        if i < len && cache_control[i] == b'=' {
            i += 1;
            while i < len && matches!(cache_control[i], b' ' | b'\t') {
                i += 1;
            }
            if i < len && cache_control[i] == b'"' {
                i = crate::_swar::scan_quoted_end(cache_control, i + 1).map_or(len, |end| end + 1);
            }
        } else if name.len() == 12 && eq_ascii_ci_fast(name, b"no-transform") {
            return true;
        }
        if i < len && cache_control[i] == b',' {
            i += 1;
            continue;
        }
        i = match crate::_swar::find_byte_from_swar(cache_control, i, b',') {
            Some(c) => c + 1,
            None => len,
        };
    }
    false
}

/// Returns `true` if neither `req_cache_control` nor `resp_cache_control` contains `no-transform`
/// (RFC 9111 §5.2.1.6 and §5.2.2.6).
#[inline]
pub fn allows_transcode(req_cache_control: Option<&[u8]>, resp_cache_control: Option<&[u8]>) -> bool {
    !req_cache_control.is_some_and(has_no_transform) && !resp_cache_control.is_some_and(has_no_transform)
}

/// Returns `true` if `etag` (trimmed of OWS) has the case-sensitive RFC 9110 §8.8.3 weak prefix `W/`.
#[inline]
pub fn is_weak_etag(etag: &[u8]) -> bool {
    trim_ows(etag).starts_with(b"W/")
}

#[inline(always)]
fn swar_bad_etagc8(w: u64) -> u64 {
    ((!w & w.wrapping_sub(0x2121_2121_2121_2121)) & 0x8080_8080_8080_8080) | crate::_swar::word_has_mask(w, b'"') | crate::_swar::word_has_mask(w, 0x7F)
}

#[inline]
fn is_valid_etag_trimmed(s: &[u8]) -> bool {
    let body = s.strip_prefix(b"W/").unwrap_or(s);
    if body.len() < 2 || body[0] != b'"' || body[body.len() - 1] != b'"' {
        return false;
    }
    let inner = &body[1..body.len() - 1];
    let (chunks, rem) = inner.as_chunks::<8>();
    let mut bad = 0u64;
    for ch in chunks {
        bad |= swar_bad_etagc8(u64::from_le_bytes(*ch));
    }
    if bad != 0 {
        return false;
    }
    if !rem.is_empty()
        && let Some(tail) = inner.last_chunk::<8>()
    {
        return swar_bad_etagc8(u64::from_le_bytes(*tail)) == 0;
    }
    rem.iter().all(|&b| b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80)
}

/// Validates an RFC 9110 §8.8.3 `entity-tag` (`[ "W/" ] DQUOTE *etagc DQUOTE`).
///
/// `etagc = %x21 / %x23-7E / obs-text` (excludes CTLs, SP, DQUOTE, and DEL).
#[inline]
pub fn is_valid_etag(etag: &[u8]) -> bool {
    is_valid_etag_trimmed(trim_ows(etag))
}

#[inline(never)]
fn weaken_etag_dyn(etag: &[u8], out: &mut dyn ByteSink) -> Result<usize, TranscodeError> {
    let s = trim_ows(etag);
    ensure!(is_valid_etag_trimmed(s), TranscodeError::InvalidETag);
    write_atomic(out, |dst| {
        if !s.starts_with(b"W/") {
            dst.try_extend_from_slice(b"W/")?;
        }
        dst.try_extend_from_slice(s)?;
        Ok(())
    })
}

/// Transactionally weakens a strong RFC 9110 §8.8.3 `ETag` (`"abc"` -> `W/"abc"`),
/// preserving already-weak tags (`W/"abc"`) unchanged.
#[inline]
pub fn weaken_etag<S: ByteSink + ?Sized>(etag: &[u8], out: &mut S) -> Result<usize, TranscodeError> {
    weaken_etag_dyn(etag, &mut crate::sink::DynSinkRef(out))
}

/// Weakens a strong `ETag` into a newly allocated `Vec<u8>`.
#[cfg(feature = "alloc")]
pub fn weaken_etag_header(etag: &[u8]) -> Result<alloc::vec::Vec<u8>, TranscodeError> {
    let mut out = alloc::vec::Vec::with_capacity(etag.len().saturating_add(2));
    weaken_etag(etag, &mut out)?;
    Ok(out)
}

/// Strips `Range` and `If-Range` request headers before forwarding a request whose response will be
/// transcoded, preventing mismatched byte-range responses (RFC 9110 §14.2 / §13.1.5).
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// use marbhttp_header_secure::{HeaderMap, KnownHeader};
/// use marbhttp_header_secure::transcode::strip_range_for_transcode;
///
/// let mut req = HeaderMap::new();
/// req.insert(KnownHeader::Range, b"bytes=0-99").unwrap();
/// req.insert(KnownHeader::IfRange, b"\"v1\"").unwrap();
/// req.insert(KnownHeader::Host, b"example.com").unwrap();
/// strip_range_for_transcode(&mut req);
/// assert!(req.get(KnownHeader::Range).is_none());
/// assert!(req.get(KnownHeader::IfRange).is_none());
/// assert_eq!(req.get(KnownHeader::Host), Some(b"example.com".as_slice()));
/// # }
/// ```
#[cfg(feature = "alloc")]
pub fn strip_range_for_transcode(req_headers: &mut crate::HeaderMap) {
    let _ = req_headers.remove(crate::KnownHeader::Range);
    let _ = req_headers.remove(crate::KnownHeader::IfRange);
}

#[cfg(feature = "alloc")]
const INTEGRITY_DIGEST_HEADERS: [&[u8]; 5] = [b"content-md5", b"content-digest", b"repr-digest", b"digest", b"unencoded-digest"];

/// Applies RFC 9110 / RFC 9111 transcode header mutations to `resp_headers` atomically with respect to
/// `Cache-Control: no-transform` enforcement.
///
/// When transcoding is permitted:
/// 1. Weakens any strong `ETag` (`"v1"` -> `W/"v1"`) per RFC 9110 §8.8.3.2.
/// 2. Updates `Content-Length` to `new_content_length`, or removes stale `Content-Length` when `None`.
/// 3. Removes stale `Content-Range` and `Accept-Ranges` headers (representation byte offsets changed).
/// 4. Updates `Content-Encoding` to `new_content_encoding`, or removes it when `None` under [`TranscodeMode::RepresentationChange`].
/// 5. Removes invalidated representation/content integrity headers (`Content-MD5`, `Content-Digest`, `Repr-Digest`, `Digest`).
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// use marbhttp_header_secure::{HeaderMap, KnownHeader};
/// use marbhttp_header_secure::transcode::{apply_response_transcode, TranscodeError, TranscodeMode};
///
/// let mut resp = HeaderMap::new();
/// resp.insert(KnownHeader::ETag, b"\"v1\"").unwrap();
/// resp.insert(KnownHeader::ContentLength, b"1024").unwrap();
/// resp.insert(KnownHeader::AcceptRanges, b"bytes").unwrap();
/// apply_response_transcode(&mut resp, None, Some(b"br"), Some(412), TranscodeMode::RepresentationChange).unwrap();
/// assert_eq!(resp.get(KnownHeader::ETag), Some(b"W/\"v1\"".as_slice()));
/// assert_eq!(resp.get(KnownHeader::ContentEncoding), Some(b"br".as_slice()));
/// assert_eq!(resp.get(KnownHeader::ContentLength), Some(b"412".as_slice()));
/// assert!(resp.get(KnownHeader::AcceptRanges).is_none());
///
/// let mut guarded = HeaderMap::new();
/// guarded.insert(KnownHeader::CacheControl, b"public, no-transform").unwrap();
/// assert_eq!(
///     apply_response_transcode(&mut guarded, None, Some(b"gzip"), None, TranscodeMode::RepresentationChange),
///     Err(TranscodeError::NoTransformForbidden),
/// );
/// # }
/// ```
#[cfg(feature = "alloc")]
pub fn apply_response_transcode(
    resp_headers: &mut crate::HeaderMap, req_cache_control: Option<&[u8]>, new_content_encoding: Option<&[u8]>, new_content_length: Option<u64>, mode: TranscodeMode,
) -> Result<(), TranscodeError> {
    if req_cache_control.is_some_and(has_no_transform) || resp_headers.get_all(crate::KnownHeader::CacheControl).any(has_no_transform) {
        return Err(TranscodeError::NoTransformForbidden);
    }
    let weakened_etag = match resp_headers.get(crate::KnownHeader::ETag) {
        Some(raw) => {
            let s = trim_ows(raw);
            ensure!(is_valid_etag_trimmed(s), TranscodeError::InvalidETag);
            if s.starts_with(b"W/") {
                None
            } else {
                let mut buf = crate::sink::StackSpillBuf::<128>::new();
                let _ = buf.try_extend_from_slice(b"W/");
                let _ = buf.try_extend_from_slice(s);
                Some(buf)
            }
        }
        None => None,
    };
    if let Some(enc) = new_content_encoding {
        resp_headers.insert(crate::KnownHeader::ContentEncoding, enc).map_err(|_| TranscodeError::InvalidHeaderValue)?;
    } else if matches!(mode, TranscodeMode::RepresentationChange) {
        let _ = resp_headers.remove(crate::KnownHeader::ContentEncoding);
    }
    if let Some(etag) = &weakened_etag {
        resp_headers.insert(crate::KnownHeader::ETag, etag.as_slice()).map_err(|_| TranscodeError::InvalidHeaderValue)?;
    }
    if let Some(cl) = new_content_length {
        let mut buf = [0u8; 20];
        let n = crate::_swar::write_u64_slice(cl, &mut buf).ok_or(TranscodeError::Overflow)?;
        resp_headers.insert(crate::KnownHeader::ContentLength, &buf[..n]).map_err(|_| TranscodeError::InvalidHeaderValue)?;
    } else {
        let _ = resp_headers.remove(crate::KnownHeader::ContentLength);
    }
    let _ = resp_headers.remove(crate::KnownHeader::ContentRange);
    let _ = resp_headers.remove(crate::KnownHeader::AcceptRanges);
    for &hdr in &INTEGRITY_DIGEST_HEADERS[..4] {
        let _ = resp_headers.remove(hdr);
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Unified Transcode Policy Negotiation & HTTP Semantic Safety Guards
// ----------------------------------------------------------------------------

/// Content coding recognized by [`negotiate_transcoding`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscodeEncoding {
    /// Uncompressed (`identity`).
    Identity,
    /// RFC 1952 `gzip` (also matches legacy `x-gzip`).
    Gzip,
    /// RFC 1950 `deflate`.
    Deflate,
    /// RFC 7932 Brotli (`br`).
    Brotli,
    /// RFC 8878 Zstandard (`zstd`).
    Zstd,
    /// RFC 9842 Dictionary-Compressed Brotli (`dcb`).
    Dcb,
    /// RFC 9842 Dictionary-Compressed Zstandard (`dcz`).
    Dcz,
}

impl TranscodeEncoding {
    /// Parses a single ASCII content-coding token (case-insensitive).
    #[inline]
    pub fn parse_token(token: &[u8]) -> Option<Self> {
        let s = trim_ows(token);
        match s.len() {
            2 if eq_ascii_ci_fast(s, b"br") => Some(Self::Brotli),
            3 if eq_ascii_ci_fast(s, b"dcb") => Some(Self::Dcb),
            3 if eq_ascii_ci_fast(s, b"dcz") => Some(Self::Dcz),
            4 if eq_ascii_ci_fast(s, b"gzip") => Some(Self::Gzip),
            4 if eq_ascii_ci_fast(s, b"zstd") => Some(Self::Zstd),
            6 if eq_ascii_ci_fast(s, b"x-gzip") => Some(Self::Gzip),
            7 if eq_ascii_ci_fast(s, b"deflate") => Some(Self::Deflate),
            8 if eq_ascii_ci_fast(s, b"identity") => Some(Self::Identity),
            _ => None,
        }
    }

    /// Returns the canonical `Content-Encoding` header token (`None` for [`Self::Identity`]).
    #[inline(always)]
    pub const fn as_header_value(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Gzip => Some("gzip"),
            Self::Deflate => Some("deflate"),
            Self::Brotli => Some("br"),
            Self::Zstd => Some("zstd"),
            Self::Dcb => Some("dcb"),
            Self::Dcz => Some("dcz"),
        }
    }

    /// Returns `true` if this encoding is an RFC 9842 Compression Dictionary Transport coding (`dcb` or `dcz`).
    #[inline(always)]
    pub const fn is_dictionary_compressed(self) -> bool {
        matches!(self, Self::Dcb | Self::Dcz)
    }

    #[inline(always)]
    const fn index(self) -> usize {
        match self {
            Self::Identity => 0,
            Self::Gzip => 1,
            Self::Deflate => 2,
            Self::Brotli => 3,
            Self::Zstd => 4,
            Self::Dcb => 5,
            Self::Dcz => 6,
        }
    }
}

/// Default minimum body length in bytes before compressing an `identity` response (`1024`).
pub const DEFAULT_MIN_COMPRESS_BYTES: u64 = 1024;

/// Default server encoding preference order (`[Zstd, Brotli, Gzip, Deflate, Identity]`).
pub const DEFAULT_TRANSCODE_PREFERENCE: [TranscodeEncoding; 5] = [TranscodeEncoding::Zstd, TranscodeEncoding::Brotli, TranscodeEncoding::Gzip, TranscodeEncoding::Deflate, TranscodeEncoding::Identity];

/// Reason why [`negotiate_transcoding`] refused representation mutation and selected pass-through.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscodeGuardReason {
    /// Request or response `Cache-Control` contained `no-transform` (RFC 9111 §5.2.1.6 / §5.2.2.6).
    NoTransform,
    /// Response is `206 Partial Content` or carries a `Content-Range` header (RFC 9110 §14.4 / §15.3.7).
    PartialContent,
    /// Response carries a strong `ETag` and policy forbids weakening it (`allow_weaken_strong_etag == false`).
    StrongETagPreserved,
    /// Response carries an integrity digest (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`,
    /// or `Unencoded-Digest`) and policy forbids stripping it (`allow_strip_integrity_digests == false`).
    IntegrityDigestProtected,
    /// Response has a stacked multi-layer `Content-Encoding` list (e.g. `gzip, br`) that cannot be
    /// safely re-encoded as a single layer.
    StackedContentEncoding,
    /// Response or request uses RFC 9842 Compression Dictionary Transport (`dcb`, `dcz`, or
    /// `Available-Dictionary`) and dictionary transcoding is disabled.
    CompressionDictionaryTransport,
    /// Known `Content-Length` is below [`TranscodePolicy::min_compress_bytes`].
    TooSmall,
    /// `Content-Type` is already compressed or incompressible.
    IncompressibleContentType,
}

/// Policy controlling [`negotiate_transcoding`] safety guards and encoding selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TranscodePolicy {
    /// When `true` (default), strong `ETag` values may be weakened (`"v1"` -> `W/"v1"`) on representation change;
    /// when `false`, responses with a strong `ETag` are passed through untouched.
    pub allow_weaken_strong_etag: bool,
    /// When `false` (default, safe-by-default), responses with integrity digests (`Digest`, `Repr-Digest`,
    /// `Content-Digest`, `Content-MD5`, `Unencoded-Digest`) are passed through untouched; when `true`,
    /// transcoding is allowed and [`TranscodeHeaderUpdates::strip_integrity_digests`] is set.
    pub allow_strip_integrity_digests: bool,
    /// When `false` (default), RFC 9842 Compression Dictionary Transport (`dcb`, `dcz`, or requests
    /// carrying `Available-Dictionary`) are passed through untouched.
    pub allow_dictionary_transcode: bool,
    /// When `true` (default), pass through an already-compressed origin body unchanged if the client accepts it.
    pub prefer_pass_through: bool,
    /// Minimum known body size in bytes before compressing an `identity` origin body (default `1024`).
    pub min_compress_bytes: u64,
    /// When `true` (default), skip compressing `identity` bodies whose `Content-Type` is incompressible.
    pub skip_incompressible_types: bool,
    /// Server preference order used to break `Accept-Encoding` q-value ties.
    pub preference: [TranscodeEncoding; 5],
}

crate::impl_default!(TranscodePolicy => Self::new());

impl TranscodePolicy {
    /// Constructs a [`TranscodePolicy`] with safe RFC defaults.
    #[inline]
    pub const fn new() -> Self {
        Self {
            allow_weaken_strong_etag: true,
            allow_strip_integrity_digests: false,
            allow_dictionary_transcode: false,
            prefer_pass_through: true,
            min_compress_bytes: DEFAULT_MIN_COMPRESS_BYTES,
            skip_incompressible_types: true,
            preference: DEFAULT_TRANSCODE_PREFERENCE,
        }
    }

    crate::const_setters! {
        /// Sets whether strong `ETag` validators may be weakened during transcoding.
        with_allow_weaken_strong_etag(allow: bool) => allow_weaken_strong_etag = allow,
        /// Sets whether integrity digest headers may be stripped during transcoding.
        with_allow_strip_integrity_digests(allow: bool) => allow_strip_integrity_digests = allow,
        /// Sets whether RFC 9842 Compression Dictionary Transport (`dcb`/`dcz`/`Available-Dictionary`) may be transcoded.
        with_allow_dictionary_transcode(allow: bool) => allow_dictionary_transcode = allow,
        /// Sets whether already-compressed responses accepted by the client should pass through untouched.
        with_prefer_pass_through(prefer: bool) => prefer_pass_through = prefer,
        /// Sets the minimum known body size in bytes for compressing `identity` responses.
        with_min_compress_bytes(bytes: u64) => min_compress_bytes = bytes,
        /// Sets whether incompressible `Content-Type` responses should skip compression.
        with_skip_incompressible_types(skip: bool) => skip_incompressible_types = skip,
        /// Sets the server encoding preference order for breaking q-value ties.
        with_preference(pref: [TranscodeEncoding; 5]) => preference = pref,
    }
}

/// Borrowed, zero-allocation HTTP request/response metadata input for [`negotiate_transcoding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TranscodeRequest<'a> {
    /// Response HTTP status code (e.g. `Some(200)`, `Some(206)`).
    pub status_code: Option<u16>,
    /// Request `Cache-Control` header value, if present.
    pub req_cache_control: Option<&'a [u8]>,
    /// Response `Cache-Control` header value, if present.
    pub resp_cache_control: Option<&'a [u8]>,
    /// Request `Accept-Encoding` header value, if present.
    pub accept_encoding: Option<&'a [u8]>,
    /// Response `Content-Encoding` header value (may be a comma-separated stacked list), if present.
    pub content_encoding: Option<&'a [u8]>,
    /// Response `Content-Type` header value, if present.
    pub content_type: Option<&'a [u8]>,
    /// Response `Content-Length` in bytes, if known.
    pub content_length: Option<u64>,
    /// Response `Content-Range` header value, if present.
    pub content_range: Option<&'a [u8]>,
    /// Response `ETag` header value, if present.
    pub etag: Option<&'a [u8]>,
    /// `true` if the response carries any integrity digest header (`Digest`, `Repr-Digest`,
    /// `Content-Digest`, `Content-MD5`, or `Unencoded-Digest`).
    pub has_integrity_digest: bool,
    /// Request `Available-Dictionary` header value (RFC 9842 §2.2), if present.
    pub available_dictionary: Option<&'a [u8]>,
}

impl<'a> TranscodeRequest<'a> {
    /// Constructs an empty [`TranscodeRequest`] with all fields unset.
    #[inline]
    pub const fn new() -> Self {
        Self {
            status_code: None,
            req_cache_control: None,
            resp_cache_control: None,
            accept_encoding: None,
            content_encoding: None,
            content_type: None,
            content_length: None,
            content_range: None,
            etag: None,
            has_integrity_digest: false,
            available_dictionary: None,
        }
    }

    crate::const_setters! {
        /// Sets the response HTTP status code.
        with_status_code(code: u16) => status_code = Some(code),
        /// Sets the request `Cache-Control` header value.
        with_req_cache_control(v: &'a [u8]) => req_cache_control = Some(v),
        /// Sets the response `Cache-Control` header value.
        with_resp_cache_control(v: &'a [u8]) => resp_cache_control = Some(v),
        /// Sets the request `Accept-Encoding` header value.
        with_accept_encoding(v: &'a [u8]) => accept_encoding = Some(v),
        /// Sets the response `Content-Encoding` header value.
        with_content_encoding(v: &'a [u8]) => content_encoding = Some(v),
        /// Sets the response `Content-Type` header value.
        with_content_type(v: &'a [u8]) => content_type = Some(v),
        /// Sets the known response `Content-Length` in bytes.
        with_content_length(len: u64) => content_length = Some(len),
        /// Sets the response `Content-Range` header value.
        with_content_range(v: &'a [u8]) => content_range = Some(v),
        /// Sets the response `ETag` header value.
        with_etag(v: &'a [u8]) => etag = Some(v),
        /// Marks whether the response carries an integrity digest header (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`, `Unencoded-Digest`).
        with_integrity_digest(present: bool) => has_integrity_digest = present,
        /// Sets the request RFC 9842 `Available-Dictionary` header value.
        with_available_dictionary(v: &'a [u8]) => available_dictionary = Some(v),
    }
}

/// Action selected by [`negotiate_transcoding`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscodeAction {
    /// Forward origin bytes untouched (zero-copy pass-through).
    PassThrough {
        /// Recognized single origin encoding (`None` for stacked/unrecognized lists).
        encoding: Option<TranscodeEncoding>,
        /// Policy guard reason if transcoding was blocked, or `None` if pass-through was negotiated normally.
        guard: Option<TranscodeGuardReason>,
    },
    /// Compress an `identity` origin body into the target encoding.
    Encode(TranscodeEncoding),
    /// Decompress an encoded origin body into `identity`.
    Decode(TranscodeEncoding),
    /// Decompress `from` and re-compress into `to`.
    Transcode {
        /// Origin content encoding to decode.
        from: TranscodeEncoding,
        /// Target content encoding to encode.
        to: TranscodeEncoding,
    },
}

/// Required HTTP response header updates accompanying a [`TranscodePlan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TranscodeHeaderUpdates {
    /// Target `Content-Encoding` header value (`None` means remove or keep identity when mutated).
    pub content_encoding: Option<&'static str>,
    /// Whether `Vary: Accept-Encoding` must be added to the response.
    pub add_vary_accept_encoding: bool,
    /// Whether `Content-Length` must be removed because encoded byte length changed.
    pub remove_content_length: bool,
    /// Whether a strong `ETag` must be weakened (`W/"..."`).
    pub weaken_etag: bool,
    /// Whether invalidated integrity digest headers must be stripped.
    pub strip_integrity_digests: bool,
    /// Whether `Accept-Ranges` must be removed because representation byte offsets changed.
    pub remove_accept_ranges: bool,
}

/// Complete policy decision produced by [`negotiate_transcoding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TranscodePlan {
    /// Selected streaming/pass-through action.
    pub action: TranscodeAction,
    /// Required HTTP response header updates.
    pub headers: TranscodeHeaderUpdates,
}

impl TranscodePlan {
    /// Returns `true` if the origin representation must be forwarded untouched.
    #[inline(always)]
    pub const fn is_pass_through(&self) -> bool {
        matches!(self.action, TranscodeAction::PassThrough { .. })
    }

    /// Returns the [`TranscodeGuardReason`] if a safety guard blocked transcoding, or `None`.
    #[inline(always)]
    pub const fn guard_reason(&self) -> Option<TranscodeGuardReason> {
        match self.action {
            TranscodeAction::PassThrough { guard, .. } => guard,
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedOriginEncoding {
    Single(TranscodeEncoding),
    Stacked { has_dictionary: bool },
    Unknown,
}

fn parse_origin_content_encoding(raw: Option<&[u8]>) -> ParsedOriginEncoding {
    let Some(bytes) = raw else {
        return ParsedOriginEncoding::Single(TranscodeEncoding::Identity);
    };
    let mut found: Option<TranscodeEncoding> = None;
    let mut count = 0usize;
    let mut has_dictionary = false;
    let mut has_unknown = false;
    for part in bytes.split(|&b| b == b',') {
        let tok = trim_ows(part);
        if tok.is_empty() {
            continue;
        }
        match TranscodeEncoding::parse_token(tok) {
            Some(TranscodeEncoding::Identity) => {}
            Some(enc) => {
                if enc.is_dictionary_compressed() {
                    has_dictionary = true;
                }
                count += 1;
                if found.is_none() {
                    found = Some(enc);
                }
            }
            None => {
                count += 1;
                has_unknown = true;
            }
        }
    }
    if count == 0 {
        ParsedOriginEncoding::Single(TranscodeEncoding::Identity)
    } else if count > 1 {
        ParsedOriginEncoding::Stacked { has_dictionary }
    } else if has_unknown {
        ParsedOriginEncoding::Unknown
    } else if let Some(enc) = found {
        ParsedOriginEncoding::Single(enc)
    } else {
        ParsedOriginEncoding::Single(TranscodeEncoding::Identity)
    }
}

/// Parses an RFC 9110 §12.4.2 qvalue (`0`, `0.`, `0.0..0.999`, `1`, `1.`, `1.0..1.000`)
/// into fixed-point thousandths (`0..=1000`), returning `None` on invalid syntax.
///
/// ```
/// use marbhttp_header_secure::transcode::parse_qvalue;
///
/// assert_eq!(parse_qvalue(b"1"), Some(1000));
/// assert_eq!(parse_qvalue(b"0.75"), Some(750));
/// assert_eq!(parse_qvalue(b"0.001"), Some(1));
/// assert_eq!(parse_qvalue(b"0"), Some(0));
/// assert_eq!(parse_qvalue(b"1.5"), None);
/// ```
pub fn parse_qvalue(raw: &[u8]) -> Option<u16> {
    let s = trim_ows(raw);
    if s.is_empty() {
        return None;
    }
    if s[0] == b'1' {
        if s.len() == 1 {
            return Some(1000);
        }
        if s[1] != b'.' || s.len() > 5 {
            return None;
        }
        if s[2..].iter().all(|&b| b == b'0') {
            return Some(1000);
        }
        return None;
    }
    if s[0] == b'0' {
        if s.len() == 1 {
            return Some(0);
        }
        if s[1] != b'.' || s.len() > 5 {
            return None;
        }
        let frac = &s[2..];
        let mut val = 0u16;
        let mut scale = 100u16;
        for &b in frac {
            if !b.is_ascii_digit() {
                return None;
            }
            val += u16::from(b - b'0') * scale;
            scale /= 10;
        }
        return Some(val);
    }
    None
}

/// Parsed RFC 9110 §12.5.3 `Accept-Encoding` preference table with fixed-point q-values (`0..=1000`).
///
/// Zero-allocation and `no_std`-compatible.
///
/// ```
/// use marbhttp_header_secure::transcode::{
///     AcceptEncoding, TranscodeEncoding, DEFAULT_TRANSCODE_PREFERENCE,
/// };
///
/// let ae = AcceptEncoding::parse(b"gzip;q=0.75, br;q=0.9, zstd;q=1.0").unwrap();
/// assert_eq!(ae.quality(TranscodeEncoding::Zstd), 1000);
/// assert_eq!(ae.quality(TranscodeEncoding::Brotli), 900);
/// assert_eq!(ae.quality(TranscodeEncoding::Gzip), 750);
/// assert_eq!(ae.select(&DEFAULT_TRANSCODE_PREFERENCE, false), Some(TranscodeEncoding::Zstd));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AcceptEncoding {
    explicit: [Option<u16>; 7],
    wildcard: Option<u16>,
}

crate::impl_default!(AcceptEncoding => Self::identity_only());

impl AcceptEncoding {
    /// Returns an [`AcceptEncoding`] accepting only `identity` (`q=1.0`).
    #[inline(always)]
    pub const fn identity_only() -> Self {
        let mut explicit = [None; 7];
        explicit[TranscodeEncoding::Identity.index()] = Some(1000);
        Self { explicit, wildcard: None }
    }

    /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value with zero heap allocations.
    pub fn parse(raw: &[u8]) -> Result<Self, TranscodeError> {
        let trimmed = trim_ows(raw);
        if trimmed.is_empty() {
            return Ok(Self::identity_only());
        }
        let mut out = Self { explicit: [None; 7], wildcard: None };
        let mut any_item = false;
        for item in trimmed.split(|&b| b == b',') {
            let item = trim_ows(item);
            if item.is_empty() {
                continue;
            }
            any_item = true;
            let mut parts = item.split(|&b| b == b';');
            let coding = trim_ows(parts.next().unwrap_or(b""));
            ensure!(!coding.is_empty(), TranscodeError::InvalidAcceptEncoding);
            let mut q = 1000u16;
            let mut saw_q = false;
            for param in parts {
                let p = trim_ows(param);
                if p.is_empty() {
                    continue;
                }
                let eq = p.iter().position(|&b| b == b'=').ok_or(TranscodeError::InvalidAcceptEncoding)?;
                let pname = trim_ows(&p[..eq]);
                let pval = trim_ows(&p[eq + 1..]);
                if pname.len() == 1 && (pname[0] == b'q' || pname[0] == b'Q') {
                    ensure!(!saw_q, TranscodeError::InvalidAcceptEncoding);
                    q = parse_qvalue(pval).ok_or(TranscodeError::InvalidAcceptEncoding)?;
                    saw_q = true;
                }
            }
            if coding == b"*" {
                out.wildcard = Some(q);
            } else if let Some(enc) = TranscodeEncoding::parse_token(coding) {
                let slot = &mut out.explicit[enc.index()];
                if slot.is_none_or(|prev| q > prev) {
                    *slot = Some(q);
                }
            }
        }
        if !any_item {
            return Ok(Self::identity_only());
        }
        Ok(out)
    }

    /// Returns the explicit q-value (`0..=1000`) declared for `enc`, if any.
    #[inline(always)]
    pub const fn explicit_quality(self, enc: TranscodeEncoding) -> Option<u16> {
        self.explicit[enc.index()]
    }

    /// Returns the wildcard (`*`) q-value (`0..=1000`), if present.
    #[inline(always)]
    pub const fn wildcard_quality(self) -> Option<u16> {
        self.wildcard
    }

    /// Returns the effective q-value (`0..=1000`) for `enc`.
    ///
    /// Explicit entries take precedence over `*`. When neither `identity` nor `*` is listed,
    /// `identity` remains acceptable as a lowest-priority fallback (`1`) per RFC 9110 §12.5.3
    /// so explicitly requested codings (e.g. `gzip;q=0.8`) are preferred over implicit `identity`.
    #[inline(always)]
    pub const fn quality(self, enc: TranscodeEncoding) -> u16 {
        if let Some(q) = self.explicit[enc.index()] {
            return q;
        }
        if let Some(w) = self.wildcard {
            return w;
        }
        if matches!(enc, TranscodeEncoding::Identity) {
            1
        } else {
            0
        }
    }

    /// Returns `true` if `enc` is acceptable (`quality(enc) > 0`).
    #[inline(always)]
    pub const fn accepts(self, enc: TranscodeEncoding) -> bool {
        self.quality(enc) > 0
    }

    /// Selects the highest-quality acceptable encoding matching `allow`, breaking ties by `preference` order.
    #[inline]
    pub fn select_filtered(self, preference: &[TranscodeEncoding], mut allow: impl FnMut(TranscodeEncoding) -> bool) -> Option<TranscodeEncoding> {
        let mut best: Option<(TranscodeEncoding, u16)> = None;
        for &enc in preference {
            if !allow(enc) {
                continue;
            }
            let q = self.quality(enc);
            if q == 0 {
                continue;
            }
            if best.is_none_or(|(_, best_q)| q > best_q) {
                best = Some((enc, q));
            }
        }
        best.map(|(enc, _)| enc)
    }

    /// Selects the highest-quality acceptable encoding from `preference`, optionally permitting
    /// RFC 9842 dictionary-compressed codings (`dcb`/`dcz`) when `allow_dict` is `true`.
    #[inline]
    pub fn select(self, preference: &[TranscodeEncoding], allow_dict: bool) -> Option<TranscodeEncoding> {
        self.select_filtered(preference, |enc| allow_dict || !enc.is_dictionary_compressed())
    }
}

/// Returns `true` if `content_type` is generally compressible (skipping already-compressed image,
/// audio, video, font, archive, and opaque binary media types).
pub fn is_compressible_content_type(content_type: &[u8]) -> bool {
    let media = content_type.split(|&b| b == b';').next().unwrap_or(content_type);
    let media = trim_ows(media);
    if media.is_empty() {
        return true;
    }
    let Some(slash) = media.iter().position(|&b| b == b'/') else {
        return true;
    };
    let ty = trim_ows(&media[..slash]);
    let sub = trim_ows(&media[slash + 1..]);
    if eq_ascii_ci_fast(ty, b"audio") || eq_ascii_ci_fast(ty, b"video") {
        return false;
    }
    if eq_ascii_ci_fast(ty, b"image") {
        return eq_ascii_ci_fast(sub, b"svg+xml") || eq_ascii_ci_fast(sub, b"bmp") || eq_ascii_ci_fast(sub, b"x-icon") || eq_ascii_ci_fast(sub, b"vnd.microsoft.icon");
    }
    if eq_ascii_ci_fast(ty, b"font") {
        return !(eq_ascii_ci_fast(sub, b"woff") || eq_ascii_ci_fast(sub, b"woff2"));
    }
    if eq_ascii_ci_fast(ty, b"application") {
        const INCOMPRESSIBLE_APP: &[&[u8]] = &[b"octet-stream", b"pdf", b"zip", b"gzip", b"x-gzip", b"zstd", b"br", b"x-rar-compressed", b"x-7z-compressed", b"x-bzip2", b"x-xz"];
        return !INCOMPRESSIBLE_APP.iter().any(|&s| eq_ascii_ci_fast(sub, s));
    }
    true
}

#[inline]
const fn pass_through_plan(encoding: Option<TranscodeEncoding>, guard: Option<TranscodeGuardReason>, vary: bool) -> TranscodePlan {
    TranscodePlan {
        action: TranscodeAction::PassThrough { encoding, guard },
        headers: TranscodeHeaderUpdates {
            content_encoding: match encoding {
                Some(e) => e.as_header_value(),
                None => None,
            },
            add_vary_accept_encoding: vary,
            remove_content_length: false,
            weaken_etag: false,
            strip_integrity_digests: false,
            remove_accept_ranges: false,
        },
    }
}

/// Negotiates a [`TranscodePlan`] with unified RFC 9110 / RFC 9111 / RFC 9530 / RFC 9842 safety guards.
///
/// Enforces all policy guards inside a single entry point:
/// 1. `Cache-Control: no-transform` on either request or response -> pass-through ([`TranscodeGuardReason::NoTransform`]).
/// 2. `206 Partial Content` or `Content-Range` responses -> pass-through ([`TranscodeGuardReason::PartialContent`]).
/// 3. Stacked `Content-Encoding` lists (e.g. `gzip, br`) -> pass-through ([`TranscodeGuardReason::StackedContentEncoding`]).
/// 4. RFC 9842 Compression Dictionary Transport (`dcb`, `dcz`, or `Available-Dictionary`) when disabled ->
///    pass-through ([`TranscodeGuardReason::CompressionDictionaryTransport`]).
/// 5. Strong `ETag` when `policy.allow_weaken_strong_etag == false` -> pass-through ([`TranscodeGuardReason::StrongETagPreserved`]).
/// 6. Integrity digests (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`, `Unencoded-Digest`) when
///    `policy.allow_strip_integrity_digests == false` -> pass-through ([`TranscodeGuardReason::IntegrityDigestProtected`]).
///
/// ```
/// use marbhttp_header_secure::transcode::{
///     negotiate_transcoding, TranscodeAction, TranscodeEncoding, TranscodeGuardReason,
///     TranscodePolicy, TranscodeRequest,
/// };
///
/// let policy = TranscodePolicy::new();
/// let req = TranscodeRequest::new()
///     .with_status_code(200)
///     .with_accept_encoding(b"zstd, gzip;q=0.5")
///     .with_content_type(b"application/json")
///     .with_content_length(4096);
/// let plan = negotiate_transcoding(&req, &policy).unwrap();
/// assert_eq!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Zstd));
///
/// let partial = req.with_status_code(206);
/// let partial_plan = negotiate_transcoding(&partial, &policy).unwrap();
/// assert_eq!(partial_plan.guard_reason(), Some(TranscodeGuardReason::PartialContent));
/// ```
pub fn negotiate_transcoding(req: &TranscodeRequest<'_>, policy: &TranscodePolicy) -> Result<TranscodePlan, TranscodeError> {
    let parsed_origin = parse_origin_content_encoding(req.content_encoding);
    let single_origin = match parsed_origin {
        ParsedOriginEncoding::Single(enc) => Some(enc),
        ParsedOriginEncoding::Stacked { .. } | ParsedOriginEncoding::Unknown => None,
    };

    // 1. Unified Cache-Control: no-transform enforcement (RFC 9111 §5.2.1.6 / §5.2.2.6).
    if !allows_transcode(req.req_cache_control, req.resp_cache_control) {
        return Ok(pass_through_plan(single_origin, Some(TranscodeGuardReason::NoTransform), false));
    }

    // 2. Do not transcode 206 Partial Content or Content-Range responses (RFC 9110 §14.4 / §15.3.7).
    if req.status_code == Some(206) || req.content_range.is_some() {
        return Ok(pass_through_plan(single_origin, Some(TranscodeGuardReason::PartialContent), false));
    }

    // 3. Stacked Content-Encoding lists and RFC 9842 Compression Dictionary Transport.
    let origin = match parsed_origin {
        ParsedOriginEncoding::Stacked { has_dictionary } => {
            let reason = if has_dictionary && !policy.allow_dictionary_transcode { TranscodeGuardReason::CompressionDictionaryTransport } else { TranscodeGuardReason::StackedContentEncoding };
            return Ok(pass_through_plan(None, Some(reason), false));
        }
        ParsedOriginEncoding::Unknown => {
            return Err(TranscodeError::UnsupportedEncoding);
        }
        ParsedOriginEncoding::Single(enc) => enc,
    };

    if !policy.allow_dictionary_transcode && (origin.is_dictionary_compressed() || req.available_dictionary.is_some()) {
        return Ok(pass_through_plan(Some(origin), Some(TranscodeGuardReason::CompressionDictionaryTransport), false));
    }

    // Validate ETag syntax up front if supplied.
    let has_strong_etag = match req.etag {
        Some(raw) => {
            let s = trim_ows(raw);
            ensure!(is_valid_etag_trimmed(s), TranscodeError::InvalidETag);
            !s.starts_with(b"W/")
        }
        None => false,
    };

    let accept = match req.accept_encoding {
        Some(hdr) => AcceptEncoding::parse(hdr)?,
        None => AcceptEncoding::identity_only(),
    };

    let mut target = if origin == TranscodeEncoding::Identity {
        if req.content_length.is_some_and(|n| n < policy.min_compress_bytes) {
            if !accept.accepts(TranscodeEncoding::Identity) {
                return Err(TranscodeError::UnsupportedEncoding);
            }
            return Ok(pass_through_plan(Some(TranscodeEncoding::Identity), Some(TranscodeGuardReason::TooSmall), false));
        }
        if policy.skip_incompressible_types && req.content_type.is_some_and(|ct| !is_compressible_content_type(ct)) {
            if !accept.accepts(TranscodeEncoding::Identity) {
                return Err(TranscodeError::UnsupportedEncoding);
            }
            return Ok(pass_through_plan(Some(TranscodeEncoding::Identity), Some(TranscodeGuardReason::IncompressibleContentType), false));
        }
        accept.select(&policy.preference, policy.allow_dictionary_transcode).ok_or(TranscodeError::UnsupportedEncoding)?
    } else if policy.prefer_pass_through && accept.accepts(origin) {
        return Ok(pass_through_plan(Some(origin), None, true));
    } else {
        accept.select(&policy.preference, policy.allow_dictionary_transcode).ok_or(TranscodeError::UnsupportedEncoding)?
    };

    if target == origin {
        return Ok(pass_through_plan(Some(origin), None, true));
    }

    // 4. Strong ETag constraint (RFC 9110 §8.8.3.2): do not mutate if weakening is forbidden.
    if has_strong_etag && !policy.allow_weaken_strong_etag {
        return Ok(pass_through_plan(Some(origin), Some(TranscodeGuardReason::StrongETagPreserved), false));
    }

    // 5. Integrity digest constraint (Digest / Repr-Digest / Content-Digest / Content-MD5 / Unencoded-Digest).
    if req.has_integrity_digest && !policy.allow_strip_integrity_digests {
        return Ok(pass_through_plan(Some(origin), Some(TranscodeGuardReason::IntegrityDigestProtected), false));
    }

    if target.is_dictionary_compressed() && !policy.allow_dictionary_transcode {
        target = TranscodeEncoding::Identity;
        if target == origin {
            return Ok(pass_through_plan(Some(origin), Some(TranscodeGuardReason::CompressionDictionaryTransport), false));
        }
    }

    let action = if origin == TranscodeEncoding::Identity {
        TranscodeAction::Encode(target)
    } else if target == TranscodeEncoding::Identity {
        TranscodeAction::Decode(origin)
    } else {
        TranscodeAction::Transcode { from: origin, to: target }
    };

    Ok(TranscodePlan {
        action,
        headers: TranscodeHeaderUpdates {
            content_encoding: target.as_header_value(),
            add_vary_accept_encoding: true,
            remove_content_length: true,
            weaken_etag: has_strong_etag,
            strip_integrity_digests: req.has_integrity_digest,
            remove_accept_ranges: true,
        },
    })
}

/// Convenience [`crate::HeaderMap`] wrapper around [`negotiate_transcoding`] that inspects all
/// multi-valued `Cache-Control` and `Content-Encoding` header lines, `Content-Range`, `ETag`,
/// integrity digest headers (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`,
/// `Unencoded-Digest`), and RFC 9842 `Available-Dictionary`.
#[cfg(feature = "alloc")]
pub fn negotiate_transcoding_headers(status_code: Option<u16>, req_headers: Option<&crate::HeaderMap>, resp_headers: &crate::HeaderMap, policy: &TranscodePolicy) -> Result<TranscodePlan, TranscodeError> {
    let req_no_transform = req_headers.is_some_and(|h| h.get_all(crate::KnownHeader::CacheControl).any(has_no_transform));
    let resp_no_transform = resp_headers.get_all(crate::KnownHeader::CacheControl).any(has_no_transform);

    // Combine multi-line Content-Encoding headers if more than one header line is present.
    let mut ce_iter = resp_headers.get_all(crate::KnownHeader::ContentEncoding);
    let first_ce = ce_iter.next();
    let second_ce = ce_iter.next();
    let combined_ce: Option<alloc::vec::Vec<u8>> = if let (Some(a), Some(b)) = (first_ce, second_ce) {
        let mut buf = alloc::vec::Vec::with_capacity(a.len() + 2 + b.len());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b", ");
        buf.extend_from_slice(b);
        for extra in ce_iter {
            buf.extend_from_slice(b", ");
            buf.extend_from_slice(extra);
        }
        Some(buf)
    } else {
        None
    };

    let content_length = resp_headers.get(crate::KnownHeader::ContentLength).and_then(|v| {
        let s = trim_ows(v);
        crate::parse_u64_decimal(s, (), ()).ok()
    });

    let req = TranscodeRequest {
        status_code,
        req_cache_control: req_no_transform.then_some(b"no-transform".as_slice()),
        resp_cache_control: resp_no_transform.then_some(b"no-transform".as_slice()),
        accept_encoding: req_headers.and_then(|h| h.get(crate::KnownHeader::AcceptEncoding)),
        content_encoding: combined_ce.as_deref().or(first_ce),
        content_type: resp_headers.get(crate::KnownHeader::ContentType),
        content_length,
        content_range: resp_headers.get(crate::KnownHeader::ContentRange),
        etag: resp_headers.get(crate::KnownHeader::ETag),
        has_integrity_digest: INTEGRITY_DIGEST_HEADERS.iter().any(|&h| resp_headers.get(h).is_some()),
        available_dictionary: req_headers.and_then(|h| h.get(b"available-dictionary".as_slice())),
    };

    negotiate_transcoding(&req, policy)
}
