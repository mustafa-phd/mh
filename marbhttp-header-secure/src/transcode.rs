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
    let mut i = 0usize;
    let len = cache_control.len();
    while i < len {
        while i < len && matches!(cache_control[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        let start = i;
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
                i += 1;
                while i < len {
                    if cache_control[i] == b'\\' && i + 1 < len {
                        i += 2;
                    } else if cache_control[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                while i < len && cache_control[i] != b',' {
                    i += 1;
                }
            }
        } else if name.len() == 12 && eq_ascii_ci_fast(name, b"no-transform") {
            return true;
        }
        while i < len && cache_control[i] != b',' {
            i += 1;
        }
        if i < len {
            i += 1;
        }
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

/// Validates an RFC 9110 §8.8.3 `entity-tag` (`[ "W/" ] DQUOTE *etagc DQUOTE`).
///
/// `etagc = %x21 / %x23-7E / obs-text` (excludes CTLs, SP, DQUOTE, and DEL).
pub fn is_valid_etag(etag: &[u8]) -> bool {
    let s = trim_ows(etag);
    let body = s.strip_prefix(b"W/").unwrap_or(s);
    if body.len() < 2 || body[0] != b'"' || body[body.len() - 1] != b'"' {
        return false;
    }
    body[1..body.len() - 1].iter().all(|&b| b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80)
}

#[inline(never)]
fn weaken_etag_dyn(etag: &[u8], out: &mut dyn ByteSink) -> Result<usize, TranscodeError> {
    let s = trim_ows(etag);
    ensure!(is_valid_etag(s), TranscodeError::InvalidETag);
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
        Some(raw) if !is_weak_etag(raw) => Some(weaken_etag_header(raw)?),
        Some(raw) => {
            ensure!(is_valid_etag(raw), TranscodeError::InvalidETag);
            None
        }
        None => None,
    };
    if let Some(enc) = new_content_encoding {
        resp_headers.insert(crate::KnownHeader::ContentEncoding, enc).map_err(|_| TranscodeError::InvalidHeaderValue)?;
    } else if matches!(mode, TranscodeMode::RepresentationChange) {
        let _ = resp_headers.remove(crate::KnownHeader::ContentEncoding);
    }
    if let Some(weak) = weakened_etag {
        resp_headers.insert(crate::KnownHeader::ETag, &weak).map_err(|_| TranscodeError::InvalidHeaderValue)?;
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
    let _ = resp_headers.remove(b"content-md5".as_slice());
    let _ = resp_headers.remove(b"content-digest".as_slice());
    let _ = resp_headers.remove(b"repr-digest".as_slice());
    let _ = resp_headers.remove(b"digest".as_slice());
    Ok(())
}
