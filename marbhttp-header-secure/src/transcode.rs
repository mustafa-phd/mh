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
                i += 1;
                while i < len {
                    while i + 8 <= len {
                        let w = crate::read_le_u64(cache_control, i);
                        let m = crate::_swar::word_has_mask(w, b'"') | crate::_swar::word_has_mask(w, b'\\');
                        if m != 0 {
                            i += (m.trailing_zeros() >> 3) as usize;
                            break;
                        }
                        i += 8;
                    }
                    if i >= len {
                        break;
                    }
                    if cache_control[i] == b'\\' && i + 1 < len {
                        i += 2;
                    } else if cache_control[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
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
    enum WeakEtag {
        None,
        Inline([u8; 128], usize),
        Heap(alloc::vec::Vec<u8>),
    }
    let weakened_etag = match resp_headers.get(crate::KnownHeader::ETag) {
        Some(raw) => {
            let s = trim_ows(raw);
            ensure!(is_valid_etag_trimmed(s), TranscodeError::InvalidETag);
            if s.starts_with(b"W/") {
                WeakEtag::None
            } else if s.len() + 2 <= 128 {
                let mut buf = [0u8; 128];
                buf[0] = b'W';
                buf[1] = b'/';
                buf[2..2 + s.len()].copy_from_slice(s);
                WeakEtag::Inline(buf, s.len() + 2)
            } else {
                let mut v = alloc::vec::Vec::with_capacity(s.len() + 2);
                v.extend_from_slice(b"W/");
                v.extend_from_slice(s);
                WeakEtag::Heap(v)
            }
        }
        None => WeakEtag::None,
    };
    if let Some(enc) = new_content_encoding {
        resp_headers.insert(crate::KnownHeader::ContentEncoding, enc).map_err(|_| TranscodeError::InvalidHeaderValue)?;
    } else if matches!(mode, TranscodeMode::RepresentationChange) {
        let _ = resp_headers.remove(crate::KnownHeader::ContentEncoding);
    }
    match &weakened_etag {
        WeakEtag::Inline(buf, n) => {
            resp_headers.insert(crate::KnownHeader::ETag, &buf[..*n]).map_err(|_| TranscodeError::InvalidHeaderValue)?;
        }
        WeakEtag::Heap(v) => {
            resp_headers.insert(crate::KnownHeader::ETag, v).map_err(|_| TranscodeError::InvalidHeaderValue)?;
        }
        WeakEtag::None => {}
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
