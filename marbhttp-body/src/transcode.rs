//! Streaming HTTP `Content-Encoding` negotiation (RFC 9110 §12.5.3) and single-pipeline transcoding.
//!
//! Negotiation types ([`AcceptEncoding`], [`TranscodePolicy`], [`TranscodePlan`], [`TranscodeAction`],
//! [`HeaderUpdates`], [`is_compressible_content_type`], [`negotiate_transcoding`]) are `no_std`-compatible
//! with zero heap allocation. Streaming transcoding ([`ContentTranscoder`], [`TranscodeData`],
//! [`TranscodeBody`]) is available under the `alloc` feature.

#[cfg(any(feature = "brotli", feature = "zstd"))]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use super::inflate::SpillBuf;
use super::{AllowedEncodings, CodecError as CE, ContentEncoding};
#[cfg(feature = "alloc")]
use super::{BoundedDecoder, CodecBody, CodecProgress, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, DecompressionGuardConfig, IdentityCodec, StreamCodec};
#[cfg(feature = "alloc")]
use crate::body::{Body, BodyFrame};
#[cfg(feature = "alloc")]
use crate::SizeHint;
use marbhttp_header_secure::bail_if;
pub use marbhttp_header_secure::transcode::{TranscodeGuardReason, TranscodeRequest};
/// Default server preference order for `Accept-Encoding` tie-breaking: `zstd`, `br`, `gzip`, `deflate`, `identity`.
pub const DEFAULT_ENCODING_PREFERENCE: [ContentEncoding; 5] = [ContentEncoding::Zstd, ContentEncoding::Br, ContentEncoding::Gzip, ContentEncoding::Deflate, ContentEncoding::Identity];
/// Default minimum body size in bytes before compressing an `identity` origin response (`1024` bytes).
pub const DEFAULT_MIN_COMPRESS_BYTES: u64 = 1024;

/// Parsed RFC 9110 §12.5.3 `Accept-Encoding` preference table with fixed-point q-values (`0..=1000`).
///
/// Delegates parsing, q-value handling, and negotiation directly to [`marbhttp_header_secure::transcode::AcceptEncoding`].
///
/// ```rust
/// use marbhttp_body::codec::{AcceptEncoding, AllowedEncodings, ContentEncoding, DEFAULT_ENCODING_PREFERENCE};
///
/// let ae = AcceptEncoding::parse(b"gzip;q=0.8, zstd;q=1.0, br;q=0.9").unwrap();
/// assert_eq!(ae.quality(ContentEncoding::Zstd), 1000);
/// assert_eq!(ae.quality(ContentEncoding::Br), 900);
/// assert_eq!(ae.quality(ContentEncoding::Gzip), 800);
/// assert_eq!(ae.select(&DEFAULT_ENCODING_PREFERENCE, AllowedEncodings::all()), Some(ContentEncoding::Zstd));
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AcceptEncoding(marbhttp_header_secure::transcode::AcceptEncoding);
marbhttp_header_secure::impl_default!(AcceptEncoding => Self::identity_only());

impl AcceptEncoding {
    /// Wraps an already-parsed [`marbhttp_header_secure::transcode::AcceptEncoding`] in zero cost.
    pub const fn from_inner(inner: marbhttp_header_secure::transcode::AcceptEncoding) -> Self {
        Self(inner)
    }
    /// Returns a reference to the underlying [`marbhttp_header_secure::transcode::AcceptEncoding`].
    pub const fn as_inner(&self) -> &marbhttp_header_secure::transcode::AcceptEncoding {
        &self.0
    }
    /// Unwraps the underlying [`marbhttp_header_secure::transcode::AcceptEncoding`].
    pub const fn into_inner(self) -> marbhttp_header_secure::transcode::AcceptEncoding {
        self.0
    }
    /// Returns an `AcceptEncoding` accepting only `identity` (`q=1.0`).
    pub const fn identity_only() -> Self {
        Self(marbhttp_header_secure::transcode::AcceptEncoding::identity_only())
    }
    /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value with zero heap allocations.
    pub fn parse(header: &[u8]) -> Result<Self, CE> {
        marbhttp_header_secure::transcode::AcceptEncoding::parse(header).map(Self).map_err(|_| CE::InvalidData)
    }
    /// Returns the explicit q-value (`0..=1000`) declared for `enc`, if any.
    pub const fn explicit_quality(self, enc: ContentEncoding) -> Option<u16> {
        self.0.explicit_quality(to_hs_encoding(enc))
    }
    /// Returns the wildcard (`*`) q-value (`0..=1000`), if present.
    pub const fn wildcard_quality(self) -> Option<u16> {
        self.0.wildcard_quality()
    }
    /// Returns the effective q-value (`0..=1000`) for `enc`.
    ///
    /// Explicit entries take precedence over `*`. When neither `identity` nor `*` is listed, `identity` remains acceptable (returning `1000` for compatibility while [`Self::select`]
    /// breaks ties in favor of explicitly requested encodings per RFC 9110 §12.5.3).
    pub const fn quality(self, enc: ContentEncoding) -> u16 {
        let hs = to_hs_encoding(enc);
        if let Some(q) = self.0.explicit_quality(hs) {
            q
        } else if let Some(wq) = self.0.wildcard_quality() {
            wq
        } else if matches!(enc, ContentEncoding::Identity) {
            1000
        } else {
            0
        }
    }
    /// Returns `true` if `enc` is acceptable (`quality(enc) > 0`).
    pub const fn accepts(self, enc: ContentEncoding) -> bool {
        self.0.accepts(to_hs_encoding(enc))
    }
}
impl From<marbhttp_header_secure::transcode::AcceptEncoding> for AcceptEncoding {
    fn from(inner: marbhttp_header_secure::transcode::AcceptEncoding) -> Self {
        Self(inner)
    }
}
impl From<AcceptEncoding> for marbhttp_header_secure::transcode::AcceptEncoding {
    fn from(ae: AcceptEncoding) -> Self {
        ae.0
    }
}
const fn enc_bit(enc: ContentEncoding) -> u8 {
    1u8 << (enc as u8)
}
impl AcceptEncoding {
    /// Selects the highest-quality acceptable encoding allowed by `allowed`, breaking ties by order in `preference`.
    pub fn select(self, preference: &[ContentEncoding], allowed: AllowedEncodings) -> Option<ContentEncoding> {
        let (mut best, mut seen): (Option<(ContentEncoding, u16)>, u8) = (None, 0);
        for &enc in preference {
            let bit = enc_bit(enc);
            if (seen & bit) != 0 || !allowed.allows(enc) {
                continue;
            }
            seen |= bit;
            let q = self.0.quality(to_hs_encoding(enc));
            if q == 0 {
                continue;
            }
            if best.is_none_or(|(_, bq)| q > bq) {
                best = Some((enc, q));
            }
        }
        best.map(|(e, _)| e)
    }
}
/// Returns `true` if `content_type` is a media type that typically benefits from HTTP compression.
///
/// Delegates to [`marbhttp_header_secure::transcode::is_compressible_content_type`], stripping `;parameters`
/// and OWS case-insensitively and skipping already-compressed image, audio, video, font, and archive types.
///
/// ```rust
/// use marbhttp_body::codec::is_compressible_content_type;
///
/// assert!(is_compressible_content_type(b"text/html; charset=utf-8"));
/// assert!(is_compressible_content_type(b"application/json"));
/// assert!(is_compressible_content_type(b"image/svg+xml"));
/// assert!(is_compressible_content_type(b"image/bmp"));
/// assert!(!is_compressible_content_type(b"image/png"));
/// assert!(!is_compressible_content_type(b"application/zip"));
/// ```
pub fn is_compressible_content_type(content_type: &[u8]) -> bool {
    marbhttp_header_secure::transcode::is_compressible_content_type(content_type)
}

define_config_builders!(
    /// Policy controlling HTTP `Content-Encoding` negotiation and transcoding decisions.
    TranscodePolicy {
        allowed_client: AllowedEncodings = AllowedEncodings::all() => with_allowed_client : "Encodings permitted to emit toward the client.",
        allowed_origin: AllowedEncodings = AllowedEncodings::all() => with_allowed_origin : "Encodings permitted to accept from the origin.",
        min_compress_bytes: u64 = DEFAULT_MIN_COMPRESS_BYTES => with_min_compress_bytes : "Minimum known body size in bytes before compressing an `identity` origin body (default: `1024`).",
        prefer_pass_through: bool = true => with_prefer_pass_through : "When `true` (default), pass through an already-compressed origin body unchanged if the client accepts it.",
        skip_incompressible_types: bool = true => with_skip_incompressible_types : "When `true` (default), skip compressing `identity` bodies whose `Content-Type` is incompressible.",
        preference: [ContentEncoding; 5] = DEFAULT_ENCODING_PREFERENCE => with_preference : "Server preference order used to break q-value ties.",
        allow_weaken_strong_etag: bool = true => with_allow_weaken_strong_etag : "When `true` (default), strong `ETag` values may be weakened \
            (`\"v1\"` -> `W/\"v1\"`) on representation change; when `false`, responses with a strong `ETag` pass through untouched.",
        allow_strip_integrity_digests: bool = false => with_allow_strip_integrity_digests : "When `false` (default, safe-by-default), responses \
            carrying integrity digests (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`, `Unencoded-Digest`) pass through untouched.",
        allow_dictionary_transcode: bool = false => with_allow_dictionary_transcode : "When `false` (default), RFC 9842 Compression Dictionary \
            Transport (`dcb`, `dcz`, or `Available-Dictionary`) passes through untouched.",
        allow_stacked_transcode: bool = false => with_allow_stacked_transcode : "When `false` (default), stacked `Content-Encoding` lists (e.g. `gzip, br`) \
            pass through untouched; when `true`, negotiation selects a target encoding for stacked decode/transcode pipelines.",
    }
);

/// Action selected by [`negotiate_transcoding`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscodeAction {
    /// Forward origin bytes untouched (zero-copy pass-through).
    PassThrough(ContentEncoding),
    /// Compress an `identity` origin body into the target encoding.
    Encode(ContentEncoding),
    /// Decompress an encoded origin body into `identity`.
    Decode(ContentEncoding),
    /// Decompress `from` and re-compress into `to` in a single streaming pipeline.
    Transcode {
        /// Origin content encoding to decode.
        from: ContentEncoding,
        /// Target content encoding to encode.
        to: ContentEncoding,
    },
}

/// HTTP response header mutations required to keep framing and caching semantics valid after transcoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HeaderUpdates {
    /// Target `Content-Encoding` header value (`None` means remove `Content-Encoding`, `Some(v)` means set to `v`).
    pub content_encoding: Option<&'static str>,
    /// Whether `Vary: Accept-Encoding` must be present on the response.
    pub add_vary_accept_encoding: bool,
    /// Whether `Content-Length` must be removed (encoded byte length changed).
    pub remove_content_length: bool,
    /// Whether a strong `ETag` (`"..."`) must be weakened (`W/"..."`) because representation bytes changed.
    pub weaken_etag: bool,
}

/// Complete negotiation plan produced by [`negotiate_transcoding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TranscodePlan {
    /// Origin response content encoding.
    pub origin: ContentEncoding,
    /// Negotiated client response content encoding.
    pub target: ContentEncoding,
    /// Streaming action to execute on the body.
    pub action: TranscodeAction,
    /// Required HTTP response header updates.
    pub headers: HeaderUpdates,
}

impl TranscodePlan {
    /// Returns `true` if the origin body can be forwarded untouched without decoding or encoding.
    pub const fn is_pass_through(&self) -> bool {
        matches!(self.action, TranscodeAction::PassThrough(_))
    }
}
const fn to_hs_encoding(enc: ContentEncoding) -> marbhttp_header_secure::transcode::TranscodeEncoding {
    use marbhttp_header_secure::transcode::TranscodeEncoding as HsEnc;
    match enc {
        ContentEncoding::Identity => HsEnc::Identity,
        ContentEncoding::Gzip => HsEnc::Gzip,
        ContentEncoding::Deflate => HsEnc::Deflate,
        ContentEncoding::Br => HsEnc::Brotli,
        ContentEncoding::Zstd => HsEnc::Zstd,
        ContentEncoding::Dcb => HsEnc::Dcb,
        ContentEncoding::Dcz => HsEnc::Dcz,
    }
}
const fn from_hs_encoding_with_dict(enc: marbhttp_header_secure::transcode::TranscodeEncoding, allow_dict: bool) -> Option<ContentEncoding> {
    use marbhttp_header_secure::transcode::TranscodeEncoding as HsEnc;
    match enc {
        HsEnc::Identity => Some(ContentEncoding::Identity),
        HsEnc::Gzip => Some(ContentEncoding::Gzip),
        HsEnc::Deflate => Some(ContentEncoding::Deflate),
        HsEnc::Brotli => Some(ContentEncoding::Br),
        HsEnc::Zstd => Some(ContentEncoding::Zstd),
        HsEnc::Dcb if allow_dict => Some(ContentEncoding::Dcb),
        HsEnc::Dcz if allow_dict => Some(ContentEncoding::Dcz),
        _ => None,
    }
}
/// Full negotiation decision returned by [`negotiate_transcoding_request`] and `negotiate_transcoding_headers`, preserving proxy safety guard metadata alongside [`TranscodePlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TranscodeDecision {
    /// Selected streaming/pass-through plan and core header updates.
    pub plan: TranscodePlan,
    /// Safety guard reason if transcoding was blocked in favor of pass-through, or `None`.
    pub guard_reason: Option<TranscodeGuardReason>,
    /// Whether invalidated integrity digest headers (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`, `Unencoded-Digest`) must be stripped.
    pub strip_integrity_digests: bool,
    /// Whether `Accept-Ranges` must be removed because representation byte offsets changed.
    pub remove_accept_ranges: bool,
    /// Whether `Vary: Available-Dictionary` must be present on the response (RFC 9842).
    pub add_vary_available_dictionary: bool,
}

fn to_hs_policy(policy: &TranscodePolicy, origin: Option<ContentEncoding>) -> marbhttp_header_secure::transcode::TranscodePolicy {
    use marbhttp_header_secure::transcode::{self as hs, TranscodeEncoding as HsEnc};
    let mut pref = [HsEnc::Identity; 5];
    let mut count = 0usize;
    let mut i = 0;
    while i < 5 {
        let enc = policy.preference[i];
        if policy.allowed_client.allows(enc) && enc.is_supported() {
            pref[count] = to_hs_encoding(enc);
            count += 1;
        }
        i += 1;
    }
    if count > 0 {
        let fill = pref[0];
        while count < 5 {
            pref[count] = fill;
            count += 1;
        }
    }
    let prefer_pt = policy.prefer_pass_through && origin.is_none_or(|o| policy.allowed_client.allows(o));
    hs::TranscodePolicy::new()
        .with_prefer_pass_through(prefer_pt)
        .with_min_compress_bytes(policy.min_compress_bytes)
        .with_skip_incompressible_types(policy.skip_incompressible_types)
        .with_allow_weaken_strong_etag(policy.allow_weaken_strong_etag)
        .with_allow_strip_integrity_digests(policy.allow_strip_integrity_digests)
        .with_allow_dictionary_transcode(policy.allow_dictionary_transcode)
        .with_preference(pref)
}

fn map_hs_plan(origin_override: Option<ContentEncoding>, has_explicit_etag: bool, hs_plan: marbhttp_header_secure::transcode::TranscodePlan, policy: &TranscodePolicy) -> Result<TranscodeDecision, CE> {
    use marbhttp_header_secure::transcode::TranscodeAction as HsAction;
    let allow_dict = policy.allow_dictionary_transcode;
    let (origin, target, action, guard_reason) = match hs_plan.action {
        HsAction::PassThrough { encoding, guard } => {
            let mapped = origin_override.or_else(|| encoding.and_then(|e| from_hs_encoding_with_dict(e, allow_dict || guard.is_some())));
            let orig = mapped.unwrap_or(ContentEncoding::Identity);
            let check_allow = guard.is_none() || encoding.and_then(|e| from_hs_encoding_with_dict(e, false)).is_some();
            bail_if!(check_allow && (!policy.allowed_origin.allows(orig) || !policy.allowed_client.allows(orig)), CE::UnsupportedEncoding);
            (orig, orig, TranscodeAction::PassThrough(orig), guard)
        }
        HsAction::Encode(to) => {
            bail_if!(!policy.allowed_origin.allows(ContentEncoding::Identity), CE::UnsupportedEncoding);
            let to = from_hs_encoding_with_dict(to, allow_dict).ok_or(CE::UnsupportedEncoding)?;
            bail_if!(!policy.allowed_client.allows(to) || !to.is_supported(), CE::UnsupportedEncoding);
            (ContentEncoding::Identity, to, TranscodeAction::Encode(to), None)
        }
        HsAction::Decode(from) => {
            let orig = origin_override.or_else(|| from_hs_encoding_with_dict(from, allow_dict)).ok_or(CE::UnsupportedEncoding)?;
            bail_if!(!policy.allowed_origin.allows(orig) || !orig.is_supported() || !policy.allowed_client.allows(ContentEncoding::Identity), CE::UnsupportedEncoding);
            (orig, ContentEncoding::Identity, TranscodeAction::Decode(orig), None)
        }
        HsAction::Transcode { from, to } => {
            let orig = origin_override.or_else(|| from_hs_encoding_with_dict(from, allow_dict)).ok_or(CE::UnsupportedEncoding)?;
            bail_if!(!policy.allowed_origin.allows(orig) || !orig.is_supported(), CE::UnsupportedEncoding);
            let to = from_hs_encoding_with_dict(to, allow_dict).ok_or(CE::UnsupportedEncoding)?;
            bail_if!(!policy.allowed_client.allows(to) || !to.is_supported(), CE::UnsupportedEncoding);
            (orig, to, TranscodeAction::Transcode { from: orig, to }, None)
        }
        _ => return Err(CE::UnsupportedEncoding),
    };
    let weaken_etag = if has_explicit_etag { hs_plan.headers.weaken_etag } else { hs_plan.headers.remove_content_length };
    Ok(TranscodeDecision {
        plan: TranscodePlan {
            origin,
            target,
            action,
            headers: HeaderUpdates {
                content_encoding: hs_plan.headers.content_encoding,
                add_vary_accept_encoding: hs_plan.headers.add_vary_accept_encoding,
                remove_content_length: hs_plan.headers.remove_content_length,
                weaken_etag,
            },
        },
        guard_reason,
        strip_integrity_digests: hs_plan.headers.strip_integrity_digests,
        remove_accept_ranges: hs_plan.headers.remove_accept_ranges,
        add_vary_available_dictionary: hs_plan.headers.add_vary_available_dictionary,
    })
}

fn parse_outermost_encoding_into(raw: &[u8], allowed: AllowedEncodings, require_supported: bool, outer: &mut Option<ContentEncoding>) -> Result<(), CE> {
    for part in raw.split(|&b| b == b',') {
        let tok = marbhttp_header_secure::trim_ows(part);
        if tok.is_empty() {
            continue;
        }
        let enc = ContentEncoding::from_token(tok)?;
        if enc != ContentEncoding::Identity {
            bail_if!(!allowed.allows(enc) || (require_supported && !enc.is_supported()), CE::UnsupportedEncoding);
            *outer = Some(enc);
        }
    }
    Ok(())
}

pub(crate) fn parse_outermost_encoding(raw: &[u8], allowed: AllowedEncodings, require_supported: bool) -> Result<Option<ContentEncoding>, CE> {
    let mut outer = None;
    parse_outermost_encoding_into(raw, allowed, require_supported, &mut outer)?;
    Ok(outer)
}

const fn guarded_pass_through(orig: ContentEncoding, reason: TranscodeGuardReason) -> TranscodeDecision {
    TranscodeDecision {
        plan: TranscodePlan {
            origin: orig,
            target: orig,
            action: TranscodeAction::PassThrough(orig),
            headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
        },
        guard_reason: Some(reason),
        strip_integrity_digests: false,
        remove_accept_ranges: false,
        add_vary_available_dictionary: false,
    }
}

fn negotiate_stacked_override(orig: ContentEncoding, accept_encoding: Option<&[u8]>, etag: Option<&[u8]>, has_integrity_digest: bool, has_avail_dict: bool, policy: &TranscodePolicy) -> Result<TranscodeDecision, CE> {
    let has_strong_etag = match etag {
        Some(raw_etag) => !marbhttp_header_secure::cond::parse_etag(raw_etag).map_err(|_| CE::InvalidData)?.weak,
        None => false,
    };
    let accept = match accept_encoding {
        Some(hdr) => AcceptEncoding::parse(hdr)?,
        None => AcceptEncoding::identity_only(),
    };
    let target = accept.select(&policy.preference, policy.allowed_client.intersect(AllowedEncodings::supported())).ok_or(CE::UnsupportedEncoding)?;
    if has_strong_etag && !policy.allow_weaken_strong_etag {
        return Ok(guarded_pass_through(orig, TranscodeGuardReason::StrongETagPreserved));
    }
    if has_integrity_digest && !policy.allow_strip_integrity_digests {
        return Ok(guarded_pass_through(orig, TranscodeGuardReason::IntegrityDigestProtected));
    }
    let action = if target == ContentEncoding::Identity { TranscodeAction::Decode(orig) } else { TranscodeAction::Transcode { from: orig, to: target } };
    Ok(TranscodeDecision {
        plan: TranscodePlan {
            origin: orig,
            target,
            action,
            headers: HeaderUpdates { content_encoding: target.header_value(), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: if etag.is_some() { has_strong_etag } else { true } },
        },
        guard_reason: None,
        strip_integrity_digests: has_integrity_digest,
        remove_accept_ranges: true,
        add_vary_available_dictionary: policy.allow_dictionary_transcode && has_avail_dict,
    })
}

fn map_hs_err(e: marbhttp_header_secure::transcode::TranscodeError) -> CE {
    use marbhttp_header_secure::transcode::TranscodeError as HsErr;
    match e {
        HsErr::InvalidAcceptEncoding | HsErr::InvalidETag => CE::InvalidData,
        _ => CE::UnsupportedEncoding,
    }
}

/// Negotiates a [`TranscodeDecision`] from full HTTP request/response metadata (`TranscodeRequest`) with all RFC 9110 / RFC 9111 / RFC 9530 / RFC 9842 proxy safety guards enforced:
/// `Cache-Control: no-transform`, `206` / `Content-Range`, strong `ETag` weakening/preservation, integrity digests (`Digest`, `Repr-Digest`, `Content-Digest`, `Content-MD5`, `Unencoded-Digest`),
/// stacked `Content-Encoding`, and RFC 9842 Compression Dictionary Transport.
pub fn negotiate_transcoding_request(req: &TranscodeRequest<'_>, policy: &TranscodePolicy) -> Result<TranscodeDecision, CE> {
    use marbhttp_header_secure::transcode as hs;
    let origin = req.content_encoding.and_then(|raw| ContentEncoding::from_token(raw).ok());
    if let Some(orig) = origin
        && !policy.allowed_origin.allows(orig)
    {
        return Err(CE::UnsupportedEncoding);
    }
    let hs_policy = to_hs_policy(policy, origin);
    let hs_plan = hs::negotiate_transcoding(req, &hs_policy).map_err(map_hs_err)?;
    if policy.allow_stacked_transcode && hs_plan.guard_reason() == Some(TranscodeGuardReason::StackedContentEncoding) {
        let raw = req.content_encoding.ok_or(CE::UnsupportedEncoding)?;
        let orig = parse_outermost_encoding(raw, policy.allowed_origin, true)?.ok_or(CE::UnsupportedEncoding)?;
        return negotiate_stacked_override(orig, req.accept_encoding, req.etag, req.has_integrity_digest, req.available_dictionary.is_some(), policy);
    }
    map_hs_plan(origin, req.etag.is_some(), hs_plan, policy)
}

/// Convenience [`marbhttp_header_secure::HeaderMap`] wrapper enforcing all proxy transcoding safety guards (`Cache-Control: no-transform`, `206`/`Content-Range`, strong `ETag`, integrity digests,
/// stacked `Content-Encoding`, and `Available-Dictionary`).
#[cfg(feature = "alloc")]
pub fn negotiate_transcoding_headers(
    status_code: Option<u16>, req_headers: Option<&marbhttp_header_secure::HeaderMap>, resp_headers: &marbhttp_header_secure::HeaderMap, policy: &TranscodePolicy,
) -> Result<TranscodeDecision, CE> {
    use marbhttp_header_secure::transcode as hs;
    use marbhttp_header_secure::KnownHeader;
    let origin = if policy.prefer_pass_through && policy.allowed_client != AllowedEncodings::all() { resp_headers.get(KnownHeader::ContentEncoding).and_then(|raw| ContentEncoding::from_token(raw).ok()) } else { None };
    let hs_policy = to_hs_policy(policy, origin);
    let hs_plan = hs::negotiate_transcoding_headers(status_code, req_headers, resp_headers, &hs_policy).map_err(map_hs_err)?;
    if policy.allow_stacked_transcode && hs_plan.guard_reason() == Some(TranscodeGuardReason::StackedContentEncoding) {
        let mut orig = None;
        for val in resp_headers.get_all(KnownHeader::ContentEncoding) {
            parse_outermost_encoding_into(val, policy.allowed_origin, true, &mut orig)?;
        }
        let orig = orig.ok_or(CE::UnsupportedEncoding)?;
        let ae = req_headers.and_then(|h| h.get(KnownHeader::AcceptEncoding));
        let etag = resp_headers.get(KnownHeader::ETag);
        let has_digest = resp_headers.iter().any(|(name, _)| hs::is_integrity_digest_header(name));
        let has_avail = req_headers.is_some_and(|h| h.get(b"available-dictionary".as_slice()).is_some());
        return negotiate_stacked_override(orig, ae, etag, has_digest, has_avail, policy);
    }
    let has_etag = resp_headers.get(KnownHeader::ETag).is_some();
    map_hs_plan(None, has_etag, hs_plan, policy)
}

/// Negotiates a [`TranscodePlan`] from origin `Content-Encoding`, client `Accept-Encoding`, optional `Content-Type` and `Content-Length`, and [`TranscodePolicy`].
///
/// Delegates `Accept-Encoding` parsing, q-value negotiation, and compressibility checks to [`marbhttp_header_secure::transcode::negotiate_transcoding`]. For full proxy safety guard
/// enforcement (`Cache-Control: no-transform`, `206`/`Content-Range`, strong `ETag`, integrity digests), prefer [`negotiate_transcoding_request`] or `negotiate_transcoding_headers`.
///
/// ```rust
/// # #[cfg(all(feature = "deflate", feature = "zstd"))]
/// # {
/// use marbhttp_body::codec::{ContentEncoding, TranscodeAction, TranscodePolicy, negotiate_transcoding};
///
/// let policy = TranscodePolicy::new();
/// // Origin sent gzip, client only accepts zstd -> single-pipeline transcode.
/// let plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd, identity;q=0.1"), Some(b"application/json"), Some(4096), &policy).unwrap();
/// assert_eq!(plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
/// assert_eq!(plan.headers.content_encoding, Some("zstd"));
/// assert!(plan.headers.add_vary_accept_encoding);
/// assert!(plan.headers.remove_content_length);
/// assert!(plan.headers.weaken_etag);
/// # }
/// ```
pub fn negotiate_transcoding(origin: ContentEncoding, accept_encoding: Option<&[u8]>, content_type: Option<&[u8]>, content_length: Option<u64>, policy: &TranscodePolicy) -> Result<TranscodePlan, CE> {
    bail_if!(!policy.allowed_origin.allows(origin), CE::UnsupportedEncoding);
    let mut req = TranscodeRequest::new();
    if let Some(ae) = accept_encoding {
        req = req.with_accept_encoding(ae);
    }
    if let Some(ce) = origin.header_value() {
        req = req.with_content_encoding(ce.as_bytes());
    }
    if let Some(ct) = content_type {
        req = req.with_content_type(ct);
    }
    if let Some(cl) = content_length {
        req = req.with_content_length(cl);
    }
    negotiate_transcoding_request(&req, policy).map(|d| d.plan)
}

#[cfg(feature = "alloc")]
mod alloc_transcode {
    use super::*;
    define_config_builders!(
        /// Per-algorithm [`CompressionLevel`] configuration for streaming HTTP transcoding.
        TranscodeLevels {
            gzip: CompressionLevel = CompressionLevel::Default => with_gzip : "Compression level used when encoding `gzip`.",
            deflate: CompressionLevel = CompressionLevel::Default => with_deflate : "Compression level used when encoding `deflate` (zlib).",
            br: CompressionLevel = CompressionLevel::Default => with_br : "Compression level used when encoding `br` (Brotli).",
            zstd: CompressionLevel = CompressionLevel::Default => with_zstd : "Compression level used when encoding `zstd` (Zstandard).",
        }
    );
    impl TranscodeLevels {
        /// Creates a [`TranscodeLevels`] table applying `level` to every algorithm.
        pub const fn uniform(level: CompressionLevel) -> Self {
            Self { gzip: level, deflate: level, br: level, zstd: level }
        }
        /// Resolves the configured [`CompressionLevel`] for `enc`.
        pub const fn level_for(self, enc: ContentEncoding) -> CompressionLevel {
            match enc {
                ContentEncoding::Gzip => self.gzip,
                ContentEncoding::Deflate => self.deflate,
                ContentEncoding::Br | ContentEncoding::Dcb => self.br,
                ContentEncoding::Zstd | ContentEncoding::Dcz => self.zstd,
                ContentEncoding::Identity => CompressionLevel::None,
            }
        }
    }
    #[derive(Clone, Debug)]
    enum TranscodeDecoder {
        Standard(BoundedDecoder<ContentEncodingDecoder>),
        #[cfg(feature = "brotli")]
        Dcb(Box<BoundedDecoder<crate::codec::DcbDecoder>>),
        #[cfg(feature = "zstd")]
        Dcz(Box<BoundedDecoder<crate::codec::DczDecoder>>),
    }
    macro_rules! dispatch_td {
        ($self:expr, $d:ident => $body:expr) => {
            match $self {
                Self::Standard($d) => $body,
                #[cfg(feature = "brotli")]
                Self::Dcb($d) => $body,
                #[cfg(feature = "zstd")]
                Self::Dcz($d) => $body,
            }
        };
    }
    impl StreamCodec for TranscodeDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            dispatch_td!(self, d => d.process(input, output, is_eof))
        }
        fn is_finished(&self) -> bool {
            dispatch_td!(self, d => d.is_finished())
        }
        fn reset(&mut self) {
            dispatch_td!(self, d => d.reset())
        }
    }
    #[derive(Clone, Debug)]
    enum TranscodeEncoder {
        Standard(ContentEncodingEncoder),
        #[cfg(feature = "brotli")]
        Dcb(Box<crate::codec::DcbEncoder>),
        #[cfg(feature = "zstd")]
        Dcz(Box<crate::codec::DczEncoder>),
    }
    macro_rules! dispatch_te {
        ($self:expr, $e:ident => $body:expr) => {
            match $self {
                Self::Standard($e) => $body,
                #[cfg(feature = "brotli")]
                Self::Dcb($e) => $body,
                #[cfg(feature = "zstd")]
                Self::Dcz($e) => $body,
            }
        };
    }
    impl StreamCodec for TranscodeEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            dispatch_te!(self, e => e.process(input, output, is_eof))
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            dispatch_te!(self, e => e.sync_flush(output))
        }
        fn is_finished(&self) -> bool {
            dispatch_te!(self, e => e.is_finished())
        }
        fn reset(&mut self) {
            dispatch_te!(self, e => e.reset())
        }
    }
    #[derive(Clone, Debug)]
    enum TranscoderMode {
        PassThrough(IdentityCodec),
        Encode(TranscodeEncoder),
        Decode(TranscodeDecoder),
        Pipeline { dec: TranscodeDecoder, enc: TranscodeEncoder, mid: SpillBuf<8192>, dec_done: bool, err: Option<CE> },
    }
    /// Single-pipeline streaming `Content-Encoding` transcoder implementing [`StreamCodec`].
    ///
    /// Handles zero-copy pass-through, encode, decode, or bounded-memory decode-then-encode transcoding (with a single 8 KiB intermediate buffer and [`DecompressionGuardConfig`] bomb protection).
    #[derive(Clone, Debug)]
    pub struct ContentTranscoder {
        origin: ContentEncoding,
        target: ContentEncoding,
        mode: TranscoderMode,
    }
    impl ContentTranscoder {
        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] using default decompression limits.
        pub fn from_plan(plan: &TranscodePlan, level: CompressionLevel) -> Result<Self, CE> {
            Self::from_plan_with_guard(plan, level, DecompressionGuardConfig::new())
        }
        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] using per-algorithm [`TranscodeLevels`].
        pub fn from_plan_with_levels(plan: &TranscodePlan, levels: TranscodeLevels) -> Result<Self, CE> {
            Self::from_plan_with_levels_and_guard(plan, levels, DecompressionGuardConfig::new())
        }
        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] with per-algorithm [`TranscodeLevels`] and explicit [`DecompressionGuardConfig`].
        pub fn from_plan_with_levels_and_guard(plan: &TranscodePlan, levels: TranscodeLevels, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            Self::from_plan_with_guard(plan, levels.level_for(plan.target), guard)
        }
        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] with explicit [`DecompressionGuardConfig`].
        ///
        /// Rejects non-pass-through RFC 9842 dictionary plans (inbound or outbound `dcb` / `dcz`) with [`CodecError::UnsupportedEncoding`](CE::UnsupportedEncoding)
        /// so raw Brotli/Zstd decoders or encoders are never silently built without dictionary framing; use `from_plan_with_dcb` or `from_plan_with_dcz` instead.
        pub fn from_plan_with_guard(plan: &TranscodePlan, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            if !plan.is_pass_through() && (plan.origin.is_dictionary() || plan.target.is_dictionary() || matches!(plan.headers.content_encoding, Some("dcb" | "dcz"))) {
                return Err(CE::UnsupportedEncoding);
            }
            match plan.action {
                TranscodeAction::PassThrough(_) => Ok(Self { origin: plan.origin, target: plan.target, mode: TranscoderMode::PassThrough(IdentityCodec::new()) }),
                TranscodeAction::Encode(to) => Ok(Self { origin: plan.origin, target: plan.target, mode: TranscoderMode::Encode(TranscodeEncoder::Standard(ContentEncodingEncoder::try_with_level(to, level)?)) }),
                TranscodeAction::Decode(from) => {
                    let dec = ContentEncodingDecoder::try_from_encoding(from)?;
                    Ok(Self::from_guarded_decoder(from, BoundedDecoder::new(dec, guard), ContentEncoding::Identity, level))
                }
                TranscodeAction::Transcode { from, to } => {
                    bail_if!(!to.is_supported() || to.is_dictionary(), CE::UnsupportedEncoding);
                    let dec = ContentEncodingDecoder::try_from_encoding(from)?;
                    Ok(Self::from_guarded_decoder(from, BoundedDecoder::new(dec, guard), to, level))
                }
            }
        }
        /// Builds a [`ContentTranscoder`] directly from `from` and `to` encodings using default decompression limits.
        pub fn from_encodings(from: ContentEncoding, to: ContentEncoding, level: CompressionLevel) -> Result<Self, CE> {
            Self::from_encodings_with_guard(from, to, level, DecompressionGuardConfig::new())
        }
        /// Builds a [`ContentTranscoder`] directly from `from` and `to` encodings with explicit [`DecompressionGuardConfig`].
        pub fn from_encodings_with_guard(from: ContentEncoding, to: ContentEncoding, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            let action = if from == to {
                TranscodeAction::PassThrough(from)
            } else if from == ContentEncoding::Identity {
                TranscodeAction::Encode(to)
            } else if to == ContentEncoding::Identity {
                TranscodeAction::Decode(from)
            } else {
                TranscodeAction::Transcode { from, to }
            };
            let plan = TranscodePlan {
                origin: from,
                target: to,
                action,
                headers: HeaderUpdates { content_encoding: to.header_value(), add_vary_accept_encoding: true, remove_content_length: from != to, weaken_etag: from != to },
            };
            Self::from_plan_with_guard(&plan, level, guard)
        }
        /// Builds a [`ContentTranscoder`] from a prebuilt [`BoundedDecoder<ContentEncodingDecoder>`] and target encoding.
        pub fn from_guarded_decoder(origin: ContentEncoding, dec: BoundedDecoder<ContentEncodingDecoder>, to: ContentEncoding, level: CompressionLevel) -> Self {
            Self::from_transcode_decoder(origin, TranscodeDecoder::Standard(dec), to, level)
        }
        fn from_transcode_decoder(origin: ContentEncoding, dec: TranscodeDecoder, to: ContentEncoding, level: CompressionLevel) -> Self {
            let mode = if to == ContentEncoding::Identity {
                TranscoderMode::Decode(dec)
            } else {
                let enc = TranscodeEncoder::Standard(ContentEncodingEncoder::with_level(to, level));
                TranscoderMode::Pipeline { dec, enc, mid: SpillBuf::new(), dec_done: false, err: None }
            };
            Self { origin, target: to, mode }
        }
        #[cfg(any(feature = "brotli", feature = "zstd"))]
        fn from_transcode_pipeline(origin: ContentEncoding, dec: TranscodeDecoder, target: ContentEncoding, enc: TranscodeEncoder) -> Self {
            Self { origin, target, mode: TranscoderMode::Pipeline { dec, enc, mid: SpillBuf::new(), dec_done: false, err: None } }
        }
        /// Builds a [`ContentTranscoder`] decoding a single or stacked `Content-Encoding` header (e.g. `b"gzip, br"`) into `to` with decompression-bomb protection (`guard`).
        pub fn from_header_with_guard(content_encoding: &[u8], to: ContentEncoding, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            bail_if!(!to.is_supported(), CE::UnsupportedEncoding);
            let Some((outer, dec)) = ContentEncodingDecoder::from_header_outer_guarded_with_outer(content_encoding, crate::codec::DEFAULT_MAX_ENCODING_DEPTH, guard)? else {
                return Self::from_encodings_with_guard(ContentEncoding::Identity, to, level, guard);
            };
            Ok(Self::from_guarded_decoder(outer, BoundedDecoder::new(dec, guard), to, level))
        }
        /// Builds a [`ContentTranscoder`] decoding an RFC 9842 `dcb` (Dictionary-Compressed Brotli) stream into `to` with decompression-bomb protection (`guard`).
        #[cfg(feature = "brotli")]
        pub fn from_dcb_decoder(dec: BoundedDecoder<crate::codec::DcbDecoder>, to: ContentEncoding, level: CompressionLevel) -> Self {
            Self::from_transcode_decoder(ContentEncoding::Dcb, TranscodeDecoder::Dcb(Box::new(dec)), to, level)
        }
        /// Builds a [`ContentTranscoder`] encoding an `identity` stream into RFC 9842 `dcb` (Dictionary-Compressed Brotli).
        #[cfg(feature = "brotli")]
        pub fn from_dcb_encoder(enc: crate::codec::DcbEncoder) -> Self {
            Self { origin: ContentEncoding::Identity, target: ContentEncoding::Dcb, mode: TranscoderMode::Encode(TranscodeEncoder::Dcb(Box::new(enc))) }
        }
        /// Builds a [`ContentTranscoder`] executing an RFC 9842 `dcb` [`TranscodePlan`] (inbound `dcb` decode, outbound `dcb` encode, or decode-to-`dcb` pipeline) with `dict`.
        #[cfg(feature = "brotli")]
        pub fn from_plan_with_dcb(plan: &TranscodePlan, dict: crate::codec::BrotliSharedDictionary, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            let outbound_dcb = plan.target == ContentEncoding::Dcb || plan.headers.content_encoding == Some("dcb");
            match plan.action {
                TranscodeAction::PassThrough(_) => Ok(Self { origin: plan.origin, target: plan.target, mode: TranscoderMode::PassThrough(IdentityCodec::new()) }),
                TranscodeAction::Encode(ContentEncoding::Dcb | ContentEncoding::Br) if outbound_dcb => Ok(Self::from_dcb_encoder(crate::codec::DcbEncoder::with_level(dict, level))),
                TranscodeAction::Decode(ContentEncoding::Dcb | ContentEncoding::Br) if !outbound_dcb => {
                    Ok(Self::from_dcb_decoder(BoundedDecoder::new(crate::codec::DcbDecoder::new(dict), guard), ContentEncoding::Identity, level))
                }
                TranscodeAction::Transcode { from, to } if outbound_dcb && matches!(to, ContentEncoding::Dcb | ContentEncoding::Br) && !from.is_dictionary() => {
                    let dec = BoundedDecoder::new(ContentEncodingDecoder::try_from_encoding(from)?, guard);
                    let enc = TranscodeEncoder::Dcb(Box::new(crate::codec::DcbEncoder::with_level(dict, level)));
                    Ok(Self::from_transcode_pipeline(from, TranscodeDecoder::Standard(dec), ContentEncoding::Dcb, enc))
                }
                TranscodeAction::Transcode { from: ContentEncoding::Dcb | ContentEncoding::Br, to } if !outbound_dcb && !to.is_dictionary() => {
                    bail_if!(!to.is_supported(), CE::UnsupportedEncoding);
                    Ok(Self::from_dcb_decoder(BoundedDecoder::new(crate::codec::DcbDecoder::new(dict), guard), to, level))
                }
                _ => Err(CE::UnsupportedEncoding),
            }
        }
        /// Builds a [`ContentTranscoder`] decoding an RFC 9842 `dcz` (Dictionary-Compressed Zstandard) stream into `to` with decompression-bomb protection (`guard`).
        #[cfg(feature = "zstd")]
        pub fn from_dcz_decoder(dec: BoundedDecoder<crate::codec::DczDecoder>, to: ContentEncoding, level: CompressionLevel) -> Self {
            Self::from_transcode_decoder(ContentEncoding::Dcz, TranscodeDecoder::Dcz(Box::new(dec)), to, level)
        }
        /// Builds a [`ContentTranscoder`] encoding an `identity` stream into RFC 9842 `dcz` (Dictionary-Compressed Zstandard).
        #[cfg(feature = "zstd")]
        pub fn from_dcz_encoder(enc: crate::codec::DczEncoder) -> Self {
            Self { origin: ContentEncoding::Identity, target: ContentEncoding::Dcz, mode: TranscoderMode::Encode(TranscodeEncoder::Dcz(Box::new(enc))) }
        }
        /// Builds a [`ContentTranscoder`] executing an RFC 9842 `dcz` [`TranscodePlan`] (inbound `dcz` decode, outbound `dcz` encode, or decode-to-`dcz` pipeline) with a reusable [`crate::codec::ZstdSharedDictionary`] in O(1) per request.
        #[cfg(feature = "zstd")]
        pub fn from_plan_with_dcz_shared(plan: &TranscodePlan, dict: crate::codec::ZstdSharedDictionary, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            let outbound_dcz = plan.target == ContentEncoding::Dcz || plan.headers.content_encoding == Some("dcz");
            match plan.action {
                TranscodeAction::PassThrough(_) => Ok(Self { origin: plan.origin, target: plan.target, mode: TranscoderMode::PassThrough(IdentityCodec::new()) }),
                TranscodeAction::Encode(ContentEncoding::Dcz | ContentEncoding::Zstd) if outbound_dcz => Ok(Self::from_dcz_encoder(crate::codec::DczEncoder::from_shared_dictionary(dict, level))),
                TranscodeAction::Decode(ContentEncoding::Dcz | ContentEncoding::Zstd) if !outbound_dcz => {
                    Ok(Self::from_dcz_decoder(BoundedDecoder::new(crate::codec::DczDecoder::from_shared_dictionary(dict), guard), ContentEncoding::Identity, level))
                }
                TranscodeAction::Transcode { from, to } if outbound_dcz && matches!(to, ContentEncoding::Dcz | ContentEncoding::Zstd) && !from.is_dictionary() => {
                    let dec = BoundedDecoder::new(ContentEncodingDecoder::try_from_encoding(from)?, guard);
                    let enc = TranscodeEncoder::Dcz(Box::new(crate::codec::DczEncoder::from_shared_dictionary(dict, level)));
                    Ok(Self::from_transcode_pipeline(from, TranscodeDecoder::Standard(dec), ContentEncoding::Dcz, enc))
                }
                TranscodeAction::Transcode { from: ContentEncoding::Dcz | ContentEncoding::Zstd, to } if !outbound_dcz && !to.is_dictionary() => {
                    bail_if!(!to.is_supported(), CE::UnsupportedEncoding);
                    Ok(Self::from_dcz_decoder(BoundedDecoder::new(crate::codec::DczDecoder::from_shared_dictionary(dict), guard), to, level))
                }
                _ => Err(CE::UnsupportedEncoding),
            }
        }
        /// Builds a [`ContentTranscoder`] executing an RFC 9842 `dcz` [`TranscodePlan`] (inbound `dcz` decode, outbound `dcz` encode, or decode-to-`dcz` pipeline) with `dict_bytes`.
        #[cfg(feature = "zstd")]
        pub fn from_plan_with_dcz(plan: &TranscodePlan, dict_bytes: &[u8], level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            let outbound_dcz = plan.target == ContentEncoding::Dcz || plan.headers.content_encoding == Some("dcz");
            match plan.action {
                TranscodeAction::PassThrough(_) => Ok(Self { origin: plan.origin, target: plan.target, mode: TranscoderMode::PassThrough(IdentityCodec::new()) }),
                TranscodeAction::Encode(ContentEncoding::Dcz | ContentEncoding::Zstd) if outbound_dcz => Ok(Self::from_dcz_encoder(crate::codec::DczEncoder::with_level(dict_bytes, level)?)),
                TranscodeAction::Decode(ContentEncoding::Dcz | ContentEncoding::Zstd) if !outbound_dcz => {
                    Ok(Self::from_dcz_decoder(BoundedDecoder::new(crate::codec::DczDecoder::new(dict_bytes)?, guard), ContentEncoding::Identity, level))
                }
                TranscodeAction::Transcode { from, to } if outbound_dcz && matches!(to, ContentEncoding::Dcz | ContentEncoding::Zstd) && !from.is_dictionary() => {
                    let dec = BoundedDecoder::new(ContentEncodingDecoder::try_from_encoding(from)?, guard);
                    let enc = TranscodeEncoder::Dcz(Box::new(crate::codec::DczEncoder::with_level(dict_bytes, level)?));
                    Ok(Self::from_transcode_pipeline(from, TranscodeDecoder::Standard(dec), ContentEncoding::Dcz, enc))
                }
                TranscodeAction::Transcode { from: ContentEncoding::Dcz | ContentEncoding::Zstd, to } if !outbound_dcz && !to.is_dictionary() => {
                    bail_if!(!to.is_supported(), CE::UnsupportedEncoding);
                    Ok(Self::from_dcz_decoder(BoundedDecoder::new(crate::codec::DczDecoder::new(dict_bytes)?, guard), to, level))
                }
                _ => Err(CE::UnsupportedEncoding),
            }
        }
        /// Builds a [`ContentTranscoder`] decoding with `dec` and encoding into RFC 9842 `dcb` with `enc`.
        #[cfg(feature = "brotli")]
        pub fn from_guarded_decoder_to_dcb(origin: ContentEncoding, dec: BoundedDecoder<ContentEncodingDecoder>, enc: crate::codec::DcbEncoder) -> Self {
            Self::from_transcode_pipeline(origin, TranscodeDecoder::Standard(dec), ContentEncoding::Dcb, TranscodeEncoder::Dcb(Box::new(enc)))
        }
        /// Builds a [`ContentTranscoder`] decoding with `dec` and encoding into RFC 9842 `dcz` with `enc`.
        #[cfg(feature = "zstd")]
        pub fn from_guarded_decoder_to_dcz(origin: ContentEncoding, dec: BoundedDecoder<ContentEncodingDecoder>, enc: crate::codec::DczEncoder) -> Self {
            Self::from_transcode_pipeline(origin, TranscodeDecoder::Standard(dec), ContentEncoding::Dcz, TranscodeEncoder::Dcz(Box::new(enc)))
        }
        /// Returns `true` if this transcoder operates in pass-through mode.
        pub const fn is_pass_through(&self) -> bool {
            matches!(self.mode, TranscoderMode::PassThrough(_))
        }
        /// Returns the origin [`ContentEncoding`].
        pub const fn origin(&self) -> ContentEncoding {
            self.origin
        }
        /// Returns the target [`ContentEncoding`].
        pub const fn target(&self) -> ContentEncoding {
            self.target
        }
    }
    macro_rules! dispatch_transcoder {
        ($mode:expr, $c:ident => $single:expr, $pipe_pat:pat => $pipe:expr) => {
            match $mode {
                TranscoderMode::PassThrough($c) => $single,
                TranscoderMode::Encode($c) => $single,
                TranscoderMode::Decode($c) => $single,
                $pipe_pat => $pipe,
            }
        };
    }
    impl StreamCodec for ContentTranscoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            dispatch_transcoder!(
                &mut self.mode,
                c => c.process(input, output, is_eof),
                TranscoderMode::Pipeline { dec, enc, mid, dec_done, err } => {
                    if let Some(e) = *err {
                        return Err(e);
                    }
                    if enc.is_finished() {
                        marbhttp_header_secure::bail_if!(!input.is_empty(), CE::AlreadyFinished);
                        return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
                    }
                    let (mut in_pos, mut out_pos) = (0usize, 0usize);
                    loop {
                        // 1. Drain any decoded bytes from `mid` into `enc` -> `output`.
                        while !mid.is_empty() || *dec_done {
                            let ep = enc.process(mid.readable(), &mut output[out_pos..], *dec_done).inspect_err(|&e| *err = Some(e))?;
                            mid.consume(ep.consumed);
                            out_pos += ep.produced;
                            if ep.finished {
                                if in_pos < input.len() {
                                    *err = Some(CE::InvalidData);
                                    return Err(CE::InvalidData);
                                }
                                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                            }
                            if out_pos == output.len() || (ep.consumed == 0 && ep.produced == 0) {
                                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                            }
                        }
                        // 2. Decode more bytes from `input` into `mid`.
                        let dst = mid.writable();
                        if dst.is_empty() {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                        let dp = dec.process(&input[in_pos..], dst, is_eof).inspect_err(|&e| *err = Some(e))?;
                        in_pos += dp.consumed;
                        mid.commit(dp.produced);
                        if dp.finished {
                            *dec_done = true;
                            continue;
                        }
                        if dp.produced > 0 {
                            continue;
                        }
                        if dp.consumed == 0 {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                    }
                }
            )
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            dispatch_transcoder!(
                &mut self.mode,
                c => c.sync_flush(output),
                TranscoderMode::Pipeline { enc, mid, err, .. } => {
                    if let Some(e) = *err {
                        return Err(e);
                    }
                    let mut out_pos = 0usize;
                    if !mid.is_empty() {
                        let ep = enc.process(mid.readable(), output, false).inspect_err(|&e| *err = Some(e))?;
                        mid.consume(ep.consumed);
                        out_pos += ep.produced;
                        if !mid.is_empty() {
                            return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: false });
                        }
                    }
                    let fp = enc.sync_flush(&mut output[out_pos..]).inspect_err(|&e| *err = Some(e))?;
                    Ok(CodecProgress { consumed: 0, produced: out_pos + fp.produced, finished: fp.finished })
                }
            )
        }
        fn is_finished(&self) -> bool {
            dispatch_transcoder!(&self.mode, c => c.is_finished(), TranscoderMode::Pipeline { enc, .. } => enc.is_finished())
        }
        fn is_identity(&self) -> bool {
            matches!(self.mode, TranscoderMode::PassThrough(_))
        }
        fn reset(&mut self) {
            dispatch_transcoder!(
                &mut self.mode,
                c => c.reset(),
                TranscoderMode::Pipeline { dec, enc, mid, dec_done, err } => {
                    dec.reset();
                    enc.reset();
                    mid.reset();
                    *dec_done = false;
                    *err = None;
                }
            );
        }
    }
    /// Data frame yielded by [`TranscodeBody`], preserving zero-copy pass-through frames.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TranscodeData<D> {
        /// Zero-copy frame forwarded directly from the underlying body.
        PassThrough(D),
        /// Transformed bytes emitted by the streaming transcoder.
        Transcoded(Vec<u8>),
    }
    impl<D: AsRef<[u8]>> AsRef<[u8]> for TranscodeData<D> {
        fn as_ref(&self) -> &[u8] {
            match self {
                Self::PassThrough(d) => d.as_ref(),
                Self::Transcoded(v) => v.as_slice(),
            }
        }
    }
    impl<D: AsRef<[u8]>> core::ops::Deref for TranscodeData<D> {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            self.as_ref()
        }
    }
    enum TranscodeBodyInner<B: Body, C, const OUT: usize> {
        PassThrough(B),
        Coded(CodecBody<B, C, OUT>),
    }
    /// Streaming [`Body`] adapter performing zero-copy pass-through or single-pipeline `Content-Encoding` transcoding.
    pub struct TranscodeBody<B: Body, C = ContentTranscoder, const OUT: usize = 8192> {
        inner: TranscodeBodyInner<B, C, OUT>,
    }
    impl<B: Body<Data: core::fmt::Debug, Trailers: core::fmt::Debug> + core::fmt::Debug, C: core::fmt::Debug, const OUT: usize> core::fmt::Debug for TranscodeBody<B, C, OUT> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match &self.inner {
                TranscodeBodyInner::PassThrough(b) => f.debug_tuple("TranscodeBody::PassThrough").field(b).finish(),
                TranscodeBodyInner::Coded(cb) => f.debug_tuple("TranscodeBody::Coded").field(cb).finish(),
            }
        }
    }
    type TranscodeFrameRes<B> = Result<Option<BodyFrame<TranscodeData<<B as Body>::Data>, <B as Body>::Trailers>>, crate::codec::CodecBodyError<<B as Body>::Error>>;
    impl<B: Body, C, const OUT: usize> TranscodeBody<B, C, OUT> {
        /// Wraps `inner` in zero-copy pass-through mode.
        pub const fn pass_through(inner: B) -> Self {
            Self { inner: TranscodeBodyInner::PassThrough(inner) }
        }
        /// Wraps `inner` with an explicit streaming codec `codec`.
        pub fn with_codec(inner: B, codec: C) -> Self {
            Self { inner: TranscodeBodyInner::Coded(CodecBody::new(inner, codec)) }
        }
        /// Returns `true` if this body adapter is forwarding frames zero-copy.
        pub const fn is_pass_through(&self) -> bool {
            matches!(self.inner, TranscodeBodyInner::PassThrough(_))
        }
        /// Wraps this [`TranscodeBody`] in [`FallibleTranscodeBody`] so any fallible inner body error `B::Error` is preserved as [`crate::codec::CodecBodyError<B::Error>`] without requiring a
        /// [`crate::codec::CodecBodyErrorMap`] impl.
        pub const fn into_fallible(self) -> FallibleTranscodeBody<B, C, OUT> {
            FallibleTranscodeBody(self)
        }
        /// Pulls the next frame, preserving any fallible inner body error as [`crate::codec::CodecBodyError<B::Error>`].
        pub fn next_frame_fallible(&mut self) -> TranscodeFrameRes<B>
        where
            C: StreamCodec,
        {
            fn map_frame<D, T, O>(f: Option<BodyFrame<D, T>>, wrap: impl FnOnce(D) -> O) -> Option<BodyFrame<O, T>> {
                f.map(|frame| match frame {
                    BodyFrame::Data(d) => BodyFrame::Data(wrap(d)),
                    BodyFrame::Trailers(t) => BodyFrame::Trailers(t),
                })
            }
            match &mut self.inner {
                TranscodeBodyInner::PassThrough(b) => Ok(map_frame(b.next_frame().map_err(crate::codec::CodecBodyError::Inner)?, TranscodeData::PassThrough)),
                TranscodeBodyInner::Coded(cb) => Ok(map_frame(cb.next_frame_fallible()?, TranscodeData::Transcoded)),
            }
        }
        fn is_done_inner(&self) -> bool {
            match &self.inner {
                TranscodeBodyInner::PassThrough(b) => b.is_end_stream(),
                TranscodeBodyInner::Coded(cb) => cb.is_done(),
            }
        }
        fn size_hint_inner(&self) -> SizeHint {
            match &self.inner {
                TranscodeBodyInner::PassThrough(b) => b.size_hint(),
                TranscodeBodyInner::Coded(cb) => {
                    if cb.is_done() {
                        SizeHint::with_exact(0)
                    } else {
                        SizeHint::default()
                    }
                }
            }
        }
        fn recycle_data_inner(&mut self, data: TranscodeData<B::Data>)
        where
            C: StreamCodec,
        {
            match (&mut self.inner, data) {
                (TranscodeBodyInner::PassThrough(b), TranscodeData::PassThrough(d)) => b.recycle_data(d),
                (TranscodeBodyInner::Coded(cb), TranscodeData::Transcoded(v)) => cb.recycle_data_vec(v),
                _ => {}
            }
        }
    }
    impl<B: Body> TranscodeBody<B, ContentTranscoder, 8192> {
        /// Builds a [`TranscodeBody`] from a negotiated [`TranscodePlan`] using default decompression limits.
        pub fn from_plan(inner: B, plan: &TranscodePlan, level: CompressionLevel) -> Result<Self, CE> {
            Self::from_plan_with_guard(inner, plan, level, DecompressionGuardConfig::new())
        }
        /// Builds a [`TranscodeBody`] from a negotiated [`TranscodePlan`] using per-algorithm [`TranscodeLevels`].
        pub fn from_plan_with_levels(inner: B, plan: &TranscodePlan, levels: TranscodeLevels) -> Result<Self, CE> {
            Self::from_plan_with_levels_and_guard(inner, plan, levels, DecompressionGuardConfig::new())
        }
        /// Builds a [`TranscodeBody`] from a negotiated [`TranscodePlan`] with per-algorithm [`TranscodeLevels`] and explicit [`DecompressionGuardConfig`].
        pub fn from_plan_with_levels_and_guard(inner: B, plan: &TranscodePlan, levels: TranscodeLevels, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            Self::from_plan_with_guard(inner, plan, levels.level_for(plan.target), guard)
        }
        /// Builds a [`TranscodeBody`] from a negotiated [`TranscodePlan`] with explicit [`DecompressionGuardConfig`].
        pub fn from_plan_with_guard(inner: B, plan: &TranscodePlan, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            if plan.is_pass_through() {
                return Ok(Self::pass_through(inner));
            }
            let transcoder = ContentTranscoder::from_plan_with_guard(plan, level, guard)?;
            Ok(Self::with_codec(inner, transcoder))
        }
    }
    impl<B: Body<Error: crate::codec::CodecBodyErrorMap>, C: StreamCodec, const OUT: usize> Body for TranscodeBody<B, C, OUT> {
        type Data = TranscodeData<B::Data>;
        type Trailers = B::Trailers;
        type Error = <B::Error as crate::codec::CodecBodyErrorMap>::Error;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.next_frame_fallible().map_err(crate::codec::CodecBody::<B, C, OUT>::map_body_err)
        }
        fn is_end_stream(&self) -> bool {
            self.is_done_inner()
        }
        fn size_hint(&self) -> SizeHint {
            self.size_hint_inner()
        }
        fn recycle_data(&mut self, data: Self::Data) {
            self.recycle_data_inner(data);
        }
    }
    /// Zero-cost wrapper around [`TranscodeBody`] that implements [`Body`] with [`crate::codec::CodecBodyError<B::Error>`] for any inner body error type `B::Error`.
    pub struct FallibleTranscodeBody<B: Body, C = ContentTranscoder, const OUT: usize = 8192>(TranscodeBody<B, C, OUT>);
    crate::codec::inflate::impl_fallible_body_wrapper!(FallibleTranscodeBody, TranscodeBody, TranscodeData<B::Data>, TranscodeBody::is_done_inner, TranscodeBody::size_hint_inner, TranscodeBody::recycle_data_inner);
}

#[cfg(feature = "alloc")]
pub use alloc_transcode::{ContentTranscoder, FallibleTranscodeBody, TranscodeBody, TranscodeData, TranscodeLevels};
