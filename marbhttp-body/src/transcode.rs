//! Streaming HTTP `Content-Encoding` negotiation (RFC 9110 §12.5.3) and single-pipeline transcoding.
//!
//! Negotiation types ([`AcceptEncoding`], [`TranscodePolicy`], [`TranscodePlan`], [`TranscodeAction`],
//! [`HeaderUpdates`], [`is_compressible_content_type`], [`negotiate_transcoding`]) are `no_std`-compatible
//! with zero heap allocation. Streaming transcoding ([`ContentTranscoder`], [`TranscodeData`],
//! [`TranscodeBody`]) is available under the `alloc` feature.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use marbhttp_header_secure::trim_ows;

#[cfg(feature = "alloc")]
use super::inflate::SpillBuf;
use super::{AllowedEncodings, CodecError as CE, ContentEncoding};
#[cfg(feature = "alloc")]
use super::{BoundedDecoder, CodecBody, CodecProgress, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, DecompressionGuardConfig, IdentityCodec, StreamCodec};
#[cfg(feature = "alloc")]
use crate::body::{Body, BodyFrame};
#[cfg(feature = "alloc")]
use crate::SizeHint;

/// Default server preference order for `Accept-Encoding` tie-breaking:
/// `zstd`, `br`, `gzip`, `deflate`, `identity`.
pub const DEFAULT_ENCODING_PREFERENCE: [ContentEncoding; 5] = [ContentEncoding::Zstd, ContentEncoding::Br, ContentEncoding::Gzip, ContentEncoding::Deflate, ContentEncoding::Identity];

/// Default minimum body size in bytes before compressing an `identity` origin response (`1024` bytes).
pub const DEFAULT_MIN_COMPRESS_BYTES: u64 = 1024;

#[inline(always)]
const fn enc_idx(enc: ContentEncoding) -> usize {
    match enc {
        ContentEncoding::Identity => 0,
        ContentEncoding::Gzip => 1,
        ContentEncoding::Deflate => 2,
        ContentEncoding::Zstd => 3,
        ContentEncoding::Br => 4,
    }
}

#[inline(always)]
const fn enc_bit(enc: ContentEncoding) -> u8 {
    1u8 << enc_idx(enc)
}

/// Parses an RFC 9110 §12.4.2 qvalue (`0`, `1`, `0.0..0.999`, `1.0..1.000`) into fixed-point thousandths (`0..=1000`).
fn parse_qvalue(raw: &[u8]) -> Result<u16, CE> {
    let s = trim_ows(raw);
    match s {
        b"0" | b"0." => Ok(0),
        b"1" | b"1." => Ok(1000),
        _ => {
            if s.len() < 3 || s.len() > 5 || s[1] != b'.' {
                return Err(CE::InvalidData);
            }
            let frac = &s[2..];
            if s[0] == b'1' {
                if frac.iter().all(|&b| b == b'0') {
                    return Ok(1000);
                }
                return Err(CE::InvalidData);
            }
            if s[0] != b'0' {
                return Err(CE::InvalidData);
            }
            let mut val = 0u16;
            let mut mult = 100u16;
            for &b in frac {
                if !b.is_ascii_digit() {
                    return Err(CE::InvalidData);
                }
                val += u16::from(b - b'0') * mult;
                mult /= 10;
            }
            Ok(val)
        }
    }
}

/// Parsed RFC 9110 §12.5.3 `Accept-Encoding` preference table with fixed-point q-values (`0..=1000`).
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AcceptEncoding {
    /// Explicit q-values indexed by [`enc_idx`] (`0..=1000`).
    q: [u16; 5],
    /// Bitmask of encodings explicitly mentioned in the header.
    explicit: u8,
    /// Optional `*` wildcard q-value (`0..=1000`).
    wildcard: Option<u16>,
}

impl Default for AcceptEncoding {
    #[inline(always)]
    fn default() -> Self {
        Self::identity_only()
    }
}

impl AcceptEncoding {
    /// Returns an `AcceptEncoding` accepting only `identity` (`q=1.0`).
    #[inline(always)]
    pub const fn identity_only() -> Self {
        Self { q: [1000, 0, 0, 0, 0], explicit: 0, wildcard: None }
    }

    /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value with zero heap allocations.
    pub fn parse(header: &[u8]) -> Result<Self, CE> {
        let mut out = Self { q: [0; 5], explicit: 0, wildcard: None };
        let trimmed = trim_ows(header);
        if trimmed.is_empty() {
            return Ok(Self::identity_only());
        }
        for item in trimmed.split(|&b| b == b',') {
            let item = trim_ows(item);
            if item.is_empty() {
                continue;
            }
            let (coding_raw, params_raw) = match item.iter().position(|&b| b == b';') {
                Some(idx) => (&item[..idx], Some(&item[idx + 1..])),
                None => (item, None),
            };
            let coding = trim_ows(coding_raw);
            if coding.is_empty() {
                return Err(CE::InvalidData);
            }
            let mut q = 1000u16;
            if let Some(params) = params_raw {
                let mut saw_q = false;
                for param in params.split(|&b| b == b';') {
                    let param = trim_ows(param);
                    if param.is_empty() {
                        continue;
                    }
                    let Some(eq) = param.iter().position(|&b| b == b'=') else {
                        return Err(CE::InvalidData);
                    };
                    let pname = trim_ows(&param[..eq]);
                    let pval = trim_ows(&param[eq + 1..]);
                    if pname.eq_ignore_ascii_case(b"q") {
                        if saw_q {
                            return Err(CE::InvalidData);
                        }
                        q = parse_qvalue(pval)?;
                        saw_q = true;
                    }
                }
            }
            if coding == b"*" {
                out.wildcard = Some(q);
            } else if let Ok(enc) = ContentEncoding::from_token(coding) {
                let idx = enc_idx(enc);
                let bit = enc_bit(enc);
                if (out.explicit & bit) == 0 || q > out.q[idx] {
                    out.q[idx] = q;
                }
                out.explicit |= bit;
            }
        }
        Ok(out)
    }

    /// Returns the effective q-value (`0..=1000`) for `enc`.
    ///
    /// Per RFC 9110 §12.5.3, `identity` defaults to `1000` unless explicitly excluded (`identity;q=0`)
    /// or rejected via `*;q=0`.
    #[inline(always)]
    pub const fn quality(self, enc: ContentEncoding) -> u16 {
        let bit = enc_bit(enc);
        if (self.explicit & bit) != 0 {
            return self.q[enc_idx(enc)];
        }
        if let Some(wq) = self.wildcard {
            return wq;
        }
        if matches!(enc, ContentEncoding::Identity) {
            1000
        } else {
            0
        }
    }

    /// Returns `true` if `enc` is acceptable (`quality(enc) > 0`).
    #[inline(always)]
    pub const fn accepts(self, enc: ContentEncoding) -> bool {
        self.quality(enc) > 0
    }

    /// Selects the highest-quality acceptable encoding allowed by `allowed`, breaking ties by order in `preference`.
    pub fn select(self, preference: &[ContentEncoding], allowed: AllowedEncodings) -> Option<ContentEncoding> {
        let mut best: Option<(ContentEncoding, u16)> = None;
        for &enc in preference {
            if !allowed.allows(enc) {
                continue;
            }
            let q = self.quality(enc);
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
/// Strips `;parameters` and OWS case-insensitively. Returns `false` for already-compressed formats
/// (`image/*` except `image/svg+xml`, `video/*`, `audio/*`, `font/woff`, `font/woff2`, `application/gzip`,
/// `application/zstd`, `application/zip`, `application/pdf`, `application/octet-stream`, etc.).
///
/// ```rust
/// use marbhttp_body::codec::is_compressible_content_type;
///
/// assert!(is_compressible_content_type(b"text/html; charset=utf-8"));
/// assert!(is_compressible_content_type(b"application/json"));
/// assert!(is_compressible_content_type(b"image/svg+xml"));
/// assert!(!is_compressible_content_type(b"image/png"));
/// assert!(!is_compressible_content_type(b"application/octet-stream"));
/// ```
pub fn is_compressible_content_type(content_type: &[u8]) -> bool {
    let media = match content_type.iter().position(|&b| b == b';') {
        Some(idx) => &content_type[..idx],
        None => content_type,
    };
    let media = trim_ows(media);
    if media.is_empty() {
        return true;
    }
    let Some(slash) = media.iter().position(|&b| b == b'/') else {
        return true;
    };
    let ty = trim_ows(&media[..slash]);
    let sub = trim_ows(&media[slash + 1..]);
    if ty.eq_ignore_ascii_case(b"text") {
        return true;
    }
    if ty.eq_ignore_ascii_case(b"image") {
        return sub.eq_ignore_ascii_case(b"svg+xml");
    }
    if ty.eq_ignore_ascii_case(b"video") || ty.eq_ignore_ascii_case(b"audio") {
        return false;
    }
    if ty.eq_ignore_ascii_case(b"font") {
        return !(sub.eq_ignore_ascii_case(b"woff") || sub.eq_ignore_ascii_case(b"woff2"));
    }
    if ty.eq_ignore_ascii_case(b"application") {
        if sub.eq_ignore_ascii_case(b"octet-stream")
            || sub.eq_ignore_ascii_case(b"pdf")
            || sub.eq_ignore_ascii_case(b"zip")
            || sub.eq_ignore_ascii_case(b"gzip")
            || sub.eq_ignore_ascii_case(b"x-gzip")
            || sub.eq_ignore_ascii_case(b"zstd")
            || sub.eq_ignore_ascii_case(b"br")
            || sub.eq_ignore_ascii_case(b"x-rar-compressed")
            || sub.eq_ignore_ascii_case(b"x-7z-compressed")
            || sub.eq_ignore_ascii_case(b"x-bzip2")
            || sub.eq_ignore_ascii_case(b"x-xz")
        {
            return false;
        }
        return true;
    }
    true
}

/// Policy controlling HTTP `Content-Encoding` negotiation and transcoding decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TranscodePolicy {
    /// Encodings permitted to emit toward the client.
    pub allowed_client: AllowedEncodings,
    /// Encodings permitted to accept from the origin.
    pub allowed_origin: AllowedEncodings,
    /// Minimum known body size in bytes before compressing an `identity` origin body (default: `1024`).
    pub min_compress_bytes: u64,
    /// When `true` (default), pass through an already-compressed origin body unchanged if the client accepts it.
    pub prefer_pass_through: bool,
    /// When `true` (default), skip compressing `identity` bodies whose `Content-Type` is incompressible.
    pub skip_incompressible_types: bool,
    /// Server preference order used to break q-value ties.
    pub preference: [ContentEncoding; 5],
}

impl Default for TranscodePolicy {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl TranscodePolicy {
    /// Creates a new [`TranscodePolicy`] with sensible proxy defaults.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            allowed_client: AllowedEncodings::all(),
            allowed_origin: AllowedEncodings::all(),
            min_compress_bytes: DEFAULT_MIN_COMPRESS_BYTES,
            prefer_pass_through: true,
            skip_incompressible_types: true,
            preference: DEFAULT_ENCODING_PREFERENCE,
        }
    }

    /// Sets the encodings permitted to emit toward the client.
    #[inline(always)]
    pub const fn with_allowed_client(mut self, allowed_client: AllowedEncodings) -> Self {
        self.allowed_client = allowed_client;
        self
    }

    /// Sets the encodings permitted to accept from the origin.
    #[inline(always)]
    pub const fn with_allowed_origin(mut self, allowed_origin: AllowedEncodings) -> Self {
        self.allowed_origin = allowed_origin;
        self
    }

    /// Sets the minimum known body size in bytes before compressing an `identity` origin body.
    #[inline(always)]
    pub const fn with_min_compress_bytes(mut self, min_compress_bytes: u64) -> Self {
        self.min_compress_bytes = min_compress_bytes;
        self
    }

    /// Configures whether already-compressed origin bodies accepted by the client are passed through zero-copy.
    #[inline(always)]
    pub const fn with_prefer_pass_through(mut self, prefer_pass_through: bool) -> Self {
        self.prefer_pass_through = prefer_pass_through;
        self
    }

    /// Configures whether incompressible `Content-Type` responses skip compression.
    #[inline(always)]
    pub const fn with_skip_incompressible_types(mut self, skip_incompressible_types: bool) -> Self {
        self.skip_incompressible_types = skip_incompressible_types;
        self
    }

    /// Sets the tie-breaking server preference order.
    #[inline(always)]
    pub const fn with_preference(mut self, preference: [ContentEncoding; 5]) -> Self {
        self.preference = preference;
        self
    }
}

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
    #[inline(always)]
    pub const fn is_pass_through(&self) -> bool {
        matches!(self.action, TranscodeAction::PassThrough(_))
    }
}

/// Negotiates a [`TranscodePlan`] from origin `Content-Encoding`, client `Accept-Encoding`,
/// optional `Content-Type` and `Content-Length`, and [`TranscodePolicy`].
///
/// ```rust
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
/// ```
pub fn negotiate_transcoding(origin: ContentEncoding, accept_encoding: Option<&[u8]>, content_type: Option<&[u8]>, content_length: Option<u64>, policy: &TranscodePolicy) -> Result<TranscodePlan, CE> {
    if !policy.allowed_origin.allows(origin) {
        return Err(CE::UnsupportedEncoding);
    }
    let accept = match accept_encoding {
        Some(hdr) => AcceptEncoding::parse(hdr)?,
        None => AcceptEncoding::identity_only(),
    };
    if origin == ContentEncoding::Identity {
        let too_small = content_length.is_some_and(|n| n < policy.min_compress_bytes);
        let incompressible = policy.skip_incompressible_types && content_type.is_some_and(|ct| !is_compressible_content_type(ct));
        if too_small || incompressible {
            if !policy.allowed_client.allows(ContentEncoding::Identity) || !accept.accepts(ContentEncoding::Identity) {
                return Err(CE::UnsupportedEncoding);
            }
            return Ok(TranscodePlan {
                origin,
                target: ContentEncoding::Identity,
                action: TranscodeAction::PassThrough(ContentEncoding::Identity),
                headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
            });
        }
        let target = accept.select(&policy.preference, policy.allowed_client).ok_or(CE::UnsupportedEncoding)?;
        if target == ContentEncoding::Identity {
            return Ok(TranscodePlan {
                origin,
                target,
                action: TranscodeAction::PassThrough(ContentEncoding::Identity),
                headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: false, weaken_etag: false },
            });
        }
        return Ok(TranscodePlan {
            origin,
            target,
            action: TranscodeAction::Encode(target),
            headers: HeaderUpdates { content_encoding: target.header_value(), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        });
    }

    // Origin is already compressed.
    if policy.prefer_pass_through && policy.allowed_client.allows(origin) && accept.accepts(origin) {
        return Ok(TranscodePlan {
            origin,
            target: origin,
            action: TranscodeAction::PassThrough(origin),
            headers: HeaderUpdates { content_encoding: origin.header_value(), add_vary_accept_encoding: true, remove_content_length: false, weaken_etag: false },
        });
    }
    let target = accept.select(&policy.preference, policy.allowed_client).ok_or(CE::UnsupportedEncoding)?;
    if target == origin {
        return Ok(TranscodePlan {
            origin,
            target,
            action: TranscodeAction::PassThrough(origin),
            headers: HeaderUpdates { content_encoding: origin.header_value(), add_vary_accept_encoding: true, remove_content_length: false, weaken_etag: false },
        });
    }
    if target == ContentEncoding::Identity {
        return Ok(TranscodePlan {
            origin,
            target,
            action: TranscodeAction::Decode(origin),
            headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        });
    }
    Ok(TranscodePlan {
        origin,
        target,
        action: TranscodeAction::Transcode { from: origin, to: target },
        headers: HeaderUpdates { content_encoding: target.header_value(), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    })
}

#[cfg(feature = "alloc")]
mod alloc_transcode {
    use super::*;

    #[derive(Clone, Debug)]
    enum TranscoderMode {
        PassThrough(IdentityCodec),
        Encode(ContentEncodingEncoder),
        Decode(BoundedDecoder<ContentEncodingDecoder>),
        Pipeline { dec: BoundedDecoder<ContentEncodingDecoder>, enc: ContentEncodingEncoder, mid: SpillBuf<8192>, dec_done: bool, err: Option<CE> },
    }

    /// Single-pipeline streaming `Content-Encoding` transcoder implementing [`StreamCodec`].
    ///
    /// Handles zero-copy pass-through, encode, decode, or bounded-memory decode-then-encode transcoding
    /// (with a single 8 KiB intermediate buffer and [`DecompressionGuardConfig`] bomb protection).
    #[derive(Clone, Debug)]
    pub struct ContentTranscoder {
        origin: ContentEncoding,
        target: ContentEncoding,
        mode: TranscoderMode,
    }

    impl ContentTranscoder {
        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] using default decompression limits.
        #[inline]
        pub fn from_plan(plan: &TranscodePlan, level: CompressionLevel) -> Result<Self, CE> {
            Self::from_plan_with_guard(plan, level, DecompressionGuardConfig::new())
        }

        /// Builds a [`ContentTranscoder`] from a negotiated [`TranscodePlan`] with explicit [`DecompressionGuardConfig`].
        pub fn from_plan_with_guard(plan: &TranscodePlan, level: CompressionLevel, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            let mode = match plan.action {
                TranscodeAction::PassThrough(_) => TranscoderMode::PassThrough(IdentityCodec::new()),
                TranscodeAction::Encode(to) => TranscoderMode::Encode(ContentEncodingEncoder::with_level(to, level)),
                TranscodeAction::Decode(from) => {
                    let dec = ContentEncodingDecoder::from_header(from.as_str().as_bytes())?;
                    TranscoderMode::Decode(BoundedDecoder::new(dec, guard))
                }
                TranscodeAction::Transcode { from, to } => {
                    let dec = ContentEncodingDecoder::from_header(from.as_str().as_bytes())?;
                    let enc = ContentEncodingEncoder::with_level(to, level);
                    TranscoderMode::Pipeline { dec: BoundedDecoder::new(dec, guard), enc, mid: SpillBuf::new(), dec_done: false, err: None }
                }
            };
            Ok(Self { origin: plan.origin, target: plan.target, mode })
        }

        /// Builds a [`ContentTranscoder`] directly from `from` and `to` encodings using default decompression limits.
        #[inline]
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
            let mode = if to == ContentEncoding::Identity {
                TranscoderMode::Decode(dec)
            } else {
                let enc = ContentEncodingEncoder::with_level(to, level);
                TranscoderMode::Pipeline { dec, enc, mid: SpillBuf::new(), dec_done: false, err: None }
            };
            Self { origin, target: to, mode }
        }

        /// Returns `true` if this transcoder operates in pass-through mode.
        #[inline(always)]
        pub const fn is_pass_through(&self) -> bool {
            matches!(self.mode, TranscoderMode::PassThrough(_))
        }

        /// Returns the origin [`ContentEncoding`].
        #[inline(always)]
        pub const fn origin(&self) -> ContentEncoding {
            self.origin
        }

        /// Returns the target [`ContentEncoding`].
        #[inline(always)]
        pub const fn target(&self) -> ContentEncoding {
            self.target
        }
    }

    impl StreamCodec for ContentTranscoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            match &mut self.mode {
                TranscoderMode::PassThrough(c) => c.process(input, output, is_eof),
                TranscoderMode::Encode(c) => c.process(input, output, is_eof),
                TranscoderMode::Decode(c) => c.process(input, output, is_eof),
                TranscoderMode::Pipeline { dec, enc, mid, dec_done, err } => {
                    if let Some(e) = *err {
                        return Err(e);
                    }
                    if enc.is_finished() {
                        if !input.is_empty() {
                            return Err(CE::AlreadyFinished);
                        }
                        return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
                    }
                    let (mut in_pos, mut out_pos) = (0usize, 0usize);
                    loop {
                        // 1. Drain any decoded bytes from `mid` into `enc` -> `output`.
                        if !mid.is_empty() || *dec_done {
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
                            if out_pos == output.len() || (!mid.is_empty() && ep.consumed == 0 && ep.produced == 0) {
                                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                            }
                            if *dec_done {
                                if ep.consumed == 0 && ep.produced == 0 {
                                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                                }
                                continue;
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
            }
        }

        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            match &mut self.mode {
                TranscoderMode::PassThrough(c) => c.sync_flush(output),
                TranscoderMode::Encode(c) => c.sync_flush(output),
                TranscoderMode::Decode(c) => c.sync_flush(output),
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
            }
        }

        #[inline]
        fn is_finished(&self) -> bool {
            match &self.mode {
                TranscoderMode::PassThrough(c) => c.is_finished(),
                TranscoderMode::Encode(c) => c.is_finished(),
                TranscoderMode::Decode(c) => c.is_finished(),
                TranscoderMode::Pipeline { enc, .. } => enc.is_finished(),
            }
        }

        fn reset(&mut self) {
            match &mut self.mode {
                TranscoderMode::PassThrough(c) => c.reset(),
                TranscoderMode::Encode(c) => c.reset(),
                TranscoderMode::Decode(c) => c.reset(),
                TranscoderMode::Pipeline { dec, enc, mid, dec_done, err } => {
                    dec.reset();
                    enc.reset();
                    mid.pos = 0;
                    mid.filled = 0;
                    *dec_done = false;
                    *err = None;
                }
            }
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
        #[inline(always)]
        fn as_ref(&self) -> &[u8] {
            match self {
                Self::PassThrough(d) => d.as_ref(),
                Self::Transcoded(v) => v.as_slice(),
            }
        }
    }

    impl<D: AsRef<[u8]>> core::ops::Deref for TranscodeData<D> {
        type Target = [u8];

        #[inline(always)]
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

    impl<B, C, const OUT: usize> core::fmt::Debug for TranscodeBody<B, C, OUT>
    where
        B: Body + core::fmt::Debug,
        B::Data: core::fmt::Debug,
        B::Trailers: core::fmt::Debug,
        C: core::fmt::Debug,
    {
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
        #[inline(always)]
        pub const fn pass_through(inner: B) -> Self {
            Self { inner: TranscodeBodyInner::PassThrough(inner) }
        }

        /// Wraps `inner` with an explicit streaming codec `codec`.
        #[inline]
        pub fn with_codec(inner: B, codec: C) -> Self {
            Self { inner: TranscodeBodyInner::Coded(CodecBody::new(inner, codec)) }
        }

        /// Returns `true` if this body adapter is forwarding frames zero-copy.
        #[inline(always)]
        pub const fn is_pass_through(&self) -> bool {
            matches!(self.inner, TranscodeBodyInner::PassThrough(_))
        }

        /// Wraps this [`TranscodeBody`] in [`FallibleTranscodeBody`] so any fallible inner body error
        /// `B::Error` is preserved as [`crate::codec::CodecBodyError<B::Error>`] without requiring a
        /// [`crate::codec::CodecBodyErrorMap`] impl.
        #[inline(always)]
        pub const fn into_fallible(self) -> FallibleTranscodeBody<B, C, OUT> {
            FallibleTranscodeBody(self)
        }

        /// Pulls the next frame, preserving any fallible inner body error as [`crate::codec::CodecBodyError<B::Error>`].
        pub fn next_frame_fallible(&mut self) -> TranscodeFrameRes<B>
        where
            B::Data: AsRef<[u8]>,
            C: StreamCodec,
        {
            match &mut self.inner {
                TranscodeBodyInner::PassThrough(b) => match b.next_frame().map_err(crate::codec::CodecBodyError::Inner)? {
                    Some(BodyFrame::Data(d)) => Ok(Some(BodyFrame::Data(TranscodeData::PassThrough(d)))),
                    Some(BodyFrame::Trailers(t)) => Ok(Some(BodyFrame::Trailers(t))),
                    None => Ok(None),
                },
                TranscodeBodyInner::Coded(cb) => match cb.next_frame_fallible()? {
                    Some(BodyFrame::Data(v)) => Ok(Some(BodyFrame::Data(TranscodeData::Transcoded(v)))),
                    Some(BodyFrame::Trailers(t)) => Ok(Some(BodyFrame::Trailers(t))),
                    None => Ok(None),
                },
            }
        }
    }

    impl<B: Body> TranscodeBody<B, ContentTranscoder, 8192> {
        /// Builds a [`TranscodeBody`] from a negotiated [`TranscodePlan`] using default decompression limits.
        #[inline]
        pub fn from_plan(inner: B, plan: &TranscodePlan, level: CompressionLevel) -> Result<Self, CE> {
            Self::from_plan_with_guard(inner, plan, level, DecompressionGuardConfig::new())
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

    impl<B, C, const OUT: usize> Body for TranscodeBody<B, C, OUT>
    where
        B: Body,
        B::Data: AsRef<[u8]>,
        B::Error: crate::codec::CodecBodyErrorMap,
        C: StreamCodec,
    {
        type Data = TranscodeData<B::Data>;
        type Trailers = B::Trailers;
        type Error = <B::Error as crate::codec::CodecBodyErrorMap>::Error;

        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.next_frame_fallible().map_err(|err| match err {
                crate::codec::CodecBodyError::Inner(e) => <B::Error as crate::codec::CodecBodyErrorMap>::from_inner(e),
                crate::codec::CodecBodyError::Codec(e) => <B::Error as crate::codec::CodecBodyErrorMap>::from_codec(e),
            })
        }

        #[inline(always)]
        fn is_end_stream(&self) -> bool {
            match &self.inner {
                TranscodeBodyInner::PassThrough(b) => b.is_end_stream(),
                TranscodeBodyInner::Coded(cb) => cb.is_end_stream(),
            }
        }

        #[inline(always)]
        fn size_hint(&self) -> SizeHint {
            match &self.inner {
                TranscodeBodyInner::PassThrough(b) => b.size_hint(),
                TranscodeBodyInner::Coded(cb) => cb.size_hint(),
            }
        }
    }

    /// Zero-cost wrapper around [`TranscodeBody`] that implements [`Body`] with
    /// [`crate::codec::CodecBodyError<B::Error>`] for any inner body error type `B::Error`.
    pub struct FallibleTranscodeBody<B: Body, C = ContentTranscoder, const OUT: usize = 8192>(TranscodeBody<B, C, OUT>);

    impl<B, C, const OUT: usize> core::fmt::Debug for FallibleTranscodeBody<B, C, OUT>
    where
        B: Body + core::fmt::Debug,
        B::Data: core::fmt::Debug,
        B::Trailers: core::fmt::Debug,
        C: core::fmt::Debug,
    {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_tuple("FallibleTranscodeBody").field(&self.0).finish()
        }
    }

    impl<B: Body, C, const OUT: usize> FallibleTranscodeBody<B, C, OUT> {
        /// Returns a shared reference to the underlying [`TranscodeBody`].
        #[inline(always)]
        pub const fn get_ref(&self) -> &TranscodeBody<B, C, OUT> {
            &self.0
        }

        /// Returns a mutable reference to the underlying [`TranscodeBody`].
        #[inline(always)]
        pub const fn get_mut(&mut self) -> &mut TranscodeBody<B, C, OUT> {
            &mut self.0
        }

        /// Unwraps and returns the underlying [`TranscodeBody`].
        #[inline]
        pub fn into_inner(self) -> TranscodeBody<B, C, OUT> {
            self.0
        }
    }

    impl<B, C, const OUT: usize> Body for FallibleTranscodeBody<B, C, OUT>
    where
        B: Body,
        B::Data: AsRef<[u8]>,
        C: StreamCodec,
    {
        type Data = TranscodeData<B::Data>;
        type Trailers = B::Trailers;
        type Error = crate::codec::CodecBodyError<B::Error>;

        #[inline]
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.0.next_frame_fallible()
        }

        #[inline(always)]
        fn is_end_stream(&self) -> bool {
            match &self.0.inner {
                TranscodeBodyInner::PassThrough(b) => b.is_end_stream(),
                TranscodeBodyInner::Coded(cb) => cb.is_done(),
            }
        }

        #[inline(always)]
        fn size_hint(&self) -> SizeHint {
            match &self.0.inner {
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
    }
}

#[cfg(feature = "alloc")]
pub use alloc_transcode::{ContentTranscoder, FallibleTranscodeBody, TranscodeBody, TranscodeData};
