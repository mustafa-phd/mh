//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder and encoder
//! sharing chunk syntax with `marbhttp-body` via [`BodyPolicy`] and adding RFC 9110 §6.5.1 trailer validation,
//! underscore policy, and CWE-444 raw-header framing enforcement.
//!
//! ```
//! use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyError, SecureTrailerIter, Trailer, decode_secure_chunked_in_place, validate_trailers};
//! let cfg = SecureBodyConfig::new().with_max_body(1024);
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let dec = decode_secure_chunked_in_place(&mut buf, &cfg).unwrap();
//! assert_eq!((dec.body(&buf), validate_trailers(dec.trailers(&buf), &cfg)), (b"hello".as_slice(), Ok(())));
//! assert_eq!(SecureTrailerIter::new(dec.trailers(&buf), cfg).next(), Some(Ok(Trailer { name: b"X-Digest", value: b"sha256" })));
//! assert_eq!(validate_trailers(b"Content-Length: 5\r\n", &cfg), Err(SecureBodyError::TrailerFramingHeader));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#[cfg(feature = "alloc")]
extern crate alloc;

pub mod digest;
pub mod form;
pub mod multipart;
pub mod sse;
pub mod timeout;
#[cfg(feature = "std")]
pub use crate::digest::VerifyDigestReader;
pub use crate::digest::{constant_time_eq, DigestVerifier, DigestVerifyError, VerifyDigestBody, VerifyDigestBodyError};
#[cfg(feature = "alloc")]
pub use crate::form::collect_form_bounded;
#[cfg(feature = "std")]
pub use crate::form::{FormReadError, FormWriteError, SecureFormReader, SecureFormWriter};
pub use crate::form::{FormStreamDecoder, FormStreamEncoder, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
#[cfg(feature = "alloc")]
pub use crate::multipart::{
    collect_multipart_bounded_with_rules, BodyMultipartError, MultipartBody, MultipartBodyBuilder, MultipartBodyError, MultipartConstraints, SecureBodyMultipart, SecureBodyMultipartField, SecureMultipartBodyBuilder,
};
pub use crate::multipart::{ContentRange, MultipartRuleMatcher, MultipartRuleSession, MultipartStreamEncoder, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncodePolicy, SecureMultipartEncoder};
#[cfg(feature = "std")]
pub use crate::multipart::{MultipartReadError, MultipartWriteError, RandomBoundaryEncoder, SecureMultipartField, SecureMultipartPartWriter, SecureMultipartReader, SecureMultipartWriter};
#[cfg(feature = "alloc")]
pub use crate::sse::{BodySse, BodySseError, SecureBodySse, SecureSseBody, SecureSseEventDecoder, SseBody, SseBodyItem, SseStreamDecoder};
pub use crate::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseStreamEncoder};
#[cfg(feature = "std")]
pub use crate::sse::{SecureSseReader, SecureSseWriter, SseReadError, SseWriteError};
pub use crate::timeout::{BodyClock, BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard, SecureTimeoutConfig, TimeoutBody, TimeoutBodyError};
#[cfg(feature = "std")]
pub use crate::timeout::{StdMonotonicClock, TimeoutReader};
pub use marbhttp_body::{
    body, chunk_encoded_len, codec, encode_chunk, encode_chunk_end, frame_chunk_vectored, frame_final_chunk_vectored, ndjson, outbound_request_framing, outbound_response_framing, AllowedEncodings, Body, BodyDataIter,
    BodyDigestHasher, BodyFrame, BodyFrames, BodyPolicy, ByteSink, Chain, ClEncoder, ComputedDigests, DecodedChunked, DigestAlgorithm, DigestAlgorithms, DigestHeaderKind, DrainStep, Either, Empty, EncodeError, Framing,
    Full, Fuse, InPlaceDecoded, InPlaceStep, InspectErr, InspectFrame, IntoHeaderPair, IterBody, LengthLimitError, Limited, LimitedError, MapErr, MapFrame, MergeTrailers, RangeBody, RangeChunk, RequestMethod,
    ResumableTrailerEncoder, Sha256, Sha512, SinkOverflow, SizeHint, SliceSink, Step, Trailer, VectoredChunk, VectoredTrailer, WithDeferredTrailers, WithTrailers, DEFAULT_MAX_GZIP_HEADER_BYTES,
};
#[cfg(feature = "alloc")]
pub use marbhttp_body::{collect_body_bounded, BoundedVecSink, BoxBody, Collect, CollectedBody, DigestBody, IntoCollectedTrailers, LocalBoxBody, ReplayBody, SyncBoxBody};
use marbhttp_body::{
    decide_framing, decide_response_framing, decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailer_cb_policy, decode_chunked_with_trailers_policy, find_colon_swar,
    scan_standalone_trailers_fast, scan_trailer_line_checked, scan_trailer_line_fast, scan_val_ctl_or_eol, validate_token_name, wrap_response_framing_ka, BodyError as BE, FramingAccum,
};
#[cfg(feature = "std")]
pub use marbhttp_body::{BodyReader, BodyStreamReader, BodyWriter, Channel, DigestReader, DigestWriter, ReadBody, Sender};
pub use marbhttp_header_secure::KnownHeader;
use marbhttp_header_secure::{
    bail_if, classify_known_header, host_valid, impl_default, is_forbidden_trailer_name as is_forbidden_trailer_fast, matches_obfuscated_header as matches_obfuscated, trim_ows, value_control_free, SecureOutcome as SO,
    SecureResponseOutcome as SRO, OBF_CONN, OBF_FRAMING, OBF_TRAILER,
};

use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};
type R<T> = Result<T, SE>;
macro_rules! delegate_inner_builders { ($($fn:ident($ty:ty) : $doc:literal;)*) => { $(#[doc = $doc] #[inline(always)] pub const fn $fn(mut self, v: $ty) -> Self { (self.inner = self.inner.$fn(v), self).1 })* }; }
pub(crate) use delegate_inner_builders;
macro_rules! impl_newtype_deref {
    ($ty:ty => $target:ty) => {
        impl core::ops::Deref for $ty {
            type Target = $target;
            #[inline(always)]
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        impl core::ops::DerefMut for $ty {
            #[inline(always)]
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }
    };
}
pub(crate) use impl_newtype_deref;
marbhttp_body::define_body_error!(#[doc = "Errors returned by secure HTTP body decoders and trailer validators."] SecureBodyError { Incomplete => "incomplete HTTP body", BodyTooLarge => "body exceeds configured maximum size", MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow", MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator", MalformedTrailer => "malformed trailer", TrailerFramingHeader => "forbidden framing header in trailer", TrailerUnderscore => "underscore not allowed in trailer name", TrailerMalformedName => "malformed trailer header name", TrailerMalformedValue => "malformed trailer header value", TrailerNotAllowed => "trailer header not permitted by allowlist", FramingConflict => "conflicting HTTP body framing headers", MalformedContentLength => "malformed Content-Length header", OverheadTooLarge => "chunked framing overhead exceeds limit", ExpectationFailed => "unsupported HTTP Expect header (417 Expectation Failed)" });
marbhttp_body::define_config_builders!(#[doc = "Secure-by-default body decoding limits."] SecureBodyConfig {
    max_body: u64 = 16 * 1024 * 1024 => with_max_body : "Maximum decoded body size in bytes (default: 16 MiB).",
    max_extension: usize = 1024 => with_max_extension : "Maximum chunk-extension byte length per chunk (default: 1024).",
    max_total_ext_bytes: usize = 16 * 1024 => with_max_total_ext_bytes : "Maximum cumulative chunk-extension bytes across an entire chunked body (default: 16 KiB).",
    strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
    strict_no_underscores: bool = true => with_strict_no_underscores : "Reject underscores `_` in trailer and raw header names (default: `true`).",
    max_trailers: usize = 64 => with_max_trailers : "Maximum number of trailer header lines (default: 64).",
    max_trailer_line: usize = 8192 => with_max_trailer_line : "Maximum byte length of a single trailer line excluding line terminator (default: 8192).",
    max_total_trailer_bytes: usize = 16 * 1024 => with_max_total_trailer_bytes : "Maximum cumulative byte length of all trailer lines across a chunked body (default: 16 KiB).",
    max_trailer_name: usize = 256 => with_max_trailer_name : "Maximum byte length of a single trailer or raw header name (default: 256).",
    allow_te_list: bool = false => with_allow_te_list : "Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).",
});
impl From<BE> for SecureBodyError {
    #[inline(always)]
    fn from(e: BE) -> Self {
        match e {
            BE::Incomplete => Self::Incomplete,
            BE::MalformedChunkSize => Self::MalformedChunkSize,
            BE::ChunkSizeOverflow => Self::ChunkSizeOverflow,
            BE::MalformedChunkExtension => Self::MalformedChunkExtension,
            BE::MissingChunkTerminator => Self::MissingChunkTerminator,
            BE::MalformedTrailer => Self::MalformedTrailer,
            BE::BodyTooLarge => Self::BodyTooLarge,
            BE::MalformedContentLength => Self::MalformedContentLength,
            BE::OverheadTooLarge => Self::OverheadTooLarge,
            BE::ExpectationFailed => Self::ExpectationFailed,
            _ => Self::FramingConflict,
        }
    }
}
#[doc = "Body framing decided from a validated secure head outcome (alias for [`Framing`])."]
pub type SecureFraming = Framing;
#[doc = "Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation."]
pub type SecureTrailerIter<'a> = marbhttp_body::TrailerIter<'a, SecureBodyConfig>;
#[doc = "Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants."]
pub type SecureChunkedDecoder = marbhttp_body::ChunkedDecoder<SecureBodyConfig>;
#[doc = "Stateful, zero-allocation, safe in-place secure chunked decoder."]
pub type SecureInPlaceChunkedDecoder = marbhttp_body::InPlaceChunkedDecoder<SecureBodyConfig>;
#[doc = "Zero-copy streaming / pull secure Content-Length decoder."]
pub type SecureClDecoder = marbhttp_body::ClDecoder<SecureBodyConfig>;
#[doc = "Zero-copy streaming decoder for close-delimited secure HTTP response bodies."]
pub type SecureCloseDelimitedDecoder = marbhttp_body::CloseDelimitedDecoder<SecureBodyConfig>;
#[doc = "Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`]."]
pub type SecureBodyDecoder = marbhttp_body::BodyDecoder<SecureBodyConfig>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Read` adapter backed by [`SecureBodyDecoder`]."]
pub type SecureBodyReader<R, const BUF: usize = 4096> = marbhttp_body::BodyReader<R, SecureBodyConfig, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` adapter backed by [`SecureBodyEncoder`]."]
pub type SecureBodyWriter<W, P = SC> = marbhttp_body::BodyWriter<W, P>;
#[doc = "Compact chunked encoder enforcing [`SecureAllowlistEncodePolicy`] (`<= 96` bytes on 64-bit)."]
pub type CompactSecureChunkedEncoder<'a> = marbhttp_body::ChunkedEncoder<SecureAllowlistEncodePolicy<'a>>;
#[doc = "Compact unified body encoder enforcing [`SecureAllowlistEncodePolicy`] (`<= 96` bytes on 64-bit)."]
pub type CompactSecureBodyEncoder<'a> = marbhttp_body::BodyEncoder<SecureAllowlistEncodePolicy<'a>>;
#[cfg(feature = "std")]
#[doc = "Compact `std::io::Write` adapter backed by [`CompactSecureBodyEncoder`]."]
pub type CompactSecureBodyWriter<'a, W> = marbhttp_body::BodyWriter<W, SecureAllowlistEncodePolicy<'a>>;
#[cold]
#[inline(never)]
fn parse_and_validate_connection(val: &[u8], acc: &mut FramingAccum) -> R<()> {
    for tok in val.split(|&b| b == b',').map(trim_ows) {
        bail_if!(
            matches!(classify_known_header(tok), Some(KnownHeader::Host | KnownHeader::ContentLength | KnownHeader::TransferEncoding)) || (tok.contains(&b'_') && matches_obfuscated(tok, OBF_CONN)),
            SE::FramingConflict
        );
        acc.push_connection_token(tok);
    }
    Ok(())
}
#[inline]
fn framing_ka_expect_from_secure_pairs<'a>(headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, response_status: Option<u16>, require_host: bool, default: SF, max_cl: u64, cfg: &SC) -> R<(SF, bool, bool)> {
    let (mut acc, mut host_seen) = (FramingAccum::new(response_status.is_some(), cfg.allow_te_list, max_cl), false);
    for h in headers {
        let (name, val) = h.into_header_pair();
        bail_if!(name.len() > cfg.max_trailer_name || val.len() > cfg.max_trailer_line || !value_control_free(val), SE::FramingConflict);
        match classify_known_header(name) {
            Some(KnownHeader::Host) => {
                bail_if!(response_status.is_none() && (host_seen || !host_valid(trim_ows(val))), SE::FramingConflict);
                host_seen = true;
            }
            Some(KnownHeader::Expect) if response_status.is_none() => acc.push_expect_value(val),
            Some(KnownHeader::Connection) => {
                let tv = trim_ows(val);
                if tv.eq_ignore_ascii_case(b"keep-alive") || tv.eq_ignore_ascii_case(b"close") {
                    acc.push_connection_token(tv);
                } else {
                    parse_and_validate_connection(val, &mut acc)?;
                }
            }
            Some(kh @ (KnownHeader::ContentLength | KnownHeader::TransferEncoding)) => acc.push_known_framing(kh, val, version)?,
            Some(_) => {}
            None => {
                if validate_token_name(name).ok_or(SE::FramingConflict)? {
                    bail_if!(cfg.strict_no_underscores || matches_obfuscated(name, OBF_FRAMING), SE::FramingConflict);
                }
            }
        }
    }
    bail_if!(require_host && version == 1 && !host_seen, SE::FramingConflict);
    Ok(acc.finish_with_keep_alive_and_expect(version, response_status, default)?)
}
#[inline(always)]
fn is_forbidden_classified(name: &[u8], known: Option<KnownHeader>) -> bool {
    match known {
        Some(kh) => kh.is_forbidden_trailer(),
        None => is_forbidden_trailer_fast(name),
    }
}
#[inline(always)]
fn is_forbidden_trailer_obf(name: &[u8], has_us: bool) -> bool {
    is_forbidden_trailer_fast(name) || (has_us && matches_obfuscated(name, OBF_TRAILER))
}
#[inline(always)]
fn is_forbidden_trailer_obf_classified(name: &[u8], known: Option<KnownHeader>, has_us: bool) -> bool {
    is_forbidden_classified(name, known) || (has_us && matches_obfuscated(name, OBF_TRAILER))
}
#[inline(always)]
fn check_trailer_name_with_allowlist(name: &[u8], allow: &TrailerAllowlist<'_>) -> R<()> {
    if !allow.has_known() {
        if is_forbidden_trailer_fast(name) {
            return Err(SE::TrailerFramingHeader);
        }
        if !allow.contains_custom(name) {
            return Err(SE::TrailerNotAllowed);
        }
        return Ok(());
    }
    let known = classify_known_header(name);
    if is_forbidden_classified(name, known) {
        return Err(SE::TrailerFramingHeader);
    }
    if !allow.contains_classified(name, known) {
        return Err(SE::TrailerNotAllowed);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_token_and_us(name: &[u8]) -> (bool, bool) {
    match validate_token_name(name) {
        Some(has_us) => (true, has_us),
        None => (false, marbhttp_header_secure::_swar::find_byte_swar(name, b'_').is_some()),
    }
}
#[inline(always)]
fn validate_secure_trailer_fields(name: &[u8], val_ok: bool, c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<()> {
    bail_if!(name.len() > c.max_trailer_name, SE::TrailerMalformedName);
    let (valid, has_us) = validate_token_and_us(name);
    let need_known = allow.is_some_and(TrailerAllowlist::has_known);
    let known = if need_known && !has_us && valid { classify_known_header(name) } else { None };
    bail_if!(if need_known { is_forbidden_trailer_obf_classified(name, known, has_us) } else { is_forbidden_trailer_obf(name, has_us) }, SE::TrailerFramingHeader);
    bail_if!(has_us && c.strict_no_underscores, SE::TrailerUnderscore);
    bail_if!(!valid, SE::TrailerMalformedName);
    bail_if!(!val_ok, SE::TrailerMalformedValue);
    if let Some(a) = allow {
        let allowed = if need_known { a.contains_classified(name, known) } else { a.contains_custom(name) };
        bail_if!(!allowed, SE::TrailerNotAllowed);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_secure_trailer_with_eol(b: &[u8], p: usize, eol: usize, nc: usize, c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<usize> {
    bail_if!(nc > c.max_trailers || eol - p > c.max_trailer_line, SE::MalformedTrailer);
    let s = &b[p..eol];
    let col = find_colon_swar(s);
    bail_if!(col == 0 || col >= s.len(), SE::MalformedTrailer);
    validate_secure_trailer_fields(&s[..col], scan_val_ctl_or_eol(&s[col + 1..]).is_ok(), c, allow)?;
    Ok(col)
}
#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<(usize, usize, usize)> {
    let Some((colon, eol, after, val_ok)) = scan_trailer_line_checked::<true>(s, 0, c.strict_crlf, c.max_trailer_line)? else { return Err(SE::Incomplete) };
    validate_secure_trailer_fields(&s[..colon], val_ok, c, allow)?;
    Ok((after, colon, eol))
}
#[inline(always)]
fn scan_trl_line(s: &[u8], count: usize, c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<(usize, usize, usize)> {
    bail_if!(count > c.max_trailers, SE::MalformedTrailer);
    let Some((col, eol, after)) = scan_trailer_line_fast::<true>(s, c.max_trailer_line, c.max_trailer_name, c.strict_crlf) else {
        return scan_and_validate_trailer_line_slow(s, c, allow);
    };
    let name = &s[..col];
    match allow {
        Some(a) => check_trailer_name_with_allowlist(name, a)?,
        None => bail_if!(is_forbidden_trailer_fast(name), SE::TrailerFramingHeader),
    }
    Ok((after, col, eol))
}
#[inline(always)]
fn scan_trl_opt(b: &[u8], p: usize, nc: usize, c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<Option<(usize, usize, usize)>> {
    match scan_trl_line(&b[p..], nc, c, allow) {
        Ok((n, col, eol)) => Ok(Some((col, p + eol, p + n))),
        Err(SE::Incomplete) => Ok(None),
        Err(e) => Err(e),
    }
}
#[inline(always)]
fn secure_trailer_name_fast_no_allow(name: &[u8]) -> bool {
    !is_forbidden_trailer_fast(name)
}
#[inline(always)]
fn secure_trailer_name_fast_with_allow(name: &[u8], allow: &TrailerAllowlist<'_>) -> bool {
    check_trailer_name_with_allowlist(name, allow).is_ok()
}
#[cold]
#[inline(never)]
fn validate_trailers_slow(mut rem: &[u8], cnt: usize, mut total: usize, c: &SC, allow: Option<&TrailerAllowlist<'_>>) -> R<()> {
    let mut first = true;
    for _ in cnt..c.max_trailers {
        if rem.is_empty() {
            return Ok(());
        }
        let res = if first {
            first = false;
            scan_and_validate_trailer_line_slow(rem, c, allow)
        } else {
            scan_trl_line(rem, 0, c, allow)
        };
        let n = res.map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
        total = total.saturating_add(n);
        bail_if!(total > c.max_total_trailer_bytes, SE::MalformedTrailer);
        rem = &rem[n..];
    }
    rem.is_empty().then_some(()).ok_or(SE::MalformedTrailer)
}
#[inline(always)]
fn validate_trailers_with(rem: &[u8], c: &SC, allow: Option<&TrailerAllowlist<'_>>, check_name: impl FnMut(&[u8]) -> bool) -> R<()> {
    bail_if!(rem.len() > c.max_total_trailer_bytes, SE::MalformedTrailer);
    let (pos, cnt) = scan_standalone_trailers_fast::<false, true, _, _>(rem, c.strict_crlf, (c.max_trailers, c.max_trailer_line, c.max_trailer_name, c.max_total_trailer_bytes), check_name, |_| {});
    if pos == rem.len() {
        Ok(())
    } else {
        validate_trailers_slow(&rem[pos..], cnt, pos, c, allow)
    }
}
#[doc = "Validates a raw trailer block against all [`SecureBodyConfig`] rules."]
#[inline]
pub fn validate_trailers(rem: &[u8], c: &SC) -> R<()> {
    validate_trailers_with(rem, c, None, secure_trailer_name_fast_no_allow)
}
#[doc = "Validates a raw trailer block against [`SecureBodyConfig`] and an inbound [`TrailerAllowlist`]."]
#[inline]
pub fn validate_trailers_with_allowlist(rem: &[u8], c: &SC, allowlist: &TrailerAllowlist<'_>) -> R<()> {
    if !allowlist.has_known() {
        validate_trailers_with(rem, c, Some(allowlist), |n| !is_forbidden_trailer_fast(n) && allowlist.contains_custom(n))
    } else {
        validate_trailers_with(rem, c, Some(allowlist), |n| secure_trailer_name_fast_with_allow(n, allowlist))
    }
}
#[doc = "Maximum number of non-[`KnownHeader`] custom trailer names stored in a [`TrailerAllowlist`] (`16`)."]
pub const MAX_CUSTOM_ALLOWLIST: usize = 16;
const ALLOWLIST_INLINE_MAX: usize = 4;
const ALLOWLIST_OVERFLOW: u8 = u8::MAX;
const ALLOWLIST_SLOTS: usize = 24;
const ALLOWLIST_EMPTY_SLOT: u8 = 0;
const _: () = assert!(KnownHeader::COUNT <= 128);
#[inline(always)]
const fn known_has(mask: [u64; 2], idx: usize) -> bool {
    (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
}
#[inline(always)]
const fn known_set(mask: &mut [u64; 2], idx: usize) {
    mask[idx >> 6] |= 1u64 << (idx & 63);
}
const DEFAULT_ALLOWLIST_SEED: u64 = 0x243f_6a88_85a3_08d3;
#[inline]
fn next_allowlist_seed() -> u64 {
    #[cfg(feature = "std")]
    {
        use core::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(DEFAULT_ALLOWLIST_SEED);
        h.finish()
    }
    #[cfg(not(feature = "std"))]
    {
        DEFAULT_ALLOWLIST_SEED
    }
}
#[inline(always)]
const fn fold_allowlist_seed(seed: u64) -> u32 {
    (seed ^ (seed >> 32)) as u32
}
#[inline(always)]
fn hash_header_ci(name: &[u8], seed: u32) -> u32 {
    let wide = DEFAULT_ALLOWLIST_SEED ^ u64::from(seed) ^ (u64::from(seed.rotate_left(13)) << 32);
    let mixed = marbhttp_header_secure::_swar::hash_bytes_wy::<true>(name, wide);
    (mixed ^ (mixed >> 32)) as u32
}
#[inline(always)]
const fn next_allowlist_slot(slot: usize) -> usize {
    let next = slot + 1;
    if next == ALLOWLIST_SLOTS {
        0
    } else {
        next
    }
}
#[inline(always)]
fn allowlist_slot_and_tag(h: u32) -> (usize, u8) {
    let slot = ((u64::from(h) * (ALLOWLIST_SLOTS as u64)) >> 32) as usize;
    let tag = ((h >> 24) as u8) & 0x0F;
    (slot, (if tag == 0 { 1 } else { tag }) << 4)
}
#[doc = "Compiled O(1) trailer allowlist using a 128-bit [`KnownHeader`] bitmask plus up to [`MAX_CUSTOM_ALLOWLIST`] (16) custom names indexed by a seeded 24-slot tagged open-addressed hash table."]
#[derive(Clone, Copy, Debug)]
pub struct TrailerAllowlist<'a> {
    known_mask: [u64; 2],
    seed: u32,
    custom_len_mask: u16,
    custom_len: u8,
    slots: [u8; ALLOWLIST_SLOTS],
    custom: [&'a [u8]; MAX_CUSTOM_ALLOWLIST],
}
const _: () = assert!(core::mem::size_of::<TrailerAllowlist<'_>>() <= 304);
const _: () = assert!(core::mem::align_of::<TrailerAllowlist<'_>>() == core::mem::align_of::<u64>());
impl PartialEq for TrailerAllowlist<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        if self.is_overflowed() || other.is_overflowed() {
            return self.is_overflowed() && other.is_overflowed();
        }
        if self.known_mask != other.known_mask || self.custom_len != other.custom_len || self.custom_len_mask != other.custom_len_mask {
            return false;
        }
        self.custom[..self.custom_len as usize].iter().all(|&c| other.contains_custom(c))
    }
}
impl Eq for TrailerAllowlist<'_> {}
impl core::hash::Hash for TrailerAllowlist<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        if self.is_overflowed() {
            state.write_u8(ALLOWLIST_OVERFLOW);
            return;
        }
        state.write_u8(0);
        self.known_mask.hash(state);
        self.custom_len.hash(state);
        self.custom_len_mask.hash(state);
        let (mut xor, mut sum) = (0u64, 0u64);
        for &c in &self.custom[..self.custom_len as usize] {
            let h = marbhttp_header_secure::_swar::hash_bytes_wy::<true>(c, DEFAULT_ALLOWLIST_SEED);
            xor ^= h;
            sum = sum.wrapping_add(h);
        }
        state.write_u64(xor);
        state.write_u64(sum);
    }
}
impl<'a> TrailerAllowlist<'a> {
    #[doc = "Creates an empty allowlist rejecting all trailer names until entries are added."]
    #[inline(always)]
    pub const fn empty() -> Self {
        Self::empty_with_seed(DEFAULT_ALLOWLIST_SEED)
    }
    #[doc = "Creates an empty allowlist initialized with an explicit hash `seed` (useful in `no_std` or deterministic environments)."]
    #[inline(always)]
    pub const fn empty_with_seed(seed: u64) -> Self {
        Self { known_mask: [0; 2], seed: fold_allowlist_seed(seed), custom_len_mask: 0, custom_len: 0, slots: [ALLOWLIST_EMPTY_SLOT; ALLOWLIST_SLOTS], custom: [b""; MAX_CUSTOM_ALLOWLIST] }
    }
    #[inline(always)]
    const fn overflowed() -> Self {
        Self {
            known_mask: [0; 2],
            seed: fold_allowlist_seed(DEFAULT_ALLOWLIST_SEED),
            custom_len_mask: 0,
            custom_len: ALLOWLIST_OVERFLOW,
            slots: [ALLOWLIST_EMPTY_SLOT; ALLOWLIST_SLOTS],
            custom: [b""; MAX_CUSTOM_ALLOWLIST],
        }
    }
    #[doc = "Returns `true` if construction exceeded [`MAX_CUSTOM_ALLOWLIST`] custom names (causing this allowlist to fail closed)."]
    #[inline(always)]
    pub const fn is_overflowed(&self) -> bool {
        self.custom_len == ALLOWLIST_OVERFLOW
    }
    #[doc = "Allows standard [`KnownHeader`] `h` in O(1) via bitmask."]
    #[inline(always)]
    pub const fn with_known(mut self, h: KnownHeader) -> Self {
        if !self.is_overflowed() {
            known_set(&mut self.known_mask, h.index());
        }
        self
    }
    #[inline(always)]
    const fn has_known(&self) -> bool {
        (self.known_mask[0] | self.known_mask[1]) != 0
    }
    #[inline(always)]
    fn contains_custom_inline(&self, name: &[u8], len: usize) -> bool {
        self.custom[..len].iter().any(|&c| marbhttp_header_secure::_swar::eq_ascii_ci(name, c))
    }
    #[inline]
    fn insert_slot(&mut self, idx: usize) {
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(self.custom[idx], self.seed));
        while self.slots[slot] != ALLOWLIST_EMPTY_SLOT {
            slot = next_allowlist_slot(slot);
        }
        self.slots[slot] = want_tag | (idx as u8);
    }
    #[cold]
    #[inline(never)]
    fn promote_to_hash_table(&mut self, auto_seed: bool) {
        if auto_seed {
            self.seed = fold_allowlist_seed(next_allowlist_seed());
        }
        for j in 0..ALLOWLIST_INLINE_MAX {
            self.insert_slot(j);
        }
    }
    #[inline]
    fn push_name_classified(&mut self, n: &'a [u8], known: Option<KnownHeader>, auto_seed: bool) -> bool {
        if let Some(kh) = known {
            known_set(&mut self.known_mask, kh.index());
            return true;
        }
        let len = self.custom_len as usize;
        let len_bit = 1u16 << n.len().min(15);
        if len <= ALLOWLIST_INLINE_MAX {
            if (self.custom_len_mask & len_bit) != 0 && self.contains_custom_inline(n, len) {
                return true;
            }
            if len < ALLOWLIST_INLINE_MAX {
                self.custom[len] = n;
                self.custom_len = (len + 1) as u8;
                self.custom_len_mask |= len_bit;
                return true;
            }
            self.promote_to_hash_table(auto_seed);
        }
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(n, self.seed));
        loop {
            let entry = self.slots[slot];
            if entry == ALLOWLIST_EMPTY_SLOT {
                if len >= MAX_CUSTOM_ALLOWLIST {
                    return false;
                }
                self.custom[len] = n;
                self.slots[slot] = want_tag | (len as u8);
                self.custom_len = (len + 1) as u8;
                self.custom_len_mask |= len_bit;
                return true;
            } else if (entry & 0xF0) == want_tag && marbhttp_header_secure::_swar::eq_ascii_ci(n, self.custom[(entry & 0x0F) as usize]) {
                return true;
            }
            slot = next_allowlist_slot(slot);
        }
    }
    #[inline]
    fn push_name(&mut self, n: &'a [u8], auto_seed: bool) -> bool {
        self.push_name_classified(n, classify_known_header(n), auto_seed)
    }
    #[cold]
    #[inline(never)]
    fn rollback_extend(&mut self, saved_known: [u64; 2], saved_len: u8, saved_len_mask: u16) {
        self.known_mask = saved_known;
        self.custom_len_mask = saved_len_mask;
        let (cur, prev) = (self.custom_len as usize, saved_len as usize);
        if cur > prev {
            self.custom[prev..cur].fill(b"");
            self.custom_len = saved_len;
            if cur > ALLOWLIST_INLINE_MAX {
                self.slots.fill(ALLOWLIST_EMPTY_SLOT);
                if prev > ALLOWLIST_INLINE_MAX {
                    for j in 0..prev {
                        self.insert_slot(j);
                    }
                }
            }
        }
    }
    #[inline]
    fn try_from_slice_inner(names: &[&'a [u8]], seed: u64, auto_seed: bool) -> Result<Self, EncodeError> {
        let mut out = Self::empty_with_seed(seed);
        for &n in names {
            if !n.is_empty() && !out.push_name(n, auto_seed) {
                return Err(EncodeError::ForbiddenTrailer);
            }
        }
        Ok(out)
    }
    #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."]
    #[inline]
    pub fn try_from_slice_with_seed(names: &[&'a [u8]], seed: u64) -> Result<Self, EncodeError> {
        Self::try_from_slice_inner(names, seed, false)
    }
    #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`], returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."]
    #[inline]
    pub fn try_from_slice(names: &[&'a [u8]]) -> Result<Self, EncodeError> {
        Self::try_from_slice_inner(names, DEFAULT_ALLOWLIST_SEED, true)
    }
    #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`; fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."]
    #[inline]
    pub fn from_slice_with_seed(names: &[&'a [u8]], seed: u64) -> Self {
        Self::try_from_slice_with_seed(names, seed).unwrap_or_else(|_| Self::overflowed())
    }
    #[doc = "Compiles a slice of trailer names into an O(1) [`TrailerAllowlist`]; fails closed (rejecting all trailers, [`Self::is_overflowed`] `== true`) if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied instead of silently truncating."]
    #[inline]
    pub fn from_slice(names: &[&'a [u8]]) -> Self {
        Self::try_from_slice(names).unwrap_or_else(|_| Self::overflowed())
    }
    #[inline]
    fn extend_from_trailer_header_inner(&mut self, value: &'a [u8], auto_seed: bool) -> R<()> {
        bail_if!(self.is_overflowed(), SE::MalformedTrailer);
        let (saved_known, saved_len, saved_len_mask) = (self.known_mask, self.custom_len, self.custom_len_mask);
        for tok in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
            if let Some(kh) = classify_known_header(tok) {
                if kh.is_forbidden_trailer() {
                    self.rollback_extend(saved_known, saved_len, saved_len_mask);
                    return Err(SE::TrailerFramingHeader);
                }
                known_set(&mut self.known_mask, kh.index());
                continue;
            }
            let Some(has_us) = validate_token_name(tok) else {
                self.rollback_extend(saved_known, saved_len, saved_len_mask);
                return Err(SE::TrailerMalformedName);
            };
            if is_forbidden_trailer_obf(tok, has_us) {
                self.rollback_extend(saved_known, saved_len, saved_len_mask);
                return Err(SE::TrailerFramingHeader);
            } else if !self.push_name_classified(tok, None, auto_seed) {
                *self = Self::overflowed();
                return Err(SE::MalformedTrailer);
            }
        }
        Ok(())
    }
    #[doc = "Parses an RFC 9110 `Trailer` header value (`#field-name`) and merges its declared field names into this allowlist atomically, rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow."]
    #[inline]
    pub fn extend_from_trailer_header(&mut self, value: &'a [u8]) -> R<()> {
        let auto_seed = self.seed == fold_allowlist_seed(DEFAULT_ALLOWLIST_SEED);
        self.extend_from_trailer_header_inner(value, auto_seed)
    }
    #[doc = "Parses an RFC 9110 `Trailer` header value (`#field-name`) into an O(1) [`TrailerAllowlist`] using an explicit hash `seed`, rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow."]
    #[inline]
    pub fn from_trailer_header_with_seed(value: &'a [u8], seed: u64) -> R<Self> {
        let mut out = Self::empty_with_seed(seed);
        out.extend_from_trailer_header_inner(value, false)?;
        Ok(out)
    }
    #[doc = "Parses an RFC 9110 `Trailer` header value (`#field-name`) into an O(1) [`TrailerAllowlist`], rejecting malformed tokens, RFC 9110 §6.5.1 forbidden trailer names, and custom-slot overflow."]
    #[inline]
    pub fn from_trailer_header(value: &'a [u8]) -> R<Self> {
        let mut out = Self::empty();
        out.extend_from_trailer_header_inner(value, true)?;
        Ok(out)
    }
    #[inline(always)]
    fn contains_custom(&self, name: &[u8]) -> bool {
        if (self.custom_len_mask & (1u16 << name.len().min(15))) == 0 {
            return false;
        }
        let len = self.custom_len as usize;
        if len <= ALLOWLIST_INLINE_MAX {
            return self.contains_custom_inline(name, len);
        }
        let (mut slot, want_tag) = allowlist_slot_and_tag(hash_header_ci(name, self.seed));
        loop {
            let entry = self.slots[slot];
            if entry == ALLOWLIST_EMPTY_SLOT {
                return false;
            } else if (entry & 0xF0) == want_tag && marbhttp_header_secure::_swar::eq_ascii_ci(name, self.custom[(entry & 0x0F) as usize]) {
                return true;
            }
            slot = next_allowlist_slot(slot);
        }
    }
    #[inline(always)]
    fn contains_classified(&self, name: &[u8], known: Option<KnownHeader>) -> bool {
        if name.is_empty() || self.is_overflowed() {
            return false;
        } else if let Some(kh) = known {
            return known_has(self.known_mask, kh.index());
        }
        self.contains_custom(name)
    }
    #[doc = "Returns `true` if `name` is permitted by this allowlist (always `false` if [`Self::is_overflowed`])."]
    #[inline(always)]
    pub fn contains(&self, name: &[u8]) -> bool {
        if name.is_empty() || self.is_overflowed() {
            return false;
        }
        if !self.has_known() {
            return self.contains_custom(name);
        }
        self.contains_classified(name, classify_known_header(name))
    }
}
#[doc = "Zero-allocation [`BodyPolicy`] combining [`SecureBodyConfig`] with an optional inbound [`TrailerAllowlist`] enforced in O(1) per trailer."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureAllowlistConfig<'a> {
    #[doc = "Underlying secure body decoding limits."]
    pub config: SC,
    #[doc = "Optional inbound trailer allowlist (`None` disables allowlist filtering while preserving all RFC 9110 §6.5.1 checks)."]
    pub allowlist: Option<&'a TrailerAllowlist<'a>>,
}
macro_rules! impl_compact_encoder_ctors {
    () => {
        #[doc = "Creates a compact [`marbhttp_body::ChunkedEncoder`] enforcing this policy."]
        #[inline(always)]
        pub const fn chunked_encoder(self) -> marbhttp_body::ChunkedEncoder<Self> {
            marbhttp_body::ChunkedEncoder::with_policy(self)
        }
        #[doc = "Creates a compact [`marbhttp_body::BodyEncoder`] for `framing` enforcing this policy."]
        #[inline(always)]
        pub const fn body_encoder(self, framing: Framing) -> marbhttp_body::BodyEncoder<Self> {
            marbhttp_body::BodyEncoder::with_policy(framing, self)
        }
        #[doc = "Derives RFC 9112 outbound response framing and constructs a compact [`marbhttp_body::BodyEncoder`] enforcing this policy."]
        #[inline(always)]
        pub const fn for_response(self, version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<marbhttp_body::BodyEncoder<Self>, EncodeError> {
            marbhttp_body::BodyEncoder::for_response_with_policy(version, status, method, content_length, self)
        }
        #[doc = "Derives RFC 9112 outbound request framing and constructs a compact [`marbhttp_body::BodyEncoder`] enforcing this policy."]
        #[inline(always)]
        pub const fn for_request(self, version: u8, content_length: Option<u64>, chunked: bool) -> Result<marbhttp_body::BodyEncoder<Self>, EncodeError> {
            marbhttp_body::BodyEncoder::for_request_with_policy(version, content_length, chunked, self)
        }
        #[doc = "Creates a compact [`ResumableTrailerEncoder`] over `trailers` enforcing this policy."]
        #[inline(always)]
        pub const fn resumable_trailers<'b>(self, trailers: &'b [(&'b [u8], &'b [u8])]) -> ResumableTrailerEncoder<'b, Self> {
            ResumableTrailerEncoder::with_policy(trailers, self)
        }
        #[cfg(feature = "std")]
        #[doc = "Creates a compact [`BodyWriter`] wrapping `out` for `framing` enforcing this policy."]
        #[inline(always)]
        pub const fn body_writer<W>(self, out: W, framing: Framing) -> BodyWriter<W, Self> {
            BodyWriter::new(out, self.body_encoder(framing))
        }
    };
}
impl SC {
    #[doc = "Binds an inbound [`TrailerAllowlist`] to this config for O(1) trailer allowlist enforcement without allocating or growing [`SecureBodyConfig`]."]
    #[inline(always)]
    pub const fn with_trailer_allowlist<'a>(self, allowlist: &'a TrailerAllowlist<'a>) -> SecureAllowlistConfig<'a> {
        SecureAllowlistConfig { config: self, allowlist: Some(allowlist) }
    }
    #[doc = "Binds an optional inbound [`TrailerAllowlist`] to this config for O(1) trailer allowlist enforcement."]
    #[inline(always)]
    pub const fn with_optional_trailer_allowlist<'a>(self, allowlist: Option<&'a TrailerAllowlist<'a>>) -> SecureAllowlistConfig<'a> {
        SecureAllowlistConfig { config: self, allowlist }
    }
    #[doc = "Binds an outbound [`TrailerAllowlist`] by reference to this config as a compact [`SecureAllowlistEncodePolicy`]."]
    #[inline(always)]
    pub const fn with_encode_allowlist<'a>(self, allowlist: &'a TrailerAllowlist<'a>) -> SecureAllowlistEncodePolicy<'a> {
        SecureAllowlistEncodePolicy { config: self, allowlist: Some(allowlist) }
    }
    #[doc = "Binds an optional outbound [`TrailerAllowlist`] by reference to this config as a compact [`SecureAllowlistEncodePolicy`]."]
    #[inline(always)]
    pub const fn with_optional_encode_allowlist<'a>(self, allowlist: Option<&'a TrailerAllowlist<'a>>) -> SecureAllowlistEncodePolicy<'a> {
        SecureAllowlistEncodePolicy { config: self, allowlist }
    }
    impl_compact_encoder_ctors!();
}
impl<'a> SecureAllowlistConfig<'a> {
    #[doc = "Validates a raw trailer block against `self.config` and `self.allowlist`."]
    #[inline]
    pub fn validate_trailers(&self, rem: &[u8]) -> R<()> {
        match self.allowlist {
            None => validate_trailers(rem, &self.config),
            Some(a) => validate_trailers_with_allowlist(rem, &self.config, a),
        }
    }
    #[doc = "Creates a zero-allocation trailer iterator enforcing `self.config` and `self.allowlist`."]
    #[inline(always)]
    pub const fn trailer_iter<'b>(self, raw: &'b [u8]) -> marbhttp_body::TrailerIter<'b, Self> {
        marbhttp_body::TrailerIter::new(raw, self)
    }
    #[doc = "Creates a streaming chunked decoder enforcing `self.config` and `self.allowlist`."]
    #[inline(always)]
    pub const fn chunked_decoder(self) -> marbhttp_body::ChunkedDecoder<Self> {
        marbhttp_body::ChunkedDecoder::new(self)
    }
    #[doc = "Creates a stateful in-place chunked decoder enforcing `self.config` and `self.allowlist`."]
    #[inline(always)]
    pub const fn in_place_chunked_decoder(self) -> marbhttp_body::InPlaceChunkedDecoder<Self> {
        marbhttp_body::InPlaceChunkedDecoder::new(self)
    }
    #[doc = "Creates a unified body decoder for `framing` enforcing `self.config` and `self.allowlist`."]
    #[inline(always)]
    pub fn body_decoder(self, framing: Framing) -> R<marbhttp_body::BodyDecoder<Self>> {
        marbhttp_body::BodyDecoder::new(framing, self)
    }
    #[doc = "Buffered chunked decode invoking `f` per chunk slice while enforcing `self.allowlist`."]
    #[inline(always)]
    pub fn decode_chunked_with<F: FnMut(&[u8])>(&self, buf: &[u8], f: F) -> R<usize> {
        decode_chunked_with_policy(buf, self, f)
    }
    #[doc = "Buffered chunked decode returning `consumed` bytes and raw `trailers` slice while enforcing `self.allowlist`."]
    #[inline(always)]
    pub fn decode_chunked_with_trailers<'b, F: FnMut(&'b [u8])>(&self, buf: &'b [u8], f: F) -> R<DecodedChunked<'b>> {
        decode_chunked_with_trailers_policy(buf, self, f)
    }
    #[doc = "Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per allowed [`Trailer`]."]
    #[inline(always)]
    pub fn decode_chunked_with_trailer_cb<'b, F: FnMut(&'b [u8]), T: FnMut(Trailer<'b>)>(&self, buf: &'b [u8], f: F, on_trailer: T) -> R<usize> {
        decode_chunked_with_trailer_cb_policy(buf, self, f, on_trailer)
    }
    #[doc = "One-shot in-place chunked decoder compacting payloads while enforcing `self.allowlist`."]
    #[inline(always)]
    pub fn decode_chunked_in_place(&self, buf: &mut [u8]) -> R<InPlaceDecoded> {
        decode_chunked_in_place_policy(buf, self)
    }
}
marbhttp_body::impl_body_policy!(SecureAllowlistConfig<'_>, SE, |s| &s.config, |s, b, p, nc| scan_trl_opt(b, p, nc, &s.config, s.allowlist), |s, b, p, eol, nc| validate_secure_trailer_with_eol(b, p, eol, nc, &s.config, s.allowlist), |s, n| match s.allowlist { Some(a) => secure_trailer_name_fast_with_allow(n, a), None => secure_trailer_name_fast_no_allow(n) }, |s, h, v| s.config.framing_keep_alive_and_expect_from_request_headers(h, v), |s, h, v, c, m| s.config.framing_and_keep_alive_from_response_headers(h, v, c, m), max_name: |s| s.config.max_trailer_name, ctl: true);
const OUTBOUND_MAX_TRAILERS_MASK: u32 = 0x3FFF_FFFF;
const OUTBOUND_FLAG_STRICT_US: u32 = 1 << 31;
const OUTBOUND_FLAG_HAS_ALLOWLIST: u32 = 1 << 30;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct OutboundTrailerLimits {
    max_trailers_flags: u32,
    max_trailer_line: u32,
    max_total_trailer_bytes: u32,
    max_trailer_name: u32,
}
const _: () = assert!(core::mem::size_of::<OutboundTrailerLimits>() == 16);
impl OutboundTrailerLimits {
    #[inline(always)]
    const fn from_config(c: SC) -> Self {
        const fn sat(v: usize) -> u32 {
            if v > u32::MAX as usize {
                u32::MAX
            } else {
                v as u32
            }
        }
        let mt = if c.max_trailers > OUTBOUND_MAX_TRAILERS_MASK as usize { OUTBOUND_MAX_TRAILERS_MASK } else { c.max_trailers as u32 };
        let flags = if c.strict_no_underscores { OUTBOUND_FLAG_STRICT_US } else { 0 };
        Self { max_trailers_flags: mt | flags, max_trailer_line: sat(c.max_trailer_line), max_total_trailer_bytes: sat(c.max_total_trailer_bytes), max_trailer_name: sat(c.max_trailer_name) }
    }
    #[inline(always)]
    const fn max_trailers(self) -> usize {
        (self.max_trailers_flags & OUTBOUND_MAX_TRAILERS_MASK) as usize
    }
    #[inline(always)]
    const fn strict_no_underscores(self) -> bool {
        (self.max_trailers_flags & OUTBOUND_FLAG_STRICT_US) != 0
    }
    #[inline(always)]
    const fn has_allowlist(self) -> bool {
        (self.max_trailers_flags & OUTBOUND_FLAG_HAS_ALLOWLIST) != 0
    }
    #[inline(always)]
    const fn set_has_allowlist(&mut self) {
        self.max_trailers_flags |= OUTBOUND_FLAG_HAS_ALLOWLIST;
    }
}
#[inline]
fn check_outbound_trailer_dual(count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, lim: OutboundTrailerLimits, allow: [Option<&TrailerAllowlist<'_>>; 2]) -> Result<(), EncodeError> {
    bail_if!(name.len() > lim.max_trailer_name as usize, EncodeError::InvalidTrailerName);
    bail_if!(
        count > lim.max_trailers()
            || total_bytes > lim.max_total_trailer_bytes as usize
            || name.len().saturating_add(value.len()).saturating_add(2) > lim.max_trailer_line as usize
            || (has_us && (matches_obfuscated(name, OBF_TRAILER) || lim.strict_no_underscores())),
        EncodeError::ForbiddenTrailer
    );
    if !has_us && allow.iter().flatten().any(|a| a.has_known()) {
        let known = classify_known_header(name);
        bail_if!(is_forbidden_classified(name, known) || allow.iter().flatten().any(|a| !a.contains_classified(name, known)), EncodeError::ForbiddenTrailer);
    } else {
        bail_if!(is_forbidden_trailer_fast(name) || allow.iter().flatten().any(|a| !a.contains_custom(name)), EncodeError::ForbiddenTrailer);
    }
    Ok(())
}
#[inline]
fn check_outbound_trailer(count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, lim: OutboundTrailerLimits, allowlist: Option<&TrailerAllowlist<'_>>) -> Result<(), EncodeError> {
    check_outbound_trailer_dual(count, total_bytes, name, value, has_us, lim, [allowlist, None])
}
impl marbhttp_body::EncodePolicy for SC {
    #[inline]
    fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> {
        check_outbound_trailer(count, total_bytes, name, value, has_us, OutboundTrailerLimits::from_config(*self), None)
    }
}
#[doc = "Compact, zero-allocation outbound trailer policy combining [`SecureBodyConfig`] with an optional borrowed [`TrailerAllowlist`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureAllowlistEncodePolicy<'a> {
    #[doc = "Underlying secure outbound trailer limits."]
    pub config: SC,
    #[doc = "Optional outbound trailer allowlist (`None` disables allowlist filtering while preserving all RFC 9110 §6.5.1 checks)."]
    pub allowlist: Option<&'a TrailerAllowlist<'a>>,
}
impl<'a> SecureAllowlistEncodePolicy<'a> {
    #[doc = "Creates a compact outbound policy from `config` and an optional borrowed `allowlist`."]
    #[inline(always)]
    pub const fn new(config: SC, allowlist: Option<&'a TrailerAllowlist<'a>>) -> Self {
        Self { config, allowlist }
    }
    #[doc = "Creates a compact outbound policy enforcing `config` and a borrowed `allowlist`."]
    #[inline(always)]
    pub const fn with_allowlist(config: SC, allowlist: &'a TrailerAllowlist<'a>) -> Self {
        Self { config, allowlist: Some(allowlist) }
    }
    #[doc = "Finishes `enc` with trailer lines checked in a single pass against RFC 9110 §6.5.1, `enc`'s policy allowlist, and runtime `allowlist` (intersection semantics)."]
    #[inline]
    pub fn finish_chunked_with_allowed_trailers<'b, S: ByteSink + ?Sized>(
        enc: &mut CompactSecureChunkedEncoder<'a>, trailers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, allowlist: &TrailerAllowlist<'_>, out: &mut S,
    ) -> Result<usize, EncodeError> {
        enc.finish_with_trailers_with_policy(trailers, out, |policy, n, tb, name, val, has_us| {
            check_outbound_trailer_dual(n, tb, name, val, has_us, OutboundTrailerLimits::from_config(policy.config), [Some(allowlist), policy.allowlist])
        })
    }
    #[doc = "Finishes `enc` with trailer lines checked in a single pass against RFC 9110 §6.5.1, `enc`'s policy allowlist, and runtime `allowlist` (intersection semantics)."]
    #[inline]
    pub fn finish_body_with_allowed_trailers<'b, S: ByteSink + ?Sized>(
        enc: &mut CompactSecureBodyEncoder<'a>, trailers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, allowlist: &TrailerAllowlist<'_>, out: &mut S,
    ) -> Result<usize, EncodeError> {
        enc.finish_with_trailers_with_policy(trailers, out, |policy, n, tb, name, val, has_us| {
            check_outbound_trailer_dual(n, tb, name, val, has_us, OutboundTrailerLimits::from_config(policy.config), [Some(allowlist), policy.allowlist])
        })
    }
    impl_compact_encoder_ctors!();
}
impl marbhttp_body::EncodePolicy for SecureAllowlistEncodePolicy<'_> {
    #[inline]
    fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> {
        check_outbound_trailer(count, total_bytes, name, value, has_us, OutboundTrailerLimits::from_config(self.config), self.allowlist)
    }
}
const _: () = assert!(core::mem::size_of::<SC>() < 112);
const _: () = assert!(core::mem::size_of::<SecureAllowlistEncodePolicy<'_>>() < 112);
const _: () = assert!(core::mem::size_of::<marbhttp_body::ChunkedEncoder<SecureAllowlistEncodePolicy<'_>>>() <= 96);
const _: () = assert!(core::mem::size_of::<marbhttp_body::BodyEncoder<SecureAllowlistEncodePolicy<'_>>>() <= 96);
const _: () = assert!(core::mem::size_of::<ResumableTrailerEncoder<'_, SecureAllowlistEncodePolicy<'_>>>() <= 192);
const _: () = assert!(core::mem::size_of::<marbhttp_body::ChunkedEncoder<SC>>() <= 96);
const _: () = assert!(core::mem::size_of::<marbhttp_body::BodyEncoder<SC>>() <= 96);
const _: () = assert!(core::mem::size_of::<ResumableTrailerEncoder<'_, SC>>() <= 192);
#[doc = "Owned-allowlist compatibility outbound trailer security policy enforcing RFC 9110 §6.5.1 forbidden checks and an optional owned O(1) [`TrailerAllowlist`] (up to [`MAX_CUSTOM_ALLOWLIST`] custom names). For minimal stack footprint on hot paths, prefer [`SecureBodyConfig`] or [`SecureAllowlistEncodePolicy`] constructors."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureEncodePolicy {
    limits: OutboundTrailerLimits,
    allowlist: TrailerAllowlist<'static>,
}
const _: () = assert!(core::mem::size_of::<SecureEncodePolicy>() <= 320);
impl SecureEncodePolicy {
    #[doc = "Creates a new outbound policy using `config` with no allowlist restriction."]
    #[inline(always)]
    pub const fn new(config: SC) -> Self {
        Self { limits: OutboundTrailerLimits::from_config(config), allowlist: TrailerAllowlist::empty() }
    }
    #[inline(always)]
    const fn allowlist_ref(&self) -> Option<&TrailerAllowlist<'static>> {
        if self.limits.has_allowlist() {
            Some(&self.allowlist)
        } else {
            None
        }
    }
    #[inline(always)]
    fn set_try_trailer_allowlist(&mut self, allowlist: &'static [&'static [u8]]) -> Result<(), EncodeError> {
        self.allowlist = TrailerAllowlist::try_from_slice(allowlist)?;
        self.limits.set_has_allowlist();
        Ok(())
    }
    #[inline(always)]
    fn set_trailer_allowlist(&mut self, allowlist: &'static [&'static [u8]]) {
        self.allowlist = TrailerAllowlist::from_slice(allowlist);
        self.limits.set_has_allowlist();
    }
    #[inline(always)]
    const fn set_compiled_allowlist(&mut self, allowlist: TrailerAllowlist<'static>) {
        self.allowlist = allowlist;
        self.limits.set_has_allowlist();
    }
    #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."]
    #[inline(always)]
    pub fn try_with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Result<Self, EncodeError> {
        self.set_try_trailer_allowlist(allowlist)?;
        Ok(self)
    }
    #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist` (fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied; prefer [`Self::try_with_trailer_allowlist`] for eager error reporting)."]
    #[inline(always)]
    pub fn with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Self {
        self.set_trailer_allowlist(allowlist);
        self
    }
    #[doc = "Restricts emitted trailer names to a precompiled O(1) [`TrailerAllowlist`]."]
    #[inline(always)]
    pub const fn with_compiled_allowlist(mut self, allowlist: TrailerAllowlist<'static>) -> Self {
        self.set_compiled_allowlist(allowlist);
        self
    }
}
impl marbhttp_body::EncodePolicy for SecureEncodePolicy {
    #[inline]
    fn check_trailer(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> {
        check_outbound_trailer(count, total_bytes, name, value, has_us, self.limits, self.allowlist_ref())
    }
}
impl_default!(SecureAllowlistEncodePolicy<'_> => Self::new(SC::new(), None); SecureEncodePolicy => Self::new(SC::new()); ChunkedEncoder => Self::new(); SecureNdjsonConfig => Self::new(); SecureDecompressionConfig => Self::new(););
#[cold]
#[inline(never)]
fn validate_large_allowlist(allowlist: &[&[u8]]) -> Result<(), EncodeError> {
    TrailerAllowlist::try_from_slice(allowlist).map(|_| ())
}
#[inline]
fn check_small_slice_allowlist(name: &[u8], slice_allow: &[&[u8]]) -> Result<(), EncodeError> {
    bail_if!(name.is_empty() || !slice_allow.iter().any(|&a| !a.is_empty() && marbhttp_header_secure::_swar::eq_ascii_ci(name, a)), EncodeError::ForbiddenTrailer);
    Ok(())
}
#[inline]
fn finish_with_slice_allowlist<'a, C, I>(
    ctx: C, trailers: I, allowlist: &[&[u8]], on_empty: impl FnOnce(C) -> Result<usize, EncodeError>,
    on_small: impl FnOnce(C, core::iter::Chain<core::iter::Once<(&'a [u8], &'a [u8])>, I::IntoIter>, &[&[u8]]) -> Result<usize, EncodeError>,
    on_compiled: impl FnOnce(C, core::iter::Chain<core::iter::Once<(&'a [u8], &'a [u8])>, I::IntoIter>, &TrailerAllowlist<'_>) -> Result<usize, EncodeError>,
) -> Result<usize, EncodeError>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut iter = trailers.into_iter();
    let Some(first) = iter.next() else {
        if allowlist.len() > MAX_CUSTOM_ALLOWLIST {
            validate_large_allowlist(allowlist)?;
        }
        return on_empty(ctx);
    };
    let chained = core::iter::once(first).chain(iter);
    if allowlist.len() <= ALLOWLIST_INLINE_MAX {
        return on_small(ctx, chained, allowlist);
    }
    let compiled = TrailerAllowlist::try_from_slice(allowlist)?;
    on_compiled(ctx, chained, &compiled)
}
macro_rules! pub_fns { ($($name:ident $([$($g:tt)*])? ($($p:ident: $pt:ty),*) -> $ret:ty : $doc:literal => $body:expr;)*) => { $(#[doc = $doc] #[inline] pub fn $name $(<$($g)*>)? ($($p: $pt),*) -> $ret { $body })* }; }
pub_fns!(
    parse_trailer_header['a](value: &'a [u8]) -> R<TrailerAllowlist<'a>> : "Parses an RFC 9110 `Trailer` header value (`#field-name`) into an O(1) [`TrailerAllowlist`]." => TrailerAllowlist::from_trailer_header(value);
    framing_from_secure_outcome(o: &SO) -> R<SF> : "Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome)." => decide_framing(o.content_length, o.is_chunked, SF::NoBody);
    framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> : "Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`]." => decide_response_framing(cl, ch, st, m);
    framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> : "Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`]." => framing_from_secure_response(o.content_length, o.is_chunked, o.code, m);
    framing_from_secure_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, default: SF, cfg: &SC) -> R<SF> : "Decides secure body framing from header pairs under `cfg`." => framing_ka_expect_from_secure_pairs(headers, version, None, false, default, cfg.max_body, cfg).map(|(f, _, _)| f);
    framing_from_secure_request_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, cfg: &SC) -> R<SF> : "Decides secure request body framing from header pairs under `cfg`." => framing_ka_expect_from_secure_pairs(headers, version, None, true, SF::NoBody, cfg.max_body, cfg).map(|(f, _, _)| f);
    framing_from_secure_response_headers['a](headers: impl IntoIterator<Item: IntoHeaderPair<'a>>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> : "Decides secure response body framing from header pairs under `cfg`." => wrap_response_framing_ka(code, method, cfg.max_body, |lim| framing_ka_expect_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, lim, cfg).map(|(f, ka, _)| (f, ka))).map(|(f, _)| f);
    encode_chunk_end_with_trailers['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> : "Writes the terminating chunk (`0\\r\\n`), RFC 9110 §6.5.1-checked trailer lines, and final `\\r\\n` into `out`." => encode_chunk_end_with_trailers_config(trailers, &SC::new(), None, out);
    encode_chunk_end_with_trailers_config['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SC, allowlist: Option<&[&[u8]]>, out: &mut S) -> Result<usize, EncodeError> : "Writes the terminating chunk and trailer lines checked against `cfg` (RFC 9110 §6.5.1) and optional `allowlist`." => {
        let lim = OutboundTrailerLimits::from_config(*cfg);
        match allowlist {
            None => marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, lim, None)),
            Some(a) => finish_with_slice_allowlist(
                out,
                trailers,
                a,
                |out| marbhttp_body::encode::encode_chunk_end(out),
                |out, it, small| marbhttp_body::encode::encode_chunk_end_with_trailers_checked(it, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, lim, None).and_then(|()| check_small_slice_allowlist(name, small))),
                |out, it, compiled| marbhttp_body::encode::encode_chunk_end_with_trailers_checked(it, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, lim, Some(compiled))),
            ),
        }
    };
    encode_chunk_end_with_compiled_allowlist['a, S: ByteSink + ?Sized](trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SC, allowlist: &TrailerAllowlist<'_>, out: &mut S) -> Result<usize, EncodeError> : "Writes the terminating chunk and trailer lines checked against `cfg` (RFC 9110 §6.5.1) and a precompiled O(1) [`TrailerAllowlist`]." => {
        let lim = OutboundTrailerLimits::from_config(*cfg);
        marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, tb, name, val, has_us| check_outbound_trailer(n, tb, name, val, has_us, lim, Some(allowlist)))
    };
);
marbhttp_body::impl_body_policy!(SecureBodyConfig, SecureBodyError, |s| s, |s, b, p, nc| scan_trl_opt(b, p, nc, s, None), |s, b, p, eol, nc| validate_secure_trailer_with_eol(b, p, eol, nc, s, None), |_s, name| secure_trailer_name_fast_no_allow(name), |s, headers, version| framing_ka_expect_from_secure_pairs(headers, version, None, true, SF::NoBody, s.max_body, s), |s, headers, version, code, method| wrap_response_framing_ka(code, method, s.max_body, |lim| framing_ka_expect_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, lim, s).map(|(f, ka, _)| (f, ka))), max_name: |s| s.max_trailer_name, ctl: true);
#[cfg(feature = "alloc")]
#[doc = "Decodes and collects an HTTP body and validated secure trailers from `buf` into a bounded [`CollectedBody`], returning `(collected, consumed)`."]
#[inline]
pub fn collect_secure_body_bounded(framing: Framing, buf: &[u8], config: SC) -> R<(CollectedBody, usize)> {
    collect_body_bounded(framing, buf, config)
}
marbhttp_body::define_decode_wrappers!(SC, SE, decode_secure_cl, decode_secure_chunked_with, decode_secure_chunked_with_trailers, decode_secure_chunked_with_trailer_cb, decode_secure_chunked_in_place);
#[doc = "Trait unifying compact [`SecureBodyConfig`] and allowlist-carrying [`SecureEncodePolicy`] outbound encoder policies."]
pub trait SecureOutboundPolicy: marbhttp_body::EncodePolicy + Copy {
    #[doc = "Checks an outbound trailer against this policy and an additional runtime slice allowlist."]
    #[inline]
    fn check_with_slice_allowlist(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, allowlist: &[&[u8]]) -> Result<(), EncodeError> {
        if allowlist.len() <= ALLOWLIST_INLINE_MAX {
            self.check_trailer(count, total_bytes, name, value, has_us)?;
            return check_small_slice_allowlist(name, allowlist);
        }
        let compiled = TrailerAllowlist::try_from_slice(allowlist)?;
        self.check_with_compiled_allowlist(count, total_bytes, name, value, has_us, &compiled)
    }
    #[doc = "Checks an outbound trailer against this policy and an additional compiled [`TrailerAllowlist`]."]
    fn check_with_compiled_allowlist(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, allowlist: &TrailerAllowlist<'_>) -> Result<(), EncodeError>;
}
impl SecureOutboundPolicy for SC {
    #[inline(always)]
    fn check_with_compiled_allowlist(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, allowlist: &TrailerAllowlist<'_>) -> Result<(), EncodeError> {
        check_outbound_trailer_dual(count, total_bytes, name, value, has_us, OutboundTrailerLimits::from_config(*self), [Some(allowlist), None])
    }
}
impl SecureOutboundPolicy for SecureEncodePolicy {
    #[inline(always)]
    fn check_with_compiled_allowlist(&self, count: usize, total_bytes: usize, name: &[u8], value: &[u8], has_us: bool, allowlist: &TrailerAllowlist<'_>) -> Result<(), EncodeError> {
        check_outbound_trailer_dual(count, total_bytes, name, value, has_us, self.limits, [Some(allowlist), self.allowlist_ref()])
    }
}
macro_rules! impl_secure_encoder { ($name:ident, $alias:ident, $inner:ident, $doc:literal, const_fns: [ $($cf:ident($($cp:ident: $ct:ty),*) -> $cr:ty : $cdoc:literal => $cb:expr;)* ] methods: [ $($mf:ident $([$($mg:tt)*])? (&mut $ms:ident $(, $mp:ident: $mt:ty)*) -> $mr:ty : $mdoc:literal => $mb:expr;)* ] $(extra: { $($extra:tt)* })?) => {
        #[doc = $doc] #[repr(transparent)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name<P = SC>(marbhttp_body::$inner<P>); #[doc = "Alias for [`Self`]."] pub type $alias<P = SC> = $name<P>;
        impl $name<SC> {
            $(#[doc = $cdoc] #[inline(always)] pub const fn $cf($($cp: $ct),*) -> $cr { $cb })*
            #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."]
            #[inline(always)]
            pub fn try_with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> Result<$name<SecureEncodePolicy>, EncodeError> {
                let pol = SecureEncodePolicy::new(self.0.policy()).try_with_trailer_allowlist(allowlist)?;
                Ok($name(self.0.swap_policy(pol).0))
            }
            #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist` (fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied; prefer [`Self::try_with_trailer_allowlist`] for eager error reporting)."]
            #[inline(always)]
            pub fn with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> $name<SecureEncodePolicy> {
                let pol = SecureEncodePolicy::new(self.0.policy()).with_trailer_allowlist(allowlist);
                $name(self.0.swap_policy(pol).0)
            }
            #[doc = "Restricts emitted trailer names to a precompiled O(1) [`TrailerAllowlist`]."]
            #[inline(always)]
            pub const fn with_compiled_allowlist(self, allowlist: TrailerAllowlist<'static>) -> $name<SecureEncodePolicy> {
                let pol = SecureEncodePolicy::new(self.0.policy()).with_compiled_allowlist(allowlist);
                $name(self.0.swap_policy(pol).0)
            }
        }
        impl $name<SecureEncodePolicy> {
            #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist`, returning `Err(EncodeError::ForbiddenTrailer)` if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied."] #[inline(always)] pub fn try_with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Result<Self, EncodeError> { self.0.policy_mut().set_try_trailer_allowlist(allowlist)?; Ok(self) } #[doc = "Restricts emitted trailer names (case-insensitively) to `allowlist` (fails closed if more than [`MAX_CUSTOM_ALLOWLIST`] (16) custom names are supplied; prefer [`Self::try_with_trailer_allowlist`] for eager error reporting)."] #[inline(always)] pub fn with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Self { self.0.policy_mut().set_trailer_allowlist(allowlist); self } #[doc = "Restricts emitted trailer names to a precompiled O(1) [`TrailerAllowlist`]."] #[inline(always)] pub const fn with_compiled_allowlist(mut self, allowlist: TrailerAllowlist<'static>) -> Self { self.0.policy_mut().set_compiled_allowlist(allowlist); self }
        }
        impl<P: SecureOutboundPolicy> $name<P> {
            #[doc = "Returns total unframed payload bytes written so far."] #[inline(always)] pub const fn total_payload(&self) -> u64 { self.0.total_payload() } #[doc = "Returns total wire bytes written so far (including chunked framing overhead)."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.0.wire_written() } #[doc = "Returns `true` when the outbound body is complete."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.0.is_finished() } #[doc = "Returns remaining payload size bounds."] #[inline(always)] pub const fn size_hint(&self) -> SizeHint { self.0.size_hint() }
            #[doc = "Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes."] #[inline] pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_chunk(payload) } #[doc = "Frames the final `payload` coalesced with `0\\r\\n\\r\\n` (when chunked) as a zero-copy [`VectoredChunk`], marking the encoder finished."] #[inline] pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> { self.0.frame_final_chunk(payload) }
            #[doc = "Finishes the body (writing `0\\r\\n\\r\\n` for chunked, or checking `Content-Length` completion)."] #[inline] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> { self.0.finish(out) } #[doc = "Finishes with RFC 9110 §6.5.1-checked trailer lines into `out`."] #[inline] pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> { self.0.finish_with_trailers(trailers, out) }
            #[doc = "Finishes with trailer lines checked against RFC 9110 §6.5.1, any configured encoder allowlist, and runtime `allowlist` (intersection semantics; fails closed if the configured allowlist overflowed)."] #[inline] pub fn finish_with_allowed_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, allowlist: &[&[u8]], out: &mut S) -> Result<usize, EncodeError> {
                finish_with_slice_allowlist(
                    (&mut self.0, out),
                    trailers,
                    allowlist,
                    |(enc, out)| enc.finish(out),
                    |(enc, out), it, small| enc.finish_with_trailers_with_policy(it, out, |policy, n, tb, name, val, has_us| policy.check_with_slice_allowlist(n, tb, name, val, has_us, small)),
                    |(enc, out), it, compiled| enc.finish_with_trailers_with_policy(it, out, |policy, n, tb, name, val, has_us| policy.check_with_compiled_allowlist(n, tb, name, val, has_us, compiled)),
                )
            }
            #[doc = "Finishes with trailer lines checked against RFC 9110 §6.5.1, any configured encoder allowlist, and a precompiled O(1) [`TrailerAllowlist`] (intersection semantics)."] #[inline] pub fn finish_with_compiled_allowlist<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, allowlist: &TrailerAllowlist<'_>, out: &mut S) -> Result<usize, EncodeError> {
                self.0.finish_with_trailers_with_policy(trailers, out, |policy, n, tb, name, val, has_us| policy.check_with_compiled_allowlist(n, tb, name, val, has_us, allowlist))
            }
            #[doc = "Transitions this encoder into finished state and returns a policy-enforcing [`ResumableTrailerEncoder`]."] #[inline] pub fn resumable_trailers<'a>(&mut self, trailers: &'a [(&'a [u8], &'a [u8])]) -> Result<ResumableTrailerEncoder<'a, P>, EncodeError> { self.0.resumable_trailers(trailers) }
            $(#[doc = $mdoc] #[inline] pub fn $mf $(<$($mg)*>)? (&mut $ms $(, $mp: $mt)*) -> $mr { $mb })* $($($extra)*)? } }; }
impl_secure_encoder!(ChunkedEncoder, SecureChunkedEncoder, ChunkedEncoder, "Stateful, zero-allocation secure HTTP/1.1 chunked encoder enforcing RFC 9110 §6.5.1 forbidden trailer checks and optional allowlist.",
        const_fns: [ new() -> Self : "Creates a new secure chunked encoder with default [`SecureBodyConfig`]." => Self::with_config(SC::new()); with_config(config: SC) -> Self : "Creates a new secure chunked encoder enforcing `config`." => Self(marbhttp_body::ChunkedEncoder::with_policy(config)); ]
        methods: [ reset(&mut self) -> () : "Resets the encoder for reuse on a new message while preserving config and allowlist." => self.0.reset(); write_chunk[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> : "Encodes `data` as one chunk frame into `out`, returning wire bytes written." => self.0.write_chunk(data, out); ]);
impl_secure_encoder!(BodyEncoder, SecureBodyEncoder, BodyEncoder, "Unified, stack-allocated secure outbound HTTP/1.1 body encoder enforcing RFC 9110 §6.5.1 trailer policy and optional allowlist.",
        const_fns: [
            new(framing: Framing) -> Self : "Creates a new unified secure body encoder for `framing` with default [`SecureBodyConfig`]." => Self::with_config(framing, SC::new()); with_config(framing: Framing, config: SC) -> Self : "Creates a new unified secure body encoder for `framing` enforcing `config`." => Self(marbhttp_body::BodyEncoder::with_policy(framing, config));
            for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] with default config." => Self::for_response_with_config(version, status, method, content_length, SC::new()); for_response_with_config(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, config: SC) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] enforcing `config`." => match marbhttp_body::BodyEncoder::for_response_with_policy(version, status, method, content_length, config) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) };
            for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] with default config." => Self::for_request_with_config(version, content_length, chunked, SC::new()); for_request_with_config(version: u8, content_length: Option<u64>, chunked: bool, config: SC) -> Result<Self, EncodeError> : "Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] enforcing `config`." => match marbhttp_body::BodyEncoder::for_request_with_policy(version, content_length, chunked, config) { Ok(enc) => Ok(Self(enc)), Err(e) => Err(e) }; ]
        methods: [ reset(&mut self, framing: Framing) -> () : "Resets the encoder for a new `framing` mode while preserving config and allowlist." => self.0.reset(framing); write[S: ByteSink + ?Sized](&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> : "Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written." => self.0.write(data, out); ]
        extra: { #[doc = "Returns the active [`Framing`] mode of this encoder."] #[inline(always)] pub const fn framing(&self) -> Framing { self.0.framing() } #[doc = "Consumes this wrapper and returns the underlying policy-parameterized [`marbhttp_body::BodyEncoder`]."] #[inline(always)] pub const fn into_inner(self) -> marbhttp_body::BodyEncoder<P> { self.0 } #[cfg(feature = "std")] #[doc = "Wraps `out` and this encoder in a streaming [`SecureBodyWriter`]."] #[inline(always)] pub const fn into_writer<W>(self, out: W) -> SecureBodyWriter<W, P> { marbhttp_body::BodyWriter::new(out, self.0) } });
const _: () = assert!(core::mem::size_of::<ChunkedEncoder>() <= 96);
const _: () = assert!(core::mem::size_of::<BodyEncoder>() <= 96);
impl marbhttp_body::ndjson::NdjsonEncodePolicy for SecureNdjsonConfig {
    #[inline(always)]
    fn format(&self) -> marbhttp_body::ndjson::NdjsonFormat {
        self.inner.format
    }
    #[inline(always)]
    fn limits(&self) -> Option<marbhttp_body::ndjson::NdjsonConfig> {
        Some(self.inner)
    }
}
#[doc = "Policy-enforcing streaming NDJSON / RFC 7464 JSON-seq encoder enforcing [`SecureNdjsonConfig`] DoS limits and UTF-8 validation."]
pub type SecureNdjsonEncoder = marbhttp_body::ndjson::NdjsonEncoder<SecureNdjsonConfig>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` NDJSON / RFC 7464 JSON-seq writer enforcing [`SecureNdjsonConfig`] DoS caps."]
pub type SecureNdjsonWriter<W> = marbhttp_body::ndjson::NdjsonWriter<W, SecureNdjsonEncoder>;

#[doc = "Hardened NDJSON / RFC 7464 JSON-seq decoding and encoding configuration with conservative DoS caps and strict UTF-8 / LF enforcement."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureNdjsonConfig {
    #[doc = "Underlying NDJSON/JSON-seq limits."]
    pub inner: marbhttp_body::ndjson::NdjsonConfig,
}
impl SecureNdjsonConfig {
    #[doc = "Creates a hardened NDJSON config (`64` KiB max record, `10_000` max records, `16` MiB max stream, strict UTF-8, trailing LF required)."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: marbhttp_body::ndjson::NdjsonConfig::new()
                .with_max_record_bytes(64 * 1024)
                .with_max_records(10_000)
                .with_max_stream_bytes(16 * 1024 * 1024)
                .with_require_utf8(true)
                .with_allow_trailing_without_lf(false),
        }
    }
    #[doc = "Creates a hardened RFC 7464 JSON-seq config."]
    #[inline(always)]
    pub const fn json_seq() -> Self {
        Self::new().with_format(marbhttp_body::ndjson::NdjsonFormat::JsonSeq)
    }
    #[doc = "Replaces the underlying [`marbhttp_body::ndjson::NdjsonConfig`] limits."]
    #[inline(always)]
    pub const fn with_limits(mut self, limits: marbhttp_body::ndjson::NdjsonConfig) -> Self {
        (self.inner = limits, self).1
    }
    #[doc = "Sets the wire framing format (NDJSON or RFC 7464 JSON-seq)."]
    #[inline(always)]
    pub const fn with_format(mut self, fmt: marbhttp_body::ndjson::NdjsonFormat) -> Self {
        (self.inner = self.inner.with_format(fmt), self).1
    }
    delegate_inner_builders!(
        with_max_record_bytes(usize) : "Sets the maximum byte length of a single record excluding framing delimiters.";
        with_max_records(usize) : "Sets the maximum number of records per stream.";
        with_max_stream_bytes(u64) : "Sets the maximum cumulative wire bytes across the entire stream.";
        with_require_utf8(bool) : "Configures whether every record payload must be valid UTF-8.";
        with_allow_trailing_without_lf(bool) : "Configures whether a final NDJSON record without a trailing `\\n` is accepted at EOF.";
        with_skip_empty_lines(bool) : "Configures whether empty lines are skipped in NDJSON streams.";
    );
    #[doc = "Creates a hardened [`marbhttp_body::ndjson::NdjsonDecoder`] enforcing this configuration."]
    #[inline(always)]
    pub const fn decoder(self) -> marbhttp_body::ndjson::NdjsonDecoder {
        marbhttp_body::ndjson::NdjsonDecoder::new(self.inner)
    }
    #[doc = "Creates a hardened [`SecureNdjsonEncoder`] enforcing this configuration."]
    #[inline(always)]
    pub const fn encoder(self) -> SecureNdjsonEncoder {
        SecureNdjsonEncoder::new(self)
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a hardened [`marbhttp_body::ndjson::NdjsonReader`]."]
    #[inline(always)]
    pub const fn reader<R>(self, reader: R) -> marbhttp_body::ndjson::NdjsonReader<R> {
        marbhttp_body::ndjson::NdjsonReader::new(reader, self.decoder())
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `writer` in a hardened [`SecureNdjsonWriter`] enforcing this configuration's DoS caps and UTF-8 rules."]
    #[inline(always)]
    pub const fn writer<W>(self, writer: W) -> SecureNdjsonWriter<W> {
        marbhttp_body::ndjson::NdjsonWriter::new(writer, self.encoder())
    }
}
#[doc = "Hardened streaming decompression-bomb guard configuration with conservative output, expansion-ratio, encoding allowlist, gzip header, zstd/brotli window, and encoding-stack depth caps."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureDecompressionConfig {
    #[doc = "Underlying decompression guard limits."]
    pub inner: marbhttp_body::codec::DecompressionGuardConfig,
    #[doc = "Maximum number of stacked non-identity `Content-Encoding` layers allowed (default: `4`)."]
    pub max_encoding_depth: usize,
    #[doc = "Bitmask of permitted `Content-Encoding` algorithms (default: all built-in encodings)."]
    pub allowed_encodings: marbhttp_body::codec::AllowedEncodings,
    #[doc = "Maximum cumulative RFC 1952 gzip header metadata bytes allowed (default: `64` KiB)."]
    pub max_gzip_header_bytes: usize,
    #[doc = "Maximum RFC 8878 Zstandard history window size in bytes allowed per `zstd` layer (default: `8` MiB)."]
    pub max_zstd_window_bytes: usize,
    #[doc = "Maximum RFC 7932 Brotli history window size in bytes allowed per `br` layer (default: `16` MiB)."]
    pub max_brotli_window_bytes: usize,
}
impl SecureDecompressionConfig {
    #[doc = "Creates a hardened decompression config (`8` MiB max output, `50x` max expansion ratio, `8` KiB grace bytes, max encoding stack depth `4`, all built-in encodings allowed, `64` KiB max gzip header bytes, `8` MiB max zstd window, `16` MiB max brotli window)."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: marbhttp_body::codec::DecompressionGuardConfig::new().with_max_output_bytes(8 * 1024 * 1024).with_max_expansion_ratio(50).with_ratio_grace_bytes(8 * 1024),
            max_encoding_depth: marbhttp_body::codec::DEFAULT_MAX_ENCODING_DEPTH,
            allowed_encodings: marbhttp_body::codec::AllowedEncodings::all(),
            max_gzip_header_bytes: marbhttp_body::codec::DEFAULT_MAX_GZIP_HEADER_BYTES,
            max_zstd_window_bytes: marbhttp_body::codec::DEFAULT_MAX_ZSTD_WINDOW_BYTES,
            max_brotli_window_bytes: marbhttp_body::codec::DEFAULT_MAX_BROTLI_WINDOW_BYTES,
        }
    }
    #[doc = "Replaces the underlying [`marbhttp_body::codec::DecompressionGuardConfig`] limits."]
    #[inline(always)]
    pub const fn with_limits(mut self, limits: marbhttp_body::codec::DecompressionGuardConfig) -> Self {
        (self.inner = limits, self).1
    }
    #[doc = "Sets the maximum number of stacked non-identity `Content-Encoding` layers allowed."]
    #[inline(always)]
    pub const fn with_max_encoding_depth(mut self, max_encoding_depth: usize) -> Self {
        (self.max_encoding_depth = max_encoding_depth, self).1
    }
    #[doc = "Replaces the bitmask of permitted `Content-Encoding` algorithms."]
    #[inline(always)]
    pub const fn with_allowed_encodings(mut self, allowed_encodings: marbhttp_body::codec::AllowedEncodings) -> Self {
        (self.allowed_encodings = allowed_encodings, self).1
    }
    #[doc = "Enables or disables `identity` in the decompression encoding allowlist."]
    #[inline(always)]
    pub const fn with_identity(mut self, allow: bool) -> Self {
        (self.allowed_encodings = self.allowed_encodings.with_identity(allow), self).1
    }
    #[doc = "Enables or disables `gzip` (and `x-gzip`) in the decompression encoding allowlist."]
    #[inline(always)]
    pub const fn with_gzip(mut self, allow: bool) -> Self {
        (self.allowed_encodings = self.allowed_encodings.with_gzip(allow), self).1
    }
    #[doc = "Enables or disables `deflate` in the decompression encoding allowlist."]
    #[inline(always)]
    pub const fn with_deflate(mut self, allow: bool) -> Self {
        (self.allowed_encodings = self.allowed_encodings.with_deflate(allow), self).1
    }
    #[doc = "Enables or disables `zstd` in the decompression encoding allowlist."]
    #[inline(always)]
    pub const fn with_zstd(mut self, allow: bool) -> Self {
        (self.allowed_encodings = self.allowed_encodings.with_zstd(allow), self).1
    }
    #[doc = "Enables or disables `br` in the decompression encoding allowlist."]
    #[inline(always)]
    pub const fn with_br(mut self, allow: bool) -> Self {
        (self.allowed_encodings = self.allowed_encodings.with_br(allow), self).1
    }
    #[doc = "Sets the maximum cumulative RFC 1952 gzip header metadata bytes allowed."]
    #[inline(always)]
    pub const fn with_max_gzip_header_bytes(mut self, max_gzip_header_bytes: usize) -> Self {
        (self.max_gzip_header_bytes = max_gzip_header_bytes, self).1
    }
    #[doc = "Sets the maximum RFC 8878 Zstandard history window size in bytes allowed per `zstd` layer."]
    #[inline(always)]
    pub const fn with_max_zstd_window_bytes(mut self, max_zstd_window_bytes: usize) -> Self {
        (self.max_zstd_window_bytes = max_zstd_window_bytes, self).1
    }
    #[doc = "Sets the maximum RFC 7932 Brotli history window size in bytes allowed per `br` layer."]
    #[inline(always)]
    pub const fn with_max_brotli_window_bytes(mut self, max_brotli_window_bytes: usize) -> Self {
        (self.max_brotli_window_bytes = max_brotli_window_bytes, self).1
    }
    delegate_inner_builders!(
        with_max_output_bytes(u64) : "Sets the maximum total decompressed output bytes allowed before aborting.";
        with_max_expansion_ratio(u32) : "Sets the maximum allowed expansion ratio (`output / input`) once past the grace window.";
        with_ratio_grace_bytes(u64) : "Sets the minimum output bytes before expansion ratio checks engage.";
    );
    #[doc = "Wraps any [`marbhttp_body::codec::StreamCodec`] in a [`marbhttp_body::codec::BoundedDecoder`] enforcing this configuration."]
    #[inline(always)]
    pub const fn wrap<C>(self, codec: C) -> marbhttp_body::codec::BoundedDecoder<C> {
        marbhttp_body::codec::BoundedDecoder::new(codec, self.inner)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Parses `content_encoding` and builds a decompression-bomb-guarded [`marbhttp_body::codec::ContentEncodingDecoder`] enforcing `self.allowed_encodings`, `self.max_encoding_depth`, `self.max_gzip_header_bytes`, `self.max_zstd_window_bytes`, `self.max_brotli_window_bytes`, and `self.inner` across both individual layers and the full stacked chain."]
    #[inline]
    pub fn decoder_for_encoding(self, content_encoding: &[u8]) -> Result<marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::ContentEncodingDecoder>, marbhttp_body::codec::CodecError> {
        let dec = marbhttp_body::codec::ContentEncodingDecoder::from_header_outer_guarded_with_policy(
            content_encoding,
            self.max_encoding_depth,
            self.inner,
            self.allowed_encodings,
            self.max_gzip_header_bytes,
            self.max_zstd_window_bytes,
            self.max_brotli_window_bytes,
        )?;
        Ok(self.wrap(dec))
    }
    #[cfg(feature = "alloc")]
    #[doc = "Wraps `body` in a decompression-bomb-guarded [`marbhttp_body::codec::CodecBody`] dispatched from `content_encoding`."]
    #[inline]
    pub fn body_for_encoding<B: Body>(
        self, body: B, content_encoding: &[u8],
    ) -> Result<marbhttp_body::codec::CodecBody<B, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::ContentEncodingDecoder>>, marbhttp_body::codec::CodecError> {
        Ok(marbhttp_body::codec::CodecBody::new(body, self.decoder_for_encoding(content_encoding)?))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded [`marbhttp_body::codec::CodecReader`] dispatched from `content_encoding`."]
    #[inline]
    pub fn reader_for_encoding<R>(
        self, reader: R, content_encoding: &[u8],
    ) -> Result<marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::ContentEncodingDecoder>>, marbhttp_body::codec::CodecError> {
        Ok(marbhttp_body::codec::CodecReader::new(reader, self.decoder_for_encoding(content_encoding)?))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded gzip [`marbhttp_body::codec::CodecReader`] enforcing `self.max_gzip_header_bytes` and `self.inner`."]
    #[inline]
    pub fn gzip_reader<R>(self, reader: R) -> marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::GzipDecoder>> {
        marbhttp_body::codec::CodecReader::new(reader, self.wrap(marbhttp_body::codec::GzipDecoder::new().with_max_header_bytes(self.max_gzip_header_bytes)))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded zlib [`marbhttp_body::codec::CodecReader`]."]
    #[inline]
    pub fn zlib_reader<R>(self, reader: R) -> marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::ZlibDecoder>> {
        marbhttp_body::codec::CodecReader::new(reader, self.wrap(marbhttp_body::codec::ZlibDecoder::new()))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded raw deflate [`marbhttp_body::codec::CodecReader`]."]
    #[inline]
    pub fn deflate_reader<R>(self, reader: R) -> marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::DeflateDecoder>> {
        marbhttp_body::codec::CodecReader::new(reader, self.wrap(marbhttp_body::codec::DeflateDecoder::new()))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded RFC 8878 Zstandard [`marbhttp_body::codec::CodecReader`] enforcing `self.max_zstd_window_bytes` and `self.inner`."]
    #[inline]
    pub fn zstd_reader<R>(self, reader: R) -> marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::ZstdDecoder>> {
        marbhttp_body::codec::CodecReader::new(reader, self.wrap(marbhttp_body::codec::ZstdDecoder::with_max_window_bytes(self.max_zstd_window_bytes)))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `reader` in a decompression-bomb-guarded RFC 7932 Brotli [`marbhttp_body::codec::CodecReader`] enforcing `self.max_brotli_window_bytes` and `self.inner`."]
    #[inline]
    pub fn br_reader<R>(self, reader: R) -> marbhttp_body::codec::CodecReader<R, marbhttp_body::codec::BoundedDecoder<marbhttp_body::codec::BrotliDecoder>> {
        marbhttp_body::codec::CodecReader::new(reader, self.wrap(marbhttp_body::codec::BrotliDecoder::with_max_window_bytes(self.max_brotli_window_bytes)))
    }
}
