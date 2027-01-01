//! Pure-Rust, zero-dependency, `no_std`-compatible FIPS 180-4 SHA-256 and SHA-512 streaming hashers
//! and RFC 9530 HTTP `Content-Digest` / `Repr-Digest` body combinators and `std::io` adapters.
//!
//! ```rust
//! use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, Sha256};
//! use marbhttp_header_secure::digest::ContentDigest;
//!
//! let mut h = BodyDigestHasher::new(DigestAlgorithms::sha256());
//! h.update(b"hello");
//! let computed = h.finalize();
//! let mut buf = [0u8; 64];
//! let n = computed.format_sfv(&mut buf).unwrap();
//! let parsed = ContentDigest::parse(&buf[..n]).unwrap();
//! assert!(parsed.get(b"sha-256").is_some());
//! assert_eq!(computed.sha256(), Some(&Sha256::digest(b"hello")));
//! ```

#[cfg(feature = "alloc")]
use crate::body::{Body, MergeTrailers, NextFrame, WithDeferredTrailers};
#[cfg(feature = "alloc")]
use crate::SizeHint;
#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
pub use marbhttp_header_secure::sig_crypto::{Sha256, Sha384, Sha512};
use marbhttp_header_secure::{
    base64,
    digest::{DigestError, WantContentDigest, WantReprDigest, WantUnencodedDigest},
    ByteSink,
};
/// Supported RFC 9530 cryptographic hash algorithms.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// FIPS 180-4 SHA-256 (`sha-256`).
    Sha256,
    /// FIPS 180-4 SHA-512 (`sha-512`).
    Sha512,
}
impl DigestAlgorithm {
    /// Returns the RFC 9530 SFV dictionary key bytes (`b"sha-256"` or `b"sha-512"`).
    #[inline(always)]
    pub const fn as_sfv_key(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"sha-256",
            Self::Sha512 => b"sha-512",
        }
    }
    /// Returns the RFC 9530 SFV dictionary key string (`"sha-256"` or `"sha-512"`).
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha512 => "sha-512",
        }
    }
    /// Parses an RFC 9530 SFV dictionary key into a supported [`DigestAlgorithm`].
    #[inline]
    pub fn from_sfv_key(key: &[u8]) -> Option<Self> {
        match key {
            b"sha-256" => Some(Self::Sha256),
            b"sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }
    /// Returns the raw digest length in bytes (`32` for SHA-256, `64` for SHA-512).
    #[inline(always)]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => Sha256::DIGEST_LEN,
            Self::Sha512 => Sha512::DIGEST_LEN,
        }
    }
    /// Returns the padded standard Base64 length in bytes (`44` for SHA-256, `88` for SHA-512).
    #[inline(always)]
    pub const fn base64_len(self) -> usize {
        match self {
            Self::Sha256 => 44,
            Self::Sha512 => 88,
        }
    }
}
/// Bitmask selecting one or more supported RFC 9530 digest algorithms for single-pass hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestAlgorithms(u8);
marbhttp_header_secure::impl_default!(DigestAlgorithms => Self::sha256());
impl DigestAlgorithms {
    const SHA256_BIT: u8 = 1 << 0;
    const SHA512_BIT: u8 = 1 << 1;
    /// Empty algorithm set.
    #[inline(always)]
    pub const fn none() -> Self {
        Self(0)
    }
    /// Selects only SHA-256 (`sha-256`).
    #[inline(always)]
    pub const fn sha256() -> Self {
        Self(Self::SHA256_BIT)
    }
    /// Selects only SHA-512 (`sha-512`).
    #[inline(always)]
    pub const fn sha512() -> Self {
        Self(Self::SHA512_BIT)
    }
    /// Selects both SHA-256 and SHA-512 (`sha-256` and `sha-512`).
    #[inline(always)]
    pub const fn both() -> Self {
        Self(Self::SHA256_BIT | Self::SHA512_BIT)
    }
    /// Constructs a set containing a single [`DigestAlgorithm`].
    #[inline(always)]
    pub const fn from_algorithm(alg: DigestAlgorithm) -> Self {
        match alg {
            DigestAlgorithm::Sha256 => Self::sha256(),
            DigestAlgorithm::Sha512 => Self::sha512(),
        }
    }
    /// Enables or disables SHA-256 in the set.
    #[inline]
    pub const fn with_sha256(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::SHA256_BIT)
        } else {
            Self(self.0 & !Self::SHA256_BIT)
        }
    }
    /// Enables or disables SHA-512 in the set.
    #[inline]
    pub const fn with_sha512(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::SHA512_BIT)
        } else {
            Self(self.0 & !Self::SHA512_BIT)
        }
    }
    /// Returns `true` if `alg` is selected.
    #[inline(always)]
    pub const fn contains(self, alg: DigestAlgorithm) -> bool {
        let bit = match alg {
            DigestAlgorithm::Sha256 => Self::SHA256_BIT,
            DigestAlgorithm::Sha512 => Self::SHA512_BIT,
        };
        (self.0 & bit) != 0
    }
    /// Returns `true` if no algorithms are selected.
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}
/// Target RFC 9530 HTTP header/trailer field kind.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestHeaderKind {
    /// RFC 9530 §2 `Content-Digest` (integrity over wire-encoded content bytes).
    ContentDigest,
    /// RFC 9530 §3 `Repr-Digest` (integrity over decoded representation bytes).
    ReprDigest,
    /// `Unencoded-Digest` (integrity over unencoded content bytes prior to `Content-Encoding`).
    UnencodedDigest,
}
impl DigestHeaderKind {
    /// Returns the canonical HTTP/1.1 header/trailer field name (`b"Content-Digest"`, `b"Repr-Digest"`, or `b"Unencoded-Digest"`).
    #[inline(always)]
    pub const fn header_name(self) -> &'static [u8] {
        match self {
            Self::ContentDigest => b"Content-Digest",
            Self::ReprDigest => b"Repr-Digest",
            Self::UnencodedDigest => b"Unencoded-Digest",
        }
    }
    /// Returns the lowercase HTTP/2 & HTTP/3 header/trailer field name (`b"content-digest"`, `b"repr-digest"`, or `b"unencoded-digest"`).
    #[inline(always)]
    pub const fn lowercase_name(self) -> &'static [u8] {
        match self {
            Self::ContentDigest => b"content-digest",
            Self::ReprDigest => b"repr-digest",
            Self::UnencodedDigest => b"unencoded-digest",
        }
    }
}
#[inline]
fn scan_want_weights<'a>(iter: impl Iterator<Item = marbhttp_header_secure::digest::DigestPreference<'a>>) -> (u8, u8) {
    let (mut p256, mut p512) = (0u8, 0u8);
    for pref in iter {
        if pref.algorithm == b"sha-256" {
            p256 = pref.weight;
        } else if pref.algorithm == b"sha-512" {
            p512 = pref.weight;
        }
    }
    (p256, p512)
}
#[inline(always)]
fn negotiate_from_weights(p256: u8, p512: u8) -> Option<DigestAlgorithm> {
    if p256 == 0 && p512 == 0 {
        None
    } else if p512 > p256 {
        Some(DigestAlgorithm::Sha512)
    } else {
        Some(DigestAlgorithm::Sha256)
    }
}
#[inline(always)]
fn negotiate_all_from_weights(p256: u8, p512: u8) -> DigestAlgorithms {
    DigestAlgorithms::none().with_sha256(p256 > 0).with_sha512(p512 > 0)
}
/// Selects the highest-preference supported algorithm (`sha-256` or `sha-512`) from a parsed `Want-Content-Digest` header.
///
/// Entries with preference weight `0` are excluded per RFC 9530 §4; ties prefer `sha-256`.
#[inline]
pub fn negotiate_want_content_digest(want: &WantContentDigest<'_>) -> Option<DigestAlgorithm> {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_from_weights(p256, p512)
}
/// Selects the highest-preference supported algorithm (`sha-256` or `sha-512`) from a parsed `Want-Repr-Digest` header.
///
/// Entries with preference weight `0` are excluded per RFC 9530 §4; ties prefer `sha-256`.
#[inline]
pub fn negotiate_want_repr_digest(want: &WantReprDigest<'_>) -> Option<DigestAlgorithm> {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_from_weights(p256, p512)
}
/// Returns all supported algorithms (`sha-256` and/or `sha-512`) requested with non-zero weight in `Want-Content-Digest`.
#[inline]
pub fn negotiate_want_content_digests(want: &WantContentDigest<'_>) -> DigestAlgorithms {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_all_from_weights(p256, p512)
}
/// Returns all supported algorithms (`sha-256` and/or `sha-512`) requested with non-zero weight in `Want-Repr-Digest`.
#[inline]
pub fn negotiate_want_repr_digests(want: &WantReprDigest<'_>) -> DigestAlgorithms {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_all_from_weights(p256, p512)
}
/// Selects the highest-preference supported algorithm (`sha-256` or `sha-512`) from a parsed `Want-Unencoded-Digest` header.
///
/// Entries with preference weight `0` are excluded; ties prefer `sha-256`.
#[inline]
pub fn negotiate_want_unencoded_digest(want: &WantUnencodedDigest<'_>) -> Option<DigestAlgorithm> {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_from_weights(p256, p512)
}
/// Returns all supported algorithms (`sha-256` and/or `sha-512`) requested with non-zero weight in `Want-Unencoded-Digest`.
#[inline]
pub fn negotiate_want_unencoded_digests(want: &WantUnencodedDigest<'_>) -> DigestAlgorithms {
    let (p256, p512) = scan_want_weights(want.iter());
    negotiate_all_from_weights(p256, p512)
}
/// Constant-time encodes a raw 32-byte SHA-256 digest into 44 padded standard Base64 bytes.
#[inline]
pub fn encode_sha256_base64(digest: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    let _ = base64::encode_standard(digest, &mut out);
    out
}
/// Constant-time encodes a raw 64-byte SHA-512 digest into 88 padded standard Base64 bytes.
#[inline]
pub fn encode_sha512_base64(digest: &[u8; 64]) -> [u8; 88] {
    let mut out = [0u8; 88];
    let _ = base64::encode_standard(digest, &mut out);
    out
}
#[inline(always)]
fn write_sfv_entry<const N: usize>(prefix: &[u8; 9], digest: &[u8], dst: &mut [u8]) -> usize {
    dst[..9].copy_from_slice(prefix);
    let _ = base64::encode_standard(digest, &mut dst[9..N - 1]);
    dst[N - 1] = b':';
    N
}
#[inline]
fn encode_sfv_entry<const N: usize, S: ByteSink + ?Sized>(prefix: &[u8; 9], digest: &[u8], out: &mut S) -> Result<usize, DigestError> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(N)
    {
        return Ok(write_sfv_entry::<N>(prefix, digest, dst));
    }
    let mut buf = [0u8; N];
    write_sfv_entry::<N>(prefix, digest, &mut buf);
    out.try_extend_from_slice(&buf)?;
    Ok(N)
}
/// Formats a single SHA-256 digest as an RFC 9530 SFV dictionary (`sha-256=:...:`) into `out`.
#[inline]
pub fn encode_digest_sha256<S: ByteSink + ?Sized>(digest: &[u8; 32], out: &mut S) -> Result<usize, DigestError> {
    encode_sfv_entry::<54, _>(b"sha-256=:", digest, out)
}
/// Formats a single SHA-512 digest as an RFC 9530 SFV dictionary (`sha-512=:...:`) into `out`.
#[inline]
pub fn encode_digest_sha512<S: ByteSink + ?Sized>(digest: &[u8; 64], out: &mut S) -> Result<usize, DigestError> {
    encode_sfv_entry::<98, _>(b"sha-512=:", digest, out)
}
/// Finalized digest bytes produced by [`BodyDigestHasher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ComputedDigests {
    sha256: Option<[u8; 32]>,
    sha512: Option<[u8; 64]>,
}
impl ComputedDigests {
    /// Maximum encoded RFC 9530 SFV dictionary length when both `sha-256` and `sha-512` are present (`154` bytes).
    pub const MAX_SFV_LEN: usize = 54 + 2 + 98;
    /// Returns the computed SHA-256 digest bytes, if SHA-256 was enabled.
    #[inline(always)]
    pub const fn sha256(&self) -> Option<&[u8; 32]> {
        self.sha256.as_ref()
    }
    /// Returns the computed SHA-512 digest bytes, if SHA-512 was enabled.
    #[inline(always)]
    pub const fn sha512(&self) -> Option<&[u8; 64]> {
        self.sha512.as_ref()
    }
    /// Returns `true` if no digests were computed.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.sha256.is_none() && self.sha512.is_none()
    }
    #[inline(always)]
    const fn sfv_len(&self) -> usize {
        match (self.sha256.is_some(), self.sha512.is_some()) {
            (true, false) => 54,
            (false, true) => 98,
            (true, true) => Self::MAX_SFV_LEN,
            (false, false) => 0,
        }
    }
    #[inline(always)]
    fn write_sfv_into(&self, dst: &mut [u8]) -> usize {
        let mut pos = 0usize;
        if let Some(ref d256) = self.sha256 {
            pos += write_sfv_entry::<54>(b"sha-256=:", d256, &mut dst[pos..]);
        }
        if let Some(ref d512) = self.sha512 {
            if pos > 0 {
                dst[pos..pos + 2].copy_from_slice(b", ");
                pos += 2;
            }
            pos += write_sfv_entry::<98>(b"sha-512=:", d512, &mut dst[pos..]);
        }
        pos
    }
    /// Encodes all computed digests as an RFC 9530 SFV dictionary into `out`.
    #[inline]
    pub fn encode_sfv<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(needed)
        {
            return Ok(self.write_sfv_into(dst));
        }
        let mut buf = [0u8; Self::MAX_SFV_LEN];
        self.write_sfv_into(&mut buf[..needed]);
        out.try_extend_from_slice(&buf[..needed])?;
        Ok(needed)
    }
    /// Formats all computed digests as an RFC 9530 SFV dictionary into `buf`, returning bytes written.
    #[inline]
    pub fn format_sfv(&self, buf: &mut [u8]) -> Result<usize, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        if buf.len() < needed {
            return Err(DigestError::Overflow);
        }
        Ok(self.write_sfv_into(&mut buf[..needed]))
    }
    /// Formats all computed digests as an owned RFC 9530 SFV dictionary byte vector.
    #[cfg(feature = "alloc")]
    pub fn to_sfv_vec(&self) -> Result<Vec<u8>, DigestError> {
        let needed = self.sfv_len();
        if needed == 0 {
            return Err(DigestError::Empty);
        }
        let mut out = Vec::with_capacity(needed);
        self.encode_sfv(&mut out)?;
        Ok(out)
    }
    /// Formats all computed digests as an owned RFC 9530 SFV dictionary UTF-8 string.
    #[cfg(feature = "alloc")]
    pub fn to_sfv_string(&self) -> Result<String, DigestError> {
        let bytes = self.to_sfv_vec()?;
        String::from_utf8(bytes).map_err(|_| DigestError::InvalidDigestValue)
    }
    /// Formats all computed digests into an owned `(header_name, header_value)` trailer pair.
    #[cfg(feature = "alloc")]
    pub fn to_trailer_pair(&self, kind: DigestHeaderKind) -> Result<(Vec<u8>, Vec<u8>), DigestError> {
        Ok((kind.header_name().to_vec(), self.to_sfv_vec()?))
    }
}
/// Multi-algorithm streaming RFC 9530 body hasher updating SHA-256 and/or SHA-512 in a single pass.
#[derive(Clone, Debug)]
pub struct BodyDigestHasher {
    algorithms: DigestAlgorithms,
    sha256: Option<Sha256>,
    sha512: Option<Sha512>,
}
impl BodyDigestHasher {
    /// Creates a new multi-algorithm streaming body hasher for `algorithms`.
    #[inline(always)]
    pub const fn new(algorithms: DigestAlgorithms) -> Self {
        Self { algorithms, sha256: if algorithms.contains(DigestAlgorithm::Sha256) { Some(Sha256::new()) } else { None }, sha512: if algorithms.contains(DigestAlgorithm::Sha512) { Some(Sha512::new()) } else { None } }
    }
    /// Creates a SHA-256-only streaming body hasher.
    #[inline(always)]
    pub const fn sha256() -> Self {
        Self::new(DigestAlgorithms::sha256())
    }
    /// Creates a SHA-512-only streaming body hasher.
    #[inline(always)]
    pub const fn sha512() -> Self {
        Self::new(DigestAlgorithms::sha512())
    }
    /// Returns the configured [`DigestAlgorithms`] set.
    #[inline(always)]
    pub const fn algorithms(&self) -> DigestAlgorithms {
        self.algorithms
    }
    /// Feeds `data` into every enabled hasher in a single pass.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        if let Some(ref mut h) = self.sha256 {
            h.update(data);
        }
        if let Some(ref mut h) = self.sha512 {
            h.update(data);
        }
    }
    /// Resets all enabled hashers while keeping the configured algorithm set.
    #[inline]
    pub fn reset(&mut self) {
        if let Some(ref mut h) = self.sha256 {
            h.reset();
        }
        if let Some(ref mut h) = self.sha512 {
            h.reset();
        }
    }
    /// Finalizes all enabled hashers and returns [`ComputedDigests`].
    #[inline]
    pub fn finalize(self) -> ComputedDigests {
        ComputedDigests { sha256: self.sha256.map(Sha256::finalize), sha512: self.sha512.map(Sha512::finalize) }
    }
}
#[cfg(feature = "alloc")]
type OwnedTrailers = Vec<(Vec<u8>, Vec<u8>)>;
#[cfg(feature = "alloc")]
fn digest_body_on_data(state: &mut (BodyDigestHasher, DigestHeaderKind), chunk: &[u8]) {
    state.0.update(chunk);
}
#[cfg(feature = "alloc")]
fn digest_body_finish((hasher, kind): (BodyDigestHasher, DigestHeaderKind)) -> Option<OwnedTrailers> {
    let computed = hasher.finalize();
    computed.to_trailer_pair(kind).ok().map(|pair| alloc::vec![pair])
}
#[cfg(feature = "alloc")]
type DigestBodyState = (BodyDigestHasher, DigestHeaderKind);
#[cfg(feature = "alloc")]
type DigestBodyOnData = fn(&mut DigestBodyState, &[u8]);
#[cfg(feature = "alloc")]
type DigestBodyFinish = fn(DigestBodyState) -> Option<OwnedTrailers>;
/// Single-pass streaming [`Body`] combinator built on [`WithDeferredTrailers`] that computes
/// RFC 9530 `Content-Digest` or `Repr-Digest` trailers at EOF without buffering the payload.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct DigestBody<B> {
    inner: WithDeferredTrailers<B, DigestBodyState, DigestBodyOnData, DigestBodyFinish>,
}
#[cfg(feature = "alloc")]
impl<B> DigestBody<B> {
    /// Wraps `inner` to hash streamed chunks and emit an RFC 9530 trailer of `kind` at EOF.
    #[inline]
    pub fn new(inner: B, kind: DigestHeaderKind, algorithms: DigestAlgorithms) -> Self {
        Self { inner: WithDeferredTrailers::new(inner, (BodyDigestHasher::new(algorithms), kind), digest_body_on_data, digest_body_finish) }
    }
    /// Wraps `inner` to emit an RFC 9530 `Content-Digest` trailer for `algorithms` at EOF.
    #[inline]
    pub fn content_digest(inner: B, algorithms: DigestAlgorithms) -> Self {
        Self::new(inner, DigestHeaderKind::ContentDigest, algorithms)
    }
    /// Wraps `inner` to emit an RFC 9530 `Repr-Digest` trailer for `algorithms` at EOF.
    #[inline]
    pub fn repr_digest(inner: B, algorithms: DigestAlgorithms) -> Self {
        Self::new(inner, DigestHeaderKind::ReprDigest, algorithms)
    }
    /// Wraps `inner` to emit a SHA-256 `Content-Digest` trailer at EOF.
    #[inline]
    pub fn sha256_content_digest(inner: B) -> Self {
        Self::content_digest(inner, DigestAlgorithms::sha256())
    }
    /// Wraps `inner` to emit a SHA-512 `Content-Digest` trailer at EOF.
    #[inline]
    pub fn sha512_content_digest(inner: B) -> Self {
        Self::content_digest(inner, DigestAlgorithms::sha512())
    }
    /// Wraps `inner` to emit a SHA-256 `Repr-Digest` trailer at EOF.
    #[inline]
    pub fn sha256_repr_digest(inner: B) -> Self {
        Self::repr_digest(inner, DigestAlgorithms::sha256())
    }
    /// Wraps `inner` to emit a SHA-512 `Repr-Digest` trailer at EOF.
    #[inline]
    pub fn sha512_repr_digest(inner: B) -> Self {
        Self::repr_digest(inner, DigestAlgorithms::sha512())
    }
    /// Wraps `inner` to emit an `Unencoded-Digest` trailer for `algorithms` at EOF.
    #[inline]
    pub fn unencoded_digest(inner: B, algorithms: DigestAlgorithms) -> Self {
        Self::new(inner, DigestHeaderKind::UnencodedDigest, algorithms)
    }
    /// Wraps `inner` to emit a SHA-256 `Unencoded-Digest` trailer at EOF.
    #[inline]
    pub fn sha256_unencoded_digest(inner: B) -> Self {
        Self::unencoded_digest(inner, DigestAlgorithms::sha256())
    }
    /// Wraps `inner` to emit a SHA-512 `Unencoded-Digest` trailer at EOF.
    #[inline]
    pub fn sha512_unencoded_digest(inner: B) -> Self {
        Self::unencoded_digest(inner, DigestAlgorithms::sha512())
    }
    /// Returns a shared reference to the wrapped body.
    #[inline(always)]
    pub const fn inner(&self) -> &B {
        self.inner.get_ref()
    }
    /// Returns a mutable reference to the wrapped body.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut B {
        self.inner.get_mut()
    }
    /// Consumes this combinator and returns the wrapped body.
    #[inline(always)]
    pub fn into_inner(self) -> B {
        self.inner.into_inner()
    }
}
#[cfg(feature = "alloc")]
impl<B> Body for DigestBody<B>
where
    B: Body,
    B::Data: AsRef<[u8]>,
    B::Trailers: MergeTrailers<OwnedTrailers>,
{
    type Data = B::Data;
    type Trailers = <B::Trailers as MergeTrailers<OwnedTrailers>>::Output;
    type Error = B::Error;
    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        self.inner.next_frame()
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
#[cfg(feature = "std")]
macro_rules! impl_digest_io_common {
    ($name:ident<$t:ident>, $noun:literal) => {
        impl<$t> $name<$t> {
            #[doc = concat!("Wraps `inner` with a [`BodyDigestHasher`] configured for `algorithms`.")]
            #[inline(always)]
            pub const fn new(inner: $t, algorithms: DigestAlgorithms) -> Self {
                Self { inner, hasher: BodyDigestHasher::new(algorithms) }
            }
            #[doc = concat!("Wraps `inner` with a SHA-256 streaming ", $noun, ".")]
            #[inline(always)]
            pub const fn sha256(inner: $t) -> Self {
                Self::new(inner, DigestAlgorithms::sha256())
            }
            #[doc = concat!("Wraps `inner` with a SHA-512 streaming ", $noun, ".")]
            #[inline(always)]
            pub const fn sha512(inner: $t) -> Self {
                Self::new(inner, DigestAlgorithms::sha512())
            }
            #[doc = concat!("Returns a shared reference to the underlying ", $noun, ".")]
            #[inline(always)]
            pub const fn inner(&self) -> &$t {
                &self.inner
            }
            #[doc = concat!("Returns a mutable reference to the underlying ", $noun, ".")]
            #[inline(always)]
            pub const fn inner_mut(&mut self) -> &mut $t {
                &mut self.inner
            }
            #[doc = "Returns a shared reference to the streaming hasher."]
            #[inline(always)]
            pub const fn hasher(&self) -> &BodyDigestHasher {
                &self.hasher
            }
            #[doc = concat!("Consumes this ", $noun, " and returns the underlying ", $noun, " without finalizing the digest.")]
            #[inline(always)]
            pub fn into_inner(self) -> $t {
                self.inner
            }
            #[doc = concat!("Consumes this ", $noun, " and returns `(inner, computed_digests)`.")]
            #[inline]
            pub fn finalize(self) -> ($t, ComputedDigests) {
                (self.inner, self.hasher.finalize())
            }
        }
    };
}
/// Streaming `std::io::Read` adapter computing RFC 9530 digests in a single pass as bytes are read.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct DigestReader<R> {
    inner: R,
    hasher: BodyDigestHasher,
}
#[cfg(feature = "std")]
impl_digest_io_common!(DigestReader<R>, "reader");
#[cfg(feature = "std")]
#[inline]
fn update_io_slices<B: core::ops::Deref<Target = [u8]>>(hasher: &mut BodyDigestHasher, bufs: &[B], mut rem: usize) {
    for b in bufs {
        if rem == 0 {
            break;
        }
        let slice: &[u8] = b;
        let take = rem.min(slice.len());
        if take > 0 {
            hasher.update(&slice[..take]);
            rem -= take;
        }
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read> std::io::Read for DigestReader<R> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
    #[inline]
    fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize> {
        let n = self.inner.read_vectored(bufs)?;
        update_io_slices(&mut self.hasher, bufs, n);
        Ok(n)
    }
}
/// Streaming `std::io::Write` adapter computing RFC 9530 digests in a single pass as bytes are written.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct DigestWriter<W> {
    inner: W,
    hasher: BodyDigestHasher,
}
#[cfg(feature = "std")]
impl_digest_io_common!(DigestWriter<W>, "writer");
#[cfg(feature = "std")]
impl<W: std::io::Write> std::io::Write for DigestWriter<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
    #[inline]
    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        let n = self.inner.write_vectored(bufs)?;
        update_io_slices(&mut self.hasher, bufs, n);
        Ok(n)
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
