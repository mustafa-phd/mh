//! Constant-time, `no_std`-compatible RFC 9530 HTTP body digest verification (`Content-Digest` / `Repr-Digest`).
//!
//! ```rust
//! use marbhttp_body::digest::Sha256;
//! use marbhttp_body_secure::digest::{DigestVerifier, VerifyDigestBody};
//! use marbhttp_body_secure::{Body, BodyFrame, Full};
//! use marbhttp_header_secure::digest::ContentDigest;
//!
//! let hdr = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
//! let mut body = VerifyDigestBody::from_content_digest(Full::new(b"hello".as_slice()), &hdr).unwrap();
//! let Some(BodyFrame::Data(chunk)) = body.next_frame().unwrap() else { unreachable!() };
//! assert_eq!(chunk, b"hello");
//! assert_eq!(body.next_frame().unwrap(), None);
//!
//! let mut v = DigestVerifier::from_content_digest(&hdr).unwrap();
//! v.update(b"hello");
//! assert_eq!(v.verify(), Ok(()));
//! assert_eq!(Sha256::digest(b"hello").len(), 32);
//! ```

use core::fmt;

use marbhttp_body::body::{Body, BodyFrame, NextFrame};
use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithm, DigestAlgorithms};
use marbhttp_body::SizeHint;
use marbhttp_header_secure::digest::{ContentDigest, DigestEntry, ReprDigest};

const B64_DEC_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 26 {
        t[(b'A' + i) as usize] = i;
        t[(b'a' + i) as usize] = i + 26;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        t[(b'0' + d) as usize] = d + 52;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t
};

/// Errors returned when parsing expected RFC 9530 digests or verifying a streamed body.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestVerifyError {
    /// Header contained no supported cryptographic digest algorithm (`sha-256` or `sha-512`).
    NoSupportedAlgorithm,
    /// Base64 value in the RFC 9530 digest header was malformed.
    InvalidBase64,
    /// Decoded digest byte length did not match the algorithm's required output size.
    InvalidDigestLength,
    /// Computed body digest did not match the expected RFC 9530 header value.
    DigestMismatch,
    /// Underlying body stream errored before RFC 9530 digest verification could complete at EOF.
    StreamAborted,
}

impl fmt::Display for DigestVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            Self::NoSupportedAlgorithm => "RFC 9530 digest header contains no supported algorithm (sha-256 or sha-512)",
            Self::InvalidBase64 => "RFC 9530 digest header contains invalid Base64",
            Self::InvalidDigestLength => "RFC 9530 digest value length does not match algorithm",
            Self::DigestMismatch => "computed body digest does not match RFC 9530 digest header",
            Self::StreamAborted => "underlying body stream aborted before RFC 9530 digest verification completed",
        })
    }
}

impl core::error::Error for DigestVerifyError {}

/// Constant-time byte-slice equality comparison (no early exit on mismatch).
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

fn decode_fixed_digest<const N: usize>(b64: &[u8]) -> Result<[u8; N], DigestVerifyError> {
    if b64.is_empty() {
        return Err(DigestVerifyError::InvalidDigestLength);
    }
    if (b64.len() & 3) != 0 {
        return Err(DigestVerifyError::InvalidBase64);
    }
    let len = b64.len();
    let pad = if b64[len - 1] == b'=' { 1 + usize::from(b64[len - 2] == b'=') } else { 0 };
    let decoded_len = (len >> 2) * 3 - pad;
    if decoded_len != N {
        // Still validate characters before reporting InvalidDigestLength vs InvalidBase64?
        // Note: existing decode_standard_ct returned None when decoded_len > N, then checked pad_len(b64).is_none()
        // which only checks length % 4 == 0 and valid trailing '=' count, reporting InvalidDigestLength.
        // For decoded_len < N, it validated chars first and returned InvalidBase64 on bad char, else InvalidDigestLength.
        if decoded_len > N {
            return Err(DigestVerifyError::InvalidDigestLength);
        }
        let body = &b64[..len - pad];
        let mut bad = 0u8;
        for &c in body {
            bad |= B64_DEC_LUT[usize::from(c)] >> 7;
        }
        if bad != 0 {
            return Err(DigestVerifyError::InvalidBase64);
        }
        if pad == 1 && (B64_DEC_LUT[usize::from(b64[len - 2])] & 0x03) != 0 {
            return Err(DigestVerifyError::InvalidBase64);
        }
        if pad == 2 && (B64_DEC_LUT[usize::from(b64[len - 3])] & 0x0F) != 0 {
            return Err(DigestVerifyError::InvalidBase64);
        }
        return Err(DigestVerifyError::InvalidDigestLength);
    }

    let mut out = [0u8; N];
    let full_quads = (len >> 2) - usize::from(pad > 0);
    let mut bad = 0u8;
    let mut si = 0usize;
    let mut di = 0usize;
    for _ in 0..full_quads {
        let v0 = B64_DEC_LUT[usize::from(b64[si])];
        let v1 = B64_DEC_LUT[usize::from(b64[si + 1])];
        let v2 = B64_DEC_LUT[usize::from(b64[si + 2])];
        let v3 = B64_DEC_LUT[usize::from(b64[si + 3])];
        bad |= (v0 | v1 | v2 | v3) >> 7;
        out[di] = (v0 << 2) | (v1 >> 4);
        out[di + 1] = (v1 << 4) | (v2 >> 2);
        out[di + 2] = (v2 << 6) | v3;
        si += 4;
        di += 3;
    }
    if pad == 1 {
        let v0 = B64_DEC_LUT[usize::from(b64[si])];
        let v1 = B64_DEC_LUT[usize::from(b64[si + 1])];
        let v2 = B64_DEC_LUT[usize::from(b64[si + 2])];
        bad |= (v0 | v1 | v2) >> 7;
        if (v2 & 0x03) != 0 {
            return Err(DigestVerifyError::InvalidBase64);
        }
        out[di] = (v0 << 2) | (v1 >> 4);
        out[di + 1] = (v1 << 4) | (v2 >> 2);
    } else if pad == 2 {
        let v0 = B64_DEC_LUT[usize::from(b64[si])];
        let v1 = B64_DEC_LUT[usize::from(b64[si + 1])];
        bad |= (v0 | v1) >> 7;
        if (v1 & 0x0F) != 0 {
            return Err(DigestVerifyError::InvalidBase64);
        }
        out[di] = (v0 << 2) | (v1 >> 4);
    }
    if bad != 0 {
        return Err(DigestVerifyError::InvalidBase64);
    }
    Ok(out)
}

/// Constant-time, `no_std` streaming RFC 9530 body digest verifier supporting `sha-256` and `sha-512`.
#[derive(Clone, Debug)]
pub struct DigestVerifier {
    expected_sha256: Option<[u8; 32]>,
    expected_sha512: Option<[u8; 64]>,
    hasher: BodyDigestHasher,
}

impl DigestVerifier {
    /// Builds a verifier from a parsed RFC 9530 `Content-Digest` header.
    #[inline]
    pub fn from_content_digest(header: &ContentDigest<'_>) -> Result<Self, DigestVerifyError> {
        Self::from_entries(header.iter())
    }

    /// Builds a verifier from a parsed RFC 9530 `Repr-Digest` header.
    #[inline]
    pub fn from_repr_digest(header: &ReprDigest<'_>) -> Result<Self, DigestVerifyError> {
        Self::from_entries(header.iter())
    }

    /// Builds a verifier from an iterator of [`DigestEntry`] items.
    ///
    /// Follows RFC 9651 §3.2 dictionary semantics (the last entry for a repeated key wins).
    /// Unsupported or legacy algorithms are ignored as long as at least one supported
    /// algorithm (`sha-256` or `sha-512`) is present.
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = DigestEntry<'a>>) -> Result<Self, DigestVerifyError> {
        let mut raw_sha256: Option<&'a [u8]> = None;
        let mut raw_sha512: Option<&'a [u8]> = None;
        for entry in entries {
            match DigestAlgorithm::from_sfv_key(entry.algorithm) {
                Some(DigestAlgorithm::Sha256) => raw_sha256 = Some(entry.value),
                Some(DigestAlgorithm::Sha512) => raw_sha512 = Some(entry.value),
                _ => {}
            }
        }
        let expected_sha256 = match raw_sha256 {
            Some(v) => Some(decode_fixed_digest::<32>(v)?),
            None => None,
        };
        let expected_sha512 = match raw_sha512 {
            Some(v) => Some(decode_fixed_digest::<64>(v)?),
            None => None,
        };
        let algs = DigestAlgorithms::none().with_sha256(expected_sha256.is_some()).with_sha512(expected_sha512.is_some());
        if algs.is_empty() {
            return Err(DigestVerifyError::NoSupportedAlgorithm);
        }
        Ok(Self { expected_sha256, expected_sha512, hasher: BodyDigestHasher::new(algs) })
    }

    /// Returns the set of algorithms being verified.
    #[inline(always)]
    pub const fn algorithms(&self) -> DigestAlgorithms {
        self.hasher.algorithms()
    }

    /// Feeds streamed payload bytes into every active verifier hasher.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Resets the internal streaming hashers while preserving the expected digest values.
    #[inline]
    pub fn reset(&mut self) {
        self.hasher.reset();
    }

    /// Finalizes all active hashers and compares computed digests against expected values in constant time.
    pub fn verify(self) -> Result<(), DigestVerifyError> {
        let computed = self.hasher.finalize();
        let mut ok = true;
        if let (Some(expected), Some(actual)) = (self.expected_sha256, computed.sha256()) {
            ok &= constant_time_eq(actual, &expected);
        }
        if let (Some(expected), Some(actual)) = (self.expected_sha512, computed.sha512()) {
            ok &= constant_time_eq(actual, &expected);
        }
        if ok {
            Ok(())
        } else {
            Err(DigestVerifyError::DigestMismatch)
        }
    }
}

/// Error returned by [`VerifyDigestBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerifyDigestBodyError<E> {
    /// Underlying [`Body`] error.
    Inner(E),
    /// Constant-time RFC 9530 digest verification failure at EOF.
    Digest(DigestVerifyError),
}

impl<E: fmt::Display> fmt::Display for VerifyDigestBodyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(e) => fmt::Display::fmt(e, f),
            Self::Digest(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for VerifyDigestBodyError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Inner(e) => Some(e),
            Self::Digest(e) => Some(e),
        }
    }
}

impl<E> From<DigestVerifyError> for VerifyDigestBodyError<E> {
    #[inline(always)]
    fn from(e: DigestVerifyError) -> Self {
        Self::Digest(e)
    }
}

/// Streaming, `no_std` [`Body`] combinator verifying streamed data chunks in constant time against
/// an RFC 9530 `Content-Digest` or `Repr-Digest` header at EOF.
#[derive(Clone, Debug)]
pub struct VerifyDigestBody<B> {
    inner: B,
    verifier: Option<DigestVerifier>,
    done: bool,
    latched_err: Option<DigestVerifyError>,
}

impl<B> VerifyDigestBody<B> {
    /// Wraps `inner` with a pre-built [`DigestVerifier`].
    #[inline(always)]
    pub const fn new(inner: B, verifier: DigestVerifier) -> Self {
        Self { inner, verifier: Some(verifier), done: false, latched_err: None }
    }

    /// Wraps `inner` and validates streamed bytes against a parsed RFC 9530 `Content-Digest` header.
    #[inline]
    pub fn from_content_digest(inner: B, header: &ContentDigest<'_>) -> Result<Self, DigestVerifyError> {
        Ok(Self::new(inner, DigestVerifier::from_content_digest(header)?))
    }

    /// Wraps `inner` and validates streamed bytes against a parsed RFC 9530 `Repr-Digest` header.
    #[inline]
    pub fn from_repr_digest(inner: B, header: &ReprDigest<'_>) -> Result<Self, DigestVerifyError> {
        Ok(Self::new(inner, DigestVerifier::from_repr_digest(header)?))
    }

    /// Returns a shared reference to the wrapped body.
    #[inline(always)]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped body.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut B {
        &mut self.inner
    }

    /// Consumes this combinator and returns the wrapped body.
    #[inline(always)]
    pub fn into_inner(self) -> B {
        self.inner
    }
}

impl<B> Body for VerifyDigestBody<B>
where
    B: Body,
    B::Data: AsRef<[u8]>,
{
    type Data = B::Data;
    type Trailers = B::Trailers;
    type Error = VerifyDigestBodyError<B::Error>;

    #[inline]
    fn next_frame(&mut self) -> NextFrame<Self::Data, Self::Trailers, Self::Error> {
        if let Some(e) = self.latched_err {
            return Err(VerifyDigestBodyError::Digest(e));
        }
        if self.done {
            return Ok(None);
        }
        match self.inner.next_frame() {
            Ok(Some(BodyFrame::Data(d))) => {
                if let Some(ref mut v) = self.verifier {
                    v.update(d.as_ref());
                }
                Ok(Some(BodyFrame::Data(d)))
            }
            Ok(Some(BodyFrame::Trailers(t))) => Ok(Some(BodyFrame::Trailers(t))),
            Ok(None) => {
                self.done = true;
                if let Some(v) = self.verifier.take()
                    && let Err(e) = v.verify()
                {
                    self.latched_err = Some(e);
                    return Err(VerifyDigestBodyError::Digest(e));
                }
                Ok(None)
            }
            Err(e) => {
                self.verifier = None;
                self.done = true;
                self.latched_err = Some(DigestVerifyError::StreamAborted);
                Err(VerifyDigestBodyError::Inner(e))
            }
        }
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.done && self.latched_err.is_none()
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.done {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}

/// Streaming `std::io::Read` adapter verifying all read bytes in constant time against an RFC 9530
/// `Content-Digest` or `Repr-Digest` header upon reaching EOF.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct VerifyDigestReader<R> {
    inner: R,
    verifier: Option<DigestVerifier>,
    latched_err: Option<DigestVerifyError>,
}

#[cfg(feature = "std")]
impl<R> VerifyDigestReader<R> {
    /// Wraps `inner` with a pre-built [`DigestVerifier`].
    #[inline(always)]
    pub const fn new(inner: R, verifier: DigestVerifier) -> Self {
        Self { inner, verifier: Some(verifier), latched_err: None }
    }

    /// Wraps `inner` and validates read bytes against a parsed RFC 9530 `Content-Digest` header.
    #[inline]
    pub fn from_content_digest(inner: R, header: &ContentDigest<'_>) -> Result<Self, DigestVerifyError> {
        Ok(Self::new(inner, DigestVerifier::from_content_digest(header)?))
    }

    /// Wraps `inner` and validates read bytes against a parsed RFC 9530 `Repr-Digest` header.
    #[inline]
    pub fn from_repr_digest(inner: R, header: &ReprDigest<'_>) -> Result<Self, DigestVerifyError> {
        Ok(Self::new(inner, DigestVerifier::from_repr_digest(header)?))
    }

    /// Returns a shared reference to the underlying reader.
    #[inline(always)]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the underlying reader.
    #[inline(always)]
    pub const fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Consumes this adapter and returns the underlying reader.
    #[inline(always)]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

#[cfg(feature = "std")]
impl<R: std::io::Read> std::io::Read for VerifyDigestReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(e) = self.latched_err {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            if let Some(ref mut v) = self.verifier {
                v.update(&buf[..n]);
            }
            return Ok(n);
        }
        if let Some(v) = self.verifier.take()
            && let Err(e) = v.verify()
        {
            self.latched_err = Some(e);
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        Ok(0)
    }
}
