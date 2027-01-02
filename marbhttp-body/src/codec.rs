//! Streaming compression/decompression codec interfaces with built-in decompression-bomb guards and pure-Rust RFC 1951/1950/1952 decoders.
//!
//! ```rust
//! use marbhttp_body::codec::{BoundedDecoder, DecompressionGuardConfig, IdentityCodec, StreamCodec};
//! let mut dec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(64));
//! let mut out = [0u8; 16];
//! let p = dec.process(b"hello", &mut out, true).unwrap();
//! assert_eq!((&out[..p.produced], p.finished), (b"hello".as_slice(), true));
//! ```

use marbhttp_header_secure::bail_if;

define_body_error!(
    #[doc = "Errors returned by streaming compression/decompression codecs and decompression-bomb guards."]
    CodecError {
        DecompressedTooLarge => "decompressed output exceeds maximum byte limit",
        ExpansionRatioExceeded => "decompression expansion ratio exceeds security limit",
        InvalidData => "corrupt or invalid compressed stream",
        ChecksumMismatch => "compressed stream checksum mismatch",
        LengthMismatch => "gzip stream ISIZE length mismatch",
        UnexpectedEof => "compressed stream ended unexpectedly before trailer",
        UnsupportedMethod => "unsupported compression method or header flags",
        AlreadyFinished => "streaming codec already finished",
        UnsupportedEncoding => "unsupported Content-Encoding value",
        EncodingDepthExceeded => "Content-Encoding stacking depth exceeds maximum limit",
    }
);
/// Default maximum number of stacked non-identity `Content-Encoding` layers allowed (`4`).
pub const DEFAULT_MAX_ENCODING_DEPTH: usize = 4;
/// Default maximum RFC 8878 Zstandard history window size in bytes (`8` MiB).
pub const DEFAULT_MAX_ZSTD_WINDOW_BYTES: usize = 8 * 1024 * 1024;
/// Default maximum RFC 7932 Brotli history window size in bytes (`16` MiB).
pub const DEFAULT_MAX_BROTLI_WINDOW_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum cumulative RFC 1952 gzip header metadata bytes allowed (`64` KiB).
pub const DEFAULT_MAX_GZIP_HEADER_BYTES: usize = 64 * 1024;
/// Bitmask controlling which HTTP `Content-Encoding` algorithms are permitted during decompression.
///
/// ```rust
/// use marbhttp_body::codec::{AllowedEncodings, ContentEncoding};
///
/// let only_zstd = AllowedEncodings::none().with_zstd(true);
/// assert!(only_zstd.allows(ContentEncoding::Zstd));
/// assert!(!only_zstd.allows(ContentEncoding::Gzip));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AllowedEncodings(u8);
marbhttp_header_secure::impl_default!(AllowedEncodings => Self::all());
impl AllowedEncodings {
    const IDENTITY_BIT: u8 = 1 << 0;
    const GZIP_BIT: u8 = 1 << 1;
    const DEFLATE_BIT: u8 = 1 << 2;
    const ZSTD_BIT: u8 = 1 << 3;
    const BR_BIT: u8 = 1 << 4;
    const DCB_BIT: u8 = 1 << 5;
    const DCZ_BIT: u8 = 1 << 6;
    const ALL_BITS: u8 = Self::IDENTITY_BIT | Self::GZIP_BIT | Self::DEFLATE_BIT | Self::ZSTD_BIT | Self::BR_BIT | Self::DCB_BIT | Self::DCZ_BIT;
    /// Allows all built-in `Content-Encoding` algorithms (`identity`, `gzip`, `deflate`, `zstd`, `br`, `dcb`, `dcz`).
    pub const fn all() -> Self {
        Self(Self::ALL_BITS)
    }
    /// Allows all `Content-Encoding` algorithms compiled into the current crate build.
    pub const fn supported() -> Self {
        let mut bits = Self::IDENTITY_BIT;
        if cfg!(feature = "deflate") {
            bits |= Self::GZIP_BIT | Self::DEFLATE_BIT;
        }
        if cfg!(feature = "zstd") {
            bits |= Self::ZSTD_BIT | Self::DCZ_BIT;
        }
        if cfg!(feature = "brotli") {
            bits |= Self::BR_BIT | Self::DCB_BIT;
        }
        Self(bits)
    }
    /// Returns the intersection of two [`AllowedEncodings`] masks.
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    /// Disallows all `Content-Encoding` algorithms.
    pub const fn none() -> Self {
        Self(0)
    }
    const fn set_bit(self, bit: u8, allow: bool) -> Self {
        if allow {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }
    /// Enables or disables `identity`.
    pub const fn with_identity(self, allow: bool) -> Self {
        self.set_bit(Self::IDENTITY_BIT, allow)
    }
    /// Enables or disables `gzip` (including the `x-gzip` alias).
    pub const fn with_gzip(self, allow: bool) -> Self {
        self.set_bit(Self::GZIP_BIT, allow)
    }
    /// Enables or disables `deflate`.
    pub const fn with_deflate(self, allow: bool) -> Self {
        self.set_bit(Self::DEFLATE_BIT, allow)
    }
    /// Enables or disables `zstd`.
    pub const fn with_zstd(self, allow: bool) -> Self {
        self.set_bit(Self::ZSTD_BIT, allow)
    }
    /// Enables or disables `br`.
    pub const fn with_br(self, allow: bool) -> Self {
        self.set_bit(Self::BR_BIT, allow)
    }
    /// Enables or disables RFC 9842 `dcb` (Dictionary-Compressed Brotli).
    pub const fn with_dcb(self, allow: bool) -> Self {
        self.set_bit(Self::DCB_BIT, allow)
    }
    /// Enables or disables RFC 9842 `dcz` (Dictionary-Compressed Zstandard).
    pub const fn with_dcz(self, allow: bool) -> Self {
        self.set_bit(Self::DCZ_BIT, allow)
    }
    /// Returns `true` if `enc` is permitted by this allowlist in O(1) time.
    pub const fn allows(self, enc: ContentEncoding) -> bool {
        let bit = match enc {
            ContentEncoding::Identity => Self::IDENTITY_BIT,
            ContentEncoding::Gzip => Self::GZIP_BIT,
            ContentEncoding::Deflate => Self::DEFLATE_BIT,
            ContentEncoding::Zstd => Self::ZSTD_BIT,
            ContentEncoding::Br => Self::BR_BIT,
            ContentEncoding::Dcb => Self::DCB_BIT,
            ContentEncoding::Dcz => Self::DCZ_BIT,
        };
        (self.0 & bit) != 0
    }
}
/// Supported HTTP `Content-Encoding` coding tokens (RFC 9110 §8.4 and RFC 9842).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// No content coding (`identity`).
    Identity,
    /// RFC 1952 gzip compression (`gzip` or `x-gzip`).
    Gzip,
    /// RFC 1950 zlib-wrapped DEFLATE compression (`deflate`, per RFC 9110 §8.4.2).
    Deflate,
    /// RFC 8878 Zstandard compression (`zstd`).
    Zstd,
    /// RFC 7932 Brotli compression (`br`).
    Br,
    /// RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`).
    Dcb,
    /// RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`).
    Dcz,
}
impl ContentEncoding {
    /// Parses a single trimmed `Content-Encoding` coding token case-insensitively.
    pub fn from_token(token: &[u8]) -> Result<Self, CE> {
        if token.eq_ignore_ascii_case(b"identity") {
            Ok(Self::Identity)
        } else if token.eq_ignore_ascii_case(b"gzip") || token.eq_ignore_ascii_case(b"x-gzip") {
            Ok(Self::Gzip)
        } else if token.eq_ignore_ascii_case(b"deflate") {
            Ok(Self::Deflate)
        } else if token.eq_ignore_ascii_case(b"zstd") {
            Ok(Self::Zstd)
        } else if token.eq_ignore_ascii_case(b"br") {
            Ok(Self::Br)
        } else if token.eq_ignore_ascii_case(b"dcb") {
            Ok(Self::Dcb)
        } else if token.eq_ignore_ascii_case(b"dcz") {
            Ok(Self::Dcz)
        } else {
            Err(CE::UnsupportedEncoding)
        }
    }
    /// Returns the canonical lowercase HTTP `Content-Encoding` token (`"identity"`, `"gzip"`, `"deflate"`, `"zstd"`, `"br"`, `"dcb"`, or `"dcz"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Dcb => "dcb",
            Self::Dcz => "dcz",
        }
    }
    /// Returns the `Content-Encoding` header value to emit on HTTP responses, or `None` for [`Self::Identity`].
    pub const fn header_value(self) -> Option<&'static str> {
        if matches!(self, Self::Identity) {
            None
        } else {
            Some(self.as_str())
        }
    }
    /// Returns `true` if this encoding requires an RFC 9842 negotiated shared dictionary (`dcb` or `dcz`).
    pub const fn is_dictionary(self) -> bool {
        matches!(self, Self::Dcb | Self::Dcz)
    }
    /// Returns `true` if this encoding is compiled into the current crate build (`identity` is always supported).
    pub const fn is_supported(self) -> bool {
        match self {
            Self::Identity => true,
            Self::Gzip | Self::Deflate => cfg!(feature = "deflate"),
            Self::Zstd | Self::Dcz => cfg!(feature = "zstd"),
            Self::Br | Self::Dcb => cfg!(feature = "brotli"),
        }
    }
}
define_config_builders!(
    #[doc = "Security limits protecting streaming decoders against decompression bombs (zip bombs)."]
    DecompressionGuardConfig {
        max_output_bytes: u64 = 16 * 1024 * 1024 => with_max_output_bytes : "Maximum cumulative decompressed output bytes allowed (default: 16 MiB).",
        max_expansion_ratio: u32 = 100 => with_max_expansion_ratio : "Maximum output-to-input expansion ratio above `ratio_grace_bytes` (`0` disables ratio enforcement; default: 100).",
        ratio_grace_bytes: u64 = 16 * 1024 => with_ratio_grace_bytes : "Output byte threshold below which expansion ratio is not enforced (default: 16 KiB).",
    }
);
type CE = CodecError;
impl From<core::convert::Infallible> for CodecError {
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}
/// Error yielded when streaming a fallible inner [`crate::Body`] through `CodecBody` or `TranscodeBody`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodecBodyError<E> {
    /// Error produced by the wrapped inner [`crate::Body`].
    Inner(E),
    /// Compression or decompression error reported by the [`StreamCodec`].
    Codec(CodecError),
}
impl<E> CodecBodyError<E> {
    /// Returns `true` if this error originated from the wrapped inner body.
    pub const fn is_inner(&self) -> bool {
        matches!(self, Self::Inner(_))
    }
    /// Returns `true` if this error originated from the streaming codec.
    pub const fn is_codec(&self) -> bool {
        matches!(self, Self::Codec(_))
    }
    /// Returns a reference to the inner body error if this is [`Self::Inner`].
    pub const fn inner_err(&self) -> Option<&E> {
        match self {
            Self::Inner(e) => Some(e),
            Self::Codec(_) => None,
        }
    }
    /// Returns the [`CodecError`] if this is [`Self::Codec`].
    pub const fn codec_err(&self) -> Option<CodecError> {
        match self {
            Self::Inner(_) => None,
            Self::Codec(e) => Some(*e),
        }
    }
    /// Unwraps the inner body error if this is [`Self::Inner`].
    pub fn into_inner_err(self) -> Option<E> {
        match self {
            Self::Inner(e) => Some(e),
            Self::Codec(_) => None,
        }
    }
    /// Unwraps the [`CodecError`] if this is [`Self::Codec`].
    pub fn into_codec_err(self) -> Option<CodecError> {
        match self {
            Self::Inner(_) => None,
            Self::Codec(e) => Some(e),
        }
    }
}
crate::impl_two_variant_error!(CodecBodyError, Inner, Codec(CodecError));
/// Maps an inner [`crate::Body::Error`] type to the error type yielded by `CodecBody` and `TranscodeBody`.
///
/// - Infallible bodies (`core::convert::Infallible`) and [`CodecError`]-yielding bodies map directly to
///   [`CodecError`] with zero wrapping overhead.
/// - Fallible inner bodies map to [`CodecBodyError<Self>`] (flattening nested [`CodecBodyError`] wrappers).
pub trait CodecBodyErrorMap: Sized {
    /// Output error type yielded by `CodecBody` and `TranscodeBody`.
    type Error;
    /// Converts an inner body error into [`Self::Error`].
    fn from_inner(err: Self) -> Self::Error;
    /// Converts a [`CodecError`] into [`Self::Error`].
    fn from_codec(err: CodecError) -> Self::Error;
}
impl CodecBodyErrorMap for core::convert::Infallible {
    type Error = CodecError;
    fn from_inner(err: Self) -> Self::Error {
        match err {}
    }
    fn from_codec(err: CodecError) -> Self::Error {
        err
    }
}
impl CodecBodyErrorMap for CodecError {
    type Error = CodecError;
    fn from_inner(err: Self) -> Self::Error {
        err
    }
    fn from_codec(err: CodecError) -> Self::Error {
        err
    }
}
impl<E> CodecBodyErrorMap for CodecBodyError<E> {
    type Error = CodecBodyError<E>;
    fn from_inner(err: Self) -> Self::Error {
        err
    }
    fn from_codec(err: CodecError) -> Self::Error {
        CodecBodyError::Codec(err)
    }
}
/// Internal helper implementing [`CodecBodyErrorMap`] for fallible error types.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_fallible_codec_body_err {
    (<$g:ident> $ty:ty) => {
        impl<$g> $crate::codec::CodecBodyErrorMap for $ty {
            type Error = $crate::codec::CodecBodyError<Self>;
            fn from_inner(err: Self) -> Self::Error {
                $crate::codec::CodecBodyError::Inner(err)
            }
            fn from_codec(err: $crate::codec::CodecError) -> Self::Error {
                $crate::codec::CodecBodyError::Codec(err)
            }
        }
    };
    ($($ty:ty),+ $(,)?) => {
        $(
            impl $crate::codec::CodecBodyErrorMap for $ty {
                type Error = $crate::codec::CodecBodyError<Self>;
                fn from_inner(err: Self) -> Self::Error {
                    $crate::codec::CodecBodyError::Inner(err)
                }
                fn from_codec(err: $crate::codec::CodecError) -> Self::Error {
                    $crate::codec::CodecBodyError::Codec(err)
                }
            }
        )+
    };
}
impl_fallible_codec_body_err!(crate::BodyError, crate::MultipartError, crate::SseError, crate::FormError, crate::NdjsonError);
#[cfg(feature = "std")]
impl_fallible_codec_body_err!(std::io::Error);
impl_fallible_codec_body_err!(<E> crate::LimitedError<E>);
#[cfg(feature = "alloc")]
impl_fallible_codec_body_err!(<E> crate::MultipartBodyError<E>);
/// Progress returned by a single [`StreamCodec::process`] call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CodecProgress {
    /// Number of bytes consumed from the input slice.
    pub consumed: usize,
    /// Number of bytes written into the output slice.
    pub produced: usize,
    /// Whether the codec has cleanly reached end-of-stream.
    pub finished: bool,
}
fn check_done(input: &[u8]) -> Result<CodecProgress, CE> {
    bail_if!(!input.is_empty(), CE::AlreadyFinished);
    Ok(CodecProgress { consumed: 0, produced: 0, finished: true })
}
/// Byte-oriented streaming compression or decompression codec interface.
pub trait StreamCodec {
    /// Processes as many bytes as possible from `input` into `output`, returning bytes consumed/produced and completion status.
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE>;
    /// Flushes buffered encoder state to a byte-aligned synchronization boundary (such as an RFC 1951 empty stored block `0x00 0x00 0xFF 0xFF`) without terminating the stream.
    ///
    /// Returns [`CodecProgress`] with `consumed == 0`; `finished == true` indicates all bytes up to the sync point have been written into `output` (or the stream is already finished).
    fn sync_flush(&mut self, _output: &mut [u8]) -> Result<CodecProgress, CE> {
        Ok(CodecProgress { consumed: 0, produced: 0, finished: true })
    }
    /// Returns `true` if this codec is a pure pass-through identity codec that copies input bytes unchanged to output.
    fn is_identity(&self) -> bool {
        false
    }
    /// Returns `true` once the codec has cleanly finished its stream.
    fn is_finished(&self) -> bool;
    /// Resets the codec to its initial state for reuse on a new stream.
    fn reset(&mut self);
}
/// Stateful decompression-bomb guard enforcing both cumulative byte ceilings and expansion-ratio bounds.
///
/// Once a limit or ratio error triggers, the error is latched so subsequent calls immediately return the same error until [`Self::reset`] is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecompressionGuard {
    config: DecompressionGuardConfig,
    in_bytes: u64,
    out_bytes: u64,
    latched_err: Option<CE>,
}
impl DecompressionGuard {
    /// Creates a new decompression guard enforcing `config`.
    pub const fn new(config: DecompressionGuardConfig) -> Self {
        Self { config, in_bytes: 0, out_bytes: 0, latched_err: None }
    }
    /// Resets byte counters and any latched error while preserving configuration.
    pub fn reset(&mut self) {
        (self.in_bytes, self.out_bytes, self.latched_err) = (0, 0, None);
    }
    /// Returns a copy of the guard's configuration.
    pub const fn config(&self) -> DecompressionGuardConfig {
        self.config
    }
    /// Returns cumulative compressed input bytes recorded so far.
    pub const fn in_bytes(&self) -> u64 {
        self.in_bytes
    }
    /// Returns cumulative decompressed output bytes recorded so far.
    pub const fn out_bytes(&self) -> u64 {
        self.out_bytes
    }
    /// Returns the latched limit/ratio error if this guard has previously rejected the stream.
    pub const fn latched_error(&self) -> Option<CE> {
        self.latched_err
    }
    /// Records `consumed` input bytes and `produced` output bytes, returning an error if any limit is exceeded.
    pub fn record(&mut self, consumed: usize, produced: usize) -> Result<(), CE> {
        if let Some(err) = self.latched_err {
            return Err(err);
        }
        (self.in_bytes, self.out_bytes) = (self.in_bytes.saturating_add(consumed as u64), self.out_bytes.saturating_add(produced as u64));
        if self.out_bytes > self.config.max_output_bytes {
            self.latched_err = Some(CE::DecompressedTooLarge);
            return Err(CE::DecompressedTooLarge);
        }
        if self.config.max_expansion_ratio > 0
            && self.out_bytes > self.config.ratio_grace_bytes
            && self.out_bytes > self.in_bytes.max(1).saturating_mul(self.config.max_expansion_ratio as u64).saturating_add(self.config.ratio_grace_bytes)
        {
            self.latched_err = Some(CE::ExpansionRatioExceeded);
            return Err(CE::ExpansionRatioExceeded);
        }
        Ok(())
    }
    fn max_safe_out_cap(&self, pending_in: usize) -> usize {
        let rem_abs = self.config.max_output_bytes.saturating_sub(self.out_bytes).saturating_add(1);
        let rem = if self.config.max_expansion_ratio > 0 {
            let allowed = self.in_bytes.saturating_add(pending_in as u64).max(1).saturating_mul(self.config.max_expansion_ratio as u64).saturating_add(self.config.ratio_grace_bytes);
            rem_abs.min(allowed.saturating_sub(self.out_bytes).saturating_add(1))
        } else {
            rem_abs
        };
        rem.min(usize::MAX as u64) as usize
    }
}
/// Zero-cost pass-through [`StreamCodec`] copying input bytes directly to output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityCodec {
    finished: bool,
}
impl IdentityCodec {
    /// Creates a new identity codec.
    pub const fn new() -> Self {
        Self { finished: false }
    }
}
impl StreamCodec for IdentityCodec {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if self.finished {
            return check_done(input);
        }
        let n = input.len().min(output.len());
        if n > 0 {
            output[..n].copy_from_slice(&input[..n]);
        }
        let done = is_eof && n == input.len();
        if done {
            self.finished = true;
        }
        Ok(CodecProgress { consumed: n, produced: n, finished: done })
    }
    fn is_identity(&self) -> bool {
        true
    }
    fn is_finished(&self) -> bool {
        self.finished
    }
    fn reset(&mut self) {
        self.finished = false;
    }
}
/// Wraps any [`StreamCodec`] with a [`DecompressionGuard`] enforcing cumulative output and expansion-ratio limits.
#[derive(Clone, Debug)]
pub struct BoundedDecoder<C> {
    inner: C,
    guard: DecompressionGuard,
}
impl<C> BoundedDecoder<C> {
    /// Wraps `inner` with a decompression guard enforcing `config`.
    pub const fn new(inner: C, config: DecompressionGuardConfig) -> Self {
        Self { inner, guard: DecompressionGuard::new(config) }
    }
    /// Returns a shared reference to the inner codec.
    pub const fn inner(&self) -> &C {
        &self.inner
    }
    /// Returns a mutable reference to the inner codec.
    pub const fn inner_mut(&mut self) -> &mut C {
        &mut self.inner
    }
    /// Returns a shared reference to the [`DecompressionGuard`].
    pub const fn guard(&self) -> &DecompressionGuard {
        &self.guard
    }
    /// Consumes this wrapper and returns the inner codec.
    pub fn into_inner(self) -> C {
        self.inner
    }
}
impl DecompressionGuard {
    fn guard_step(&mut self, in_len: usize, output: &mut [u8], f: impl FnOnce(&mut [u8]) -> Result<CodecProgress, CE>) -> Result<CodecProgress, CE> {
        if let Some(err) = self.latched_error() {
            return Err(err);
        }
        let cap = self.max_safe_out_cap(in_len).min(output.len());
        let p = f(&mut output[..cap])?;
        self.record(p.consumed, p.produced)?;
        Ok(p)
    }
}
impl<C: StreamCodec> StreamCodec for BoundedDecoder<C> {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        self.guard.guard_step(input.len(), output, |o| self.inner.process(input, o, is_eof))
    }
    fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
        self.guard.guard_step(0, output, |o| self.inner.sync_flush(o))
    }
    fn is_finished(&self) -> bool {
        self.guard.latched_error().is_none() && self.inner.is_finished()
    }
    fn reset(&mut self) {
        self.inner.reset();
        self.guard.reset();
    }
}
pub(crate) use marbhttp_header_secure::Aligned64;
static CRC32_TABLES: Aligned64<[[u32; 256]; 8]> = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    Aligned64(tables)
};
const fn gf2_matrix_times_const(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[i];
        }
        vec >>= 1;
        i += 1;
    }
    sum
}
const fn gf2_matrix_square(mat: &[u32; 32]) -> [u32; 32] {
    let mut out = [0u32; 32];
    let mut n = 0usize;
    while n < 32 {
        out[n] = gf2_matrix_times_const(mat, mat[n]);
        n += 1;
    }
    out
}
const fn build_crc32_fold_nib(squares: usize) -> [[u32; 16]; 8] {
    let mut m = [0u32; 32];
    m[0] = 0xEDB8_8320;
    let mut row = 1u32;
    let mut i = 1usize;
    while i < 32 {
        m[i] = row;
        row <<= 1;
        i += 1;
    }
    let mut s = 0usize;
    while s < squares {
        m = gf2_matrix_square(&m);
        s += 1;
    }
    let mut lut = [[0u32; 16]; 8];
    let mut nib = 0usize;
    while nib < 8 {
        let mut v = 0usize;
        while v < 16 {
            lut[nib][v] = gf2_matrix_times_const(&m, (v as u32) << (nib * 4));
            v += 1;
        }
        nib += 1;
    }
    lut
}
// 3 squares -> 8 bits (1 byte); 9 -> 64B, 11 -> 256B, 13 -> 1024B.
static CRC32_COMBINE_64_NIB: Aligned64<[[u32; 16]; 8]> = Aligned64(build_crc32_fold_nib(9));
static CRC32_COMBINE_256_NIB: Aligned64<[[u32; 16]; 8]> = Aligned64(build_crc32_fold_nib(11));
static CRC32_COMBINE_1024_NIB: Aligned64<[[u32; 16]; 8]> = Aligned64(build_crc32_fold_nib(13));
#[inline(always)]
fn crc32_fold_lut(vec: u32, lut: &[[u32; 16]; 8]) -> u32 {
    ((lut[0][(vec & 0xF) as usize] ^ lut[1][((vec >> 4) & 0xF) as usize]) ^ (lut[2][((vec >> 8) & 0xF) as usize] ^ lut[3][((vec >> 12) & 0xF) as usize]))
        ^ ((lut[4][((vec >> 16) & 0xF) as usize] ^ lut[5][((vec >> 20) & 0xF) as usize]) ^ (lut[6][((vec >> 24) & 0xF) as usize] ^ lut[7][(vec >> 28) as usize]))
}
#[inline(always)]
fn crc32_step8(c: u32, ch: [u8; 8]) -> u32 {
    let t = &CRC32_TABLES.0;
    let q = u64::from_le_bytes(ch) ^ u64::from(c);
    let lo = q as u32;
    let hi = (q >> 32) as u32;
    ((t[7][(lo & 0xFF) as usize] ^ t[6][((lo >> 8) & 0xFF) as usize]) ^ (t[5][((lo >> 16) & 0xFF) as usize] ^ t[4][(lo >> 24) as usize]))
        ^ ((t[3][(hi & 0xFF) as usize] ^ t[2][((hi >> 8) & 0xFF) as usize]) ^ (t[1][((hi >> 16) & 0xFF) as usize] ^ t[0][(hi >> 24) as usize]))
}
#[inline(always)]
fn crc32_4lane_block<'a, const BLK: usize, const LANE: usize>(mut c: u32, data: &'a [u8], lut: &[[u32; 16]; 8]) -> (u32, &'a [u8]) {
    let (blocks, rem) = data.as_chunks::<BLK>();
    for blk in blocks {
        let (lanes, _) = blk.as_chunks::<LANE>();
        let [l0, l1, l2, l3] = lanes else { continue };
        let (q0, _) = l0.as_chunks::<8>();
        let (q1, _) = l1.as_chunks::<8>();
        let (q2, _) = l2.as_chunks::<8>();
        let (q3, _) = l3.as_chunks::<8>();
        let (mut c0, mut c1, mut c2, mut c3) = (c, 0u32, 0u32, 0u32);
        for i in 0..(LANE / 8) {
            c0 = crc32_step8(c0, q0[i]);
            c1 = crc32_step8(c1, q1[i]);
            c2 = crc32_step8(c2, q2[i]);
            c3 = crc32_step8(c3, q3[i]);
        }
        c = crc32_fold_lut(crc32_fold_lut(crc32_fold_lut(c0, lut) ^ c1, lut) ^ c2, lut) ^ c3;
    }
    (c, rem)
}
/// Updates a running ISO 3309 / RFC 1952 IEEE CRC-32 checksum (pass `0` initially) using 4-way parallel L1-resident slicing-by-8 lookup with O(1) GF(2) folding.
#[inline]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let (c, rem) = crc32_4lane_block::<4096, 1024>(!crc, data, &CRC32_COMBINE_1024_NIB.0);
    if rem.is_empty() {
        return !c;
    }
    let (c, rem) = crc32_4lane_block::<1024, 256>(c, rem, &CRC32_COMBINE_256_NIB.0);
    let (mut c, rem) = crc32_4lane_block::<256, 64>(c, rem, &CRC32_COMBINE_64_NIB.0);
    let (chunks8, tail) = rem.as_chunks::<8>();
    for &ch in chunks8 {
        c = crc32_step8(c, ch);
    }
    let t0 = &CRC32_TABLES.0[0];
    for &b in tail {
        c = t0[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}
static ADLER_W64: Aligned64<[u8; 64]> = Aligned64([
    64, 63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11,
    10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
]);
/// Updates a running RFC 1950 Adler-32 checksum (pass `1` initially) using auto-vectorized 5504-byte (86 x 64B <= NMAX) column-sum blocks.
#[inline]
pub fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut s1, mut s2) = (adler & 0xFFFF, (adler >> 16) & 0xFFFF);
    // 64 * 64 = 4096 <= 5552 (NMAX): col_sum[j] <= 64 * 255 = 16320 (fits u16) and s1/s2 never overflow u32.
    for chunk in data.chunks(4096) {
        let (sub_chunks, tail) = chunk.as_chunks::<64>();
        if !sub_chunks.is_empty() {
            let mut col_sum = [0u16; 64];
            let mut s2_blocks = 0u32;
            for sub in sub_chunks {
                s2_blocks = s2_blocks.wrapping_add(s1);
                let mut sum_b = 0u16;
                for &b in sub {
                    sum_b = sum_b.wrapping_add(u16::from(b));
                }
                for (cs, &b) in col_sum.iter_mut().zip(sub) {
                    *cs = cs.wrapping_add(u16::from(b));
                }
                s1 = s1.wrapping_add(u32::from(sum_b));
            }
            let mut sum_w = 0u32;
            for (&cs, &w) in col_sum.iter().zip(&ADLER_W64.0) {
                sum_w = sum_w.wrapping_add(u32::from(cs) * u32::from(w));
            }
            s2 = s2.wrapping_add(s2_blocks << 6).wrapping_add(sum_w);
        }
        for &b in tail {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}
#[cfg(feature = "deflate")]
mod deflate_common {
    use super::adler32_update;
    #[repr(C, align(64))]
    pub(super) struct DeflateTables {
        pub(super) len_base: [u16; 29],
        pub(super) dist_base: [u16; 30],
        pub(super) len_extra: [u8; 29],
        pub(super) dist_extra: [u8; 30],
        pub(super) cl_order: [u8; 19],
    }
    pub(super) static DEFLATE_TABLES: DeflateTables = DeflateTables {
        len_base: [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258],
        dist_base: [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577],
        len_extra: [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0],
        dist_extra: [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13],
        cl_order: [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15],
    };
    #[derive(Clone, Debug)]
    pub(super) struct ZlibDict {
        pub(super) id: u32,
        pub(super) bytes: alloc::vec::Vec<u8>,
    }
    impl ZlibDict {
        pub(super) fn from_slice(dict: &[u8]) -> alloc::boxed::Box<Self> {
            let id = adler32_update(1, dict);
            let tail = &dict[dict.len().saturating_sub(32768)..];
            alloc::boxed::Box::new(Self { id, bytes: tail.to_vec() })
        }
    }
}
#[cfg(feature = "deflate")]
use deflate_common::{ZlibDict, DEFLATE_TABLES};
#[cfg(feature = "alloc")]
mod gzip_header {
    #[cfg(feature = "deflate")]
    use super::{crc32_update, CE};
    #[cfg(feature = "deflate")]
    use marbhttp_header_secure::bail_if;
    /// RFC 1952 gzip header metadata fields (`MTIME`, `XFL`, `OS`, `FEXTRA`, `FNAME`, `FCOMMENT`, `FHCRC`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct GzipHeader {
        /// Modification time in Unix seconds since 1970-01-01 00:00:00 UTC (`0` if unavailable).
        pub mtime: u32,
        /// Operating system identifier (`255` = unknown per RFC 1952 §2.3.1).
        pub os: u8,
        /// Optional `FEXTRA` payload bytes (maximum `u16::MAX` bytes per RFC 1952).
        pub extra: Option<alloc::vec::Vec<u8>>,
        /// Optional original filename (`FNAME`, excluding the terminating NUL byte; must not contain NUL).
        pub filename: Option<alloc::vec::Vec<u8>>,
        /// Optional file comment (`FCOMMENT`, excluding the terminating NUL byte; must not contain NUL).
        pub comment: Option<alloc::vec::Vec<u8>>,
        /// Extra compression flags (`XFL`: `0` = default, `2` = maximum compression, `4` = fastest).
        pub xfl: u8,
        /// Whether the RFC 1952 `FHCRC` 16-bit header CRC checksum is present / should be emitted.
        pub fhcrc: bool,
    }
    marbhttp_header_secure::impl_default!(GzipHeader => Self::new());
    macro_rules! impl_gzip_header_setters {
        (
            $($prefix:ident.)? ;
            mtime: $m_fn:ident, os: $o_fn:ident, extra: $e_fn:ident ($e_ty:ty, $e_map:expr),
            filename: $f_fn:ident ($f_ty:ty, $f_map:expr), comment: $c_fn:ident ($c_ty:ty, $c_map:expr),
            xfl: $x_fn:ident, fhcrc: $h_fn:ident
        ) => {
            /// Sets the `MTIME` Unix timestamp field.
            pub const fn $m_fn(mut self, mtime: u32) -> Self {
                self.$($prefix.)?mtime = mtime;
                self
            }
            /// Sets the `OS` identifier byte.
            pub const fn $o_fn(mut self, os: u8) -> Self {
                self.$($prefix.)?os = os;
                self
            }
            /// Sets the optional `FEXTRA` payload bytes.
            pub fn $e_fn(mut self, extra: $e_ty) -> Self {
                self.$($prefix.)?extra = Some(($e_map)(extra));
                self
            }
            /// Sets the optional `FNAME` filename bytes (without trailing NUL).
            pub fn $f_fn(mut self, filename: $f_ty) -> Self {
                self.$($prefix.)?filename = Some(($f_map)(filename));
                self
            }
            /// Sets the optional `FCOMMENT` comment bytes (without trailing NUL).
            pub fn $c_fn(mut self, comment: $c_ty) -> Self {
                self.$($prefix.)?comment = Some(($c_map)(comment));
                self
            }
            /// Sets the `XFL` extra flags byte.
            pub const fn $x_fn(mut self, xfl: u8) -> Self {
                self.$($prefix.)?xfl = xfl;
                self
            }
            /// Configures whether the 16-bit `FHCRC` header checksum is emitted.
            pub const fn $h_fn(mut self, fhcrc: bool) -> Self {
                self.$($prefix.)?fhcrc = fhcrc;
                self
            }
        };
    }
    impl GzipHeader {
        /// Creates a default RFC 1952 gzip header (`mtime = 0`, `os = 255`, `xfl = 0`, no optional fields).
        pub const fn new() -> Self {
            Self { mtime: 0, os: 255, extra: None, filename: None, comment: None, xfl: 0, fhcrc: false }
        }
        /// Creates a new [`GzipHeaderBuilder`] initialized with default RFC 1952 values.
        pub const fn builder() -> GzipHeaderBuilder {
            GzipHeaderBuilder::new()
        }
        impl_gzip_header_setters!(
            ;
            mtime: with_mtime, os: with_os, extra: with_extra (alloc::vec::Vec<u8>, |v| v),
            filename: with_filename (alloc::vec::Vec<u8>, |v| v), comment: with_comment (alloc::vec::Vec<u8>, |v| v),
            xfl: with_xfl, fhcrc: with_fhcrc
        );
        #[cfg(feature = "deflate")]
        pub(super) fn encode_bytes(&self) -> Result<alloc::vec::Vec<u8>, CE> {
            let (mut flg, mut cap) = (0u8, 10usize);
            if let Some(ref extra) = self.extra {
                bail_if!(extra.len() > usize::from(u16::MAX), CE::InvalidData);
                flg |= 0x04;
                cap = cap.saturating_add(2 + extra.len());
            }
            for (opt, bit) in [(&self.filename, 0x08u8), (&self.comment, 0x10)] {
                if let Some(s) = opt {
                    bail_if!(s.contains(&0), CE::InvalidData);
                    flg |= bit;
                    cap = cap.saturating_add(s.len() + 1);
                }
            }
            if self.fhcrc {
                flg |= 0x02;
                cap = cap.saturating_add(2);
            }
            let mut out = alloc::vec::Vec::with_capacity(cap);
            let mt = self.mtime.to_le_bytes();
            out.extend_from_slice(&[0x1F, 0x8B, 8, flg, mt[0], mt[1], mt[2], mt[3], self.xfl, self.os]);
            if let Some(ref extra) = self.extra {
                out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
                out.extend_from_slice(extra);
            }
            for s in [&self.filename, &self.comment].into_iter().flatten() {
                out.extend_from_slice(s);
                out.push(0);
            }
            if self.fhcrc {
                let crc16 = (crc32_update(0, &out) & 0xFFFF) as u16;
                out.extend_from_slice(&crc16.to_le_bytes());
            }
            Ok(out)
        }
    }
    /// Builder for constructing RFC 1952 [`GzipHeader`] metadata.
    ///
    /// ```rust
    /// # #[cfg(feature = "deflate")]
    /// # {
    /// use marbhttp_body::codec::{CompressionLevel, GzipDecoder, GzipEncoder, GzipHeaderBuilder, StreamCodec};
    ///
    /// let hdr = GzipHeaderBuilder::new().mtime(1_700_000_000).filename(b"report.txt").fhcrc(true).build();
    /// let mut enc = GzipEncoder::try_with_header(CompressionLevel::Fast, &hdr).unwrap();
    /// let mut wire = [0u8; 128];
    /// let e = enc.process(b"hello gzip", &mut wire, true).unwrap();
    ///
    /// let mut dec = GzipDecoder::new();
    /// let mut out = [0u8; 64];
    /// let d = dec.process(&wire[..e.produced], &mut out, true).unwrap();
    /// assert_eq!(&out[..d.produced], b"hello gzip");
    /// assert_eq!(dec.header().and_then(|h| h.filename.as_deref()), Some(b"report.txt".as_slice()));
    /// # }
    /// ```
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct GzipHeaderBuilder {
        header: GzipHeader,
    }
    impl GzipHeaderBuilder {
        /// Creates a new builder with default RFC 1952 values.
        pub const fn new() -> Self {
            Self { header: GzipHeader::new() }
        }
        impl_gzip_header_setters!(
            header. ;
            mtime: mtime, os: os, extra: extra (impl Into<alloc::vec::Vec<u8>>, Into::into),
            filename: filename (impl Into<alloc::vec::Vec<u8>>, Into::into), comment: comment (impl Into<alloc::vec::Vec<u8>>, Into::into),
            xfl: xfl, fhcrc: fhcrc
        );
        /// Finalizes and returns the constructed [`GzipHeader`].
        pub fn build(self) -> GzipHeader {
            self.header
        }
    }
}
#[cfg(feature = "alloc")]
pub use gzip_header::{GzipHeader, GzipHeaderBuilder};
#[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
mod lz_common {
    #[cfg(feature = "deflate")]
    use super::CodecError;
    #[cfg(feature = "deflate")]
    use marbhttp_header_secure::bail_if;
    #[inline(always)]
    pub(super) const fn bit_rev_u16(v: u16, bits: u8) -> u16 {
        if bits == 0 {
            0
        } else {
            v.reverse_bits() >> (16 - bits)
        }
    }
    pub(super) const fn le_u32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }
    #[cfg(feature = "zstd")]
    #[inline(always)]
    pub(super) const fn le_u64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
    }
    #[inline(always)]
    pub(super) fn hash4(buf: &[u8], pos: usize, shift: u32) -> usize {
        (le_u32(buf, pos).wrapping_mul(0x9E37_79B1) >> shift) as usize
    }
    #[inline(always)]
    pub(super) fn match_len_slices(a: &[u8], a_off: usize, b: &[u8], b_off: usize, initial: usize, max_len: usize) -> usize {
        let (mut mlen, sa, sb) = (initial, &a[a_off..a_off + max_len], &b[b_off..b_off + max_len]);
        if let (Some(ca), Some(cb)) = (sa[mlen..].first_chunk::<8>(), sb[mlen..].first_chunk::<8>()) {
            let diff = u64::from_le_bytes(*ca) ^ u64::from_le_bytes(*cb);
            if diff != 0 {
                return mlen + (diff.trailing_zeros() >> 3) as usize;
            }
            mlen += 8;
            for (ca32, cb32) in sa[mlen..].as_chunks::<32>().0.iter().zip(sb[mlen..].as_chunks::<32>().0) {
                let d0 = u64::from_le_bytes([ca32[0], ca32[1], ca32[2], ca32[3], ca32[4], ca32[5], ca32[6], ca32[7]]) ^ u64::from_le_bytes([cb32[0], cb32[1], cb32[2], cb32[3], cb32[4], cb32[5], cb32[6], cb32[7]]);
                let d1 =
                    u64::from_le_bytes([ca32[8], ca32[9], ca32[10], ca32[11], ca32[12], ca32[13], ca32[14], ca32[15]]) ^ u64::from_le_bytes([cb32[8], cb32[9], cb32[10], cb32[11], cb32[12], cb32[13], cb32[14], cb32[15]]);
                let d2 = u64::from_le_bytes([ca32[16], ca32[17], ca32[18], ca32[19], ca32[20], ca32[21], ca32[22], ca32[23]])
                    ^ u64::from_le_bytes([cb32[16], cb32[17], cb32[18], cb32[19], cb32[20], cb32[21], cb32[22], cb32[23]]);
                let d3 = u64::from_le_bytes([ca32[24], ca32[25], ca32[26], ca32[27], ca32[28], ca32[29], ca32[30], ca32[31]])
                    ^ u64::from_le_bytes([cb32[24], cb32[25], cb32[26], cb32[27], cb32[28], cb32[29], cb32[30], cb32[31]]);
                if (d0 | d1 | d2 | d3) != 0 {
                    break;
                }
                mlen += 32;
            }
            for (ca8, cb8) in sa[mlen..].as_chunks::<8>().0.iter().zip(sb[mlen..].as_chunks::<8>().0) {
                let diff8 = u64::from_le_bytes(*ca8) ^ u64::from_le_bytes(*cb8);
                if diff8 != 0 {
                    return mlen + (diff8.trailing_zeros() >> 3) as usize;
                }
                mlen += 8;
            }
        }
        while mlen < max_len && sa[mlen] == sb[mlen] {
            mlen += 1;
        }
        mlen
    }
    #[inline(always)]
    pub(super) fn match_len_u64(buf: &[u8], a: usize, b: usize, initial: usize, max_len: usize) -> usize {
        match_len_slices(buf, a, buf, b, initial, max_len)
    }
    #[cfg(any(feature = "brotli", feature = "zstd"))]
    mod bz_oneshot {
        use super::{le_u32, match_len_u64};
        pub(crate) const ONESHOT_LZ77_MAX_U16_LEN: usize = (u16::MAX as usize) - 1;
        struct OneshotLz77State {
            pos: usize,
            anchor: usize,
            r0: usize,
            matched_bytes: usize,
        }
        fn oneshot_lz77_scan_window<const MAX_MISS_SHIFT: usize, const CHECK_REP0: bool, const ZERO_BASE: bool>(
            input: &[u8], base: usize, scan_end: usize, gen_base: u16, st: &mut OneshotLz77State, htab: &mut [u16; 1024], on_match: &mut impl FnMut(usize, usize, usize, usize) -> usize,
        ) {
            let end = input.len();
            let (mut pos, mut anchor, mut r0, mut matched_bytes, mut misses) = (st.pos, st.anchor, st.r0, st.matched_bytes, 0usize);
            if ZERO_BASE && r0 == 0 {
                while pos + 4 <= end {
                    let v = le_u32(input, pos);
                    let h = (v.wrapping_mul(0x1e35_a7bd) >> 22) as usize;
                    let prev_slot = htab[h];
                    htab[h] = gen_base + pos as u16;
                    let cp = usize::from(prev_slot.wrapping_sub(gen_base));
                    if cp < pos && le_u32(input, cp) == v {
                        let ml = match_len_u64(input, cp, pos, 4, end - pos);
                        (misses, matched_bytes, r0) = (0, matched_bytes + ml, on_match(anchor, pos, ml, pos - cp));
                        if pos + ml + 4 <= end {
                            htab[(le_u32(input, pos + 1).wrapping_mul(0x1e35_a7bd) >> 22) as usize] = gen_base + pos as u16 + 1;
                        }
                        pos += ml;
                        anchor = pos;
                        break;
                    }
                    misses += 1;
                    pos = pos + 1 + (misses >> 5).min(MAX_MISS_SHIFT);
                }
            }
            while (ZERO_BASE || pos < scan_end) && pos + 4 <= end {
                let v = le_u32(input, pos);
                let h = (v.wrapping_mul(0x1e35_a7bd) >> 22) as usize;
                let prev_slot = htab[h];
                let rel = if ZERO_BASE { pos as u16 } else { (pos - base) as u16 };
                htab[h] = gen_base + rel;
                let mut best = (0usize, 0usize);
                if CHECK_REP0 && r0 > 0 && pos >= r0 {
                    let rp = pos - r0;
                    if ((le_u32(input, rp) ^ v) & 0x00FF_FFFF) == 0 {
                        best = (match_len_u64(input, rp, pos, 3, end - pos), r0);
                    }
                }
                if best.0 < 32 {
                    let cp = if ZERO_BASE { usize::from(prev_slot.wrapping_sub(gen_base)) } else { base.wrapping_add(usize::from(prev_slot.wrapping_sub(gen_base))) };
                    if cp < pos && le_u32(input, cp) == v {
                        let ml = match_len_u64(input, cp, pos, 4, end - pos);
                        if ml > best.0 {
                            best = (ml, pos - cp);
                        }
                    }
                }
                let (best_len, best_dist) = best;
                if best_len >= 4 || (CHECK_REP0 && best_len >= 3 && best_dist == r0) {
                    (misses, matched_bytes, r0) = (0, matched_bytes + best_len, on_match(anchor, pos, best_len, best_dist));
                    if pos + best_len + 4 <= end {
                        htab[(le_u32(input, pos + 1).wrapping_mul(0x1e35_a7bd) >> 22) as usize] = gen_base + rel + 1;
                    }
                    pos += best_len;
                    anchor = pos;
                } else {
                    misses += 1;
                    pos = pos + 1 + (misses >> 5).min(MAX_MISS_SHIFT);
                }
            }
            (st.pos, st.anchor, st.r0, st.matched_bytes) = (pos, anchor, r0, matched_bytes);
        }
        #[cold]
        #[inline(never)]
        fn oneshot_lz77_scan_chunked<const MAX_MISS_SHIFT: usize, const CHECK_REP0: bool>(
            input: &[u8], initial_rep0: usize, htab: &mut [u16; 1024], mut on_match: impl FnMut(usize, usize, usize, usize) -> usize,
        ) -> (usize, usize) {
            let (mut st, end) = (OneshotLz77State { pos: 0, anchor: 0, r0: initial_rep0, matched_bytes: 0 }, input.len());
            while st.pos + 4 <= end {
                let base = st.pos;
                htab.fill(0);
                oneshot_lz77_scan_window::<MAX_MISS_SHIFT, CHECK_REP0, false>(input, base, base.saturating_add(ONESHOT_LZ77_MAX_U16_LEN).min(end), 1, &mut st, htab, &mut on_match);
            }
            (st.anchor, st.matched_bytes)
        }
        #[inline(always)]
        pub(crate) fn oneshot_lz77_scan<const MAX_MISS_SHIFT: usize, const CHECK_REP0: bool>(input: &[u8], initial_rep0: usize, mut on_match: impl FnMut(usize, usize, usize, usize) -> usize) -> (usize, usize) {
            let mut htab = [0u16; 1024];
            if input.len() > ONESHOT_LZ77_MAX_U16_LEN {
                return oneshot_lz77_scan_chunked::<MAX_MISS_SHIFT, CHECK_REP0>(input, initial_rep0, &mut htab, on_match);
            }
            let mut st = OneshotLz77State { pos: 0, anchor: 0, r0: initial_rep0, matched_bytes: 0 };
            oneshot_lz77_scan_window::<MAX_MISS_SHIFT, CHECK_REP0, true>(input, 0, input.len(), 1, &mut st, &mut htab, &mut on_match);
            (st.anchor, st.matched_bytes)
        }
        #[repr(C, align(64))]
        #[derive(Clone, Debug)]
        pub(crate) struct OneshotHtab {
            slots: [u16; 1024],
            base: u16,
        }
        impl OneshotHtab {
            pub(crate) const fn new() -> Self {
                Self { slots: [0u16; 1024], base: 1 }
            }
            #[inline(always)]
            pub(crate) fn alloc_gen(&mut self, len: usize) -> u16 {
                let advance = (len as u16).saturating_add(1);
                match self.base.checked_add(advance) {
                    Some(next) if next < u16::MAX => core::mem::replace(&mut self.base, next),
                    _ => {
                        self.slots.fill(0);
                        self.base = 1u16.saturating_add(advance);
                        1
                    }
                }
            }
            #[cfg(feature = "brotli")]
            #[inline(always)]
            pub(crate) fn probe_insert(&mut self, input: &[u8], pos: usize, gen_base: u16) -> Option<usize> {
                let h = (le_u32(input, pos).wrapping_mul(0x1E35_A7BD) >> 22) as usize;
                let prev = self.slots[h];
                self.slots[h] = gen_base.wrapping_add(pos as u16);
                (prev >= gen_base).then(|| usize::from(prev - gen_base))
            }
            #[inline(always)]
            pub(crate) fn scan<const MAX_MISS_SHIFT: usize, const CHECK_REP0: bool>(&mut self, input: &[u8], initial_rep0: usize, mut on_match: impl FnMut(usize, usize, usize, usize) -> usize) -> (usize, usize) {
                let end = input.len();
                if end < 4 {
                    return (0, 0);
                }
                if end > ONESHOT_LZ77_MAX_U16_LEN {
                    let res = oneshot_lz77_scan::<MAX_MISS_SHIFT, CHECK_REP0>(input, initial_rep0, on_match);
                    self.base = u16::MAX;
                    return res;
                }
                let gen_base = self.alloc_gen(end);
                let mut st = OneshotLz77State { pos: 0, anchor: 0, r0: initial_rep0, matched_bytes: 0 };
                oneshot_lz77_scan_window::<MAX_MISS_SHIFT, CHECK_REP0, true>(input, 0, end, gen_base, &mut st, &mut self.slots, &mut on_match);
                (st.anchor, st.matched_bytes)
            }
        }
    }
    #[cfg(any(feature = "brotli", feature = "zstd"))]
    pub(crate) use bz_oneshot::{OneshotHtab, ONESHOT_LZ77_MAX_U16_LEN};
    #[cfg(any(feature = "deflate", feature = "zstd"))]
    #[inline(always)]
    pub(super) fn fill_fixed(buf: &mut [u8], buf_len: &mut u8, target: usize, input: &[u8], in_pos: &mut usize) -> bool {
        let len = *buf_len as usize;
        if len >= target {
            return true;
        }
        let take = (target - len).min(input.len() - *in_pos);
        buf[len..len + take].copy_from_slice(&input[*in_pos..*in_pos + take]);
        (*buf_len, *in_pos) = ((len + take) as u8, *in_pos + take);
        (*buf_len as usize) >= target
    }
    pub(super) fn drain_vec_out(out_buf: &mut alloc::vec::Vec<u8>, out_pos: &mut usize, output: &mut [u8], dst_pos: &mut usize) {
        let avail = out_buf.len() - *out_pos;
        if avail == 0 || *dst_pos >= output.len() {
            return;
        }
        let take = avail.min(output.len() - *dst_pos);
        output[*dst_pos..*dst_pos + take].copy_from_slice(&out_buf[*out_pos..*out_pos + take]);
        *dst_pos += take;
        *out_pos += take;
        if *out_pos == out_buf.len() {
            out_buf.clear();
            *out_pos = 0;
        }
    }
    #[cfg(any(feature = "deflate", feature = "brotli"))]
    #[inline(always)]
    pub(super) fn refill_lsb64<const MASK_TOP: bool>(src: &[u8], pos: &mut usize, bits: &mut u64, nbits: &mut u8) -> bool {
        if let Some(ch) = src.get(*pos..).and_then(|s| s.first_chunk::<8>()) {
            let adv = usize::from((63 - *nbits) >> 3);
            let new_nbits = *nbits | 56;
            *bits |= u64::from_le_bytes(*ch) << *nbits;
            if MASK_TOP {
                *bits &= (1u64 << new_nbits) - 1;
            }
            *nbits = new_nbits;
            *pos += adv;
            true
        } else {
            false
        }
    }
    pub(super) fn ensure_boxed<T>(slot: &mut Option<alloc::boxed::Box<T>>, init: impl FnOnce() -> T) -> &mut T {
        marbhttp_header_secure::binary_http::get_or_alloc_boxed(slot, init)
    }
    pub(super) trait PrevDelta: Copy + Default {
        fn from_u32(v: u32) -> Self;
        fn to_u32(self) -> u32;
    }
    impl PrevDelta for u16 {
        #[inline(always)]
        fn from_u32(v: u32) -> Self {
            v as u16
        }
        #[inline(always)]
        fn to_u32(self) -> u32 {
            u32::from(self)
        }
    }
    impl PrevDelta for u32 {
        #[inline(always)]
        fn from_u32(v: u32) -> Self {
            v
        }
        #[inline(always)]
        fn to_u32(self) -> u32 {
            self
        }
    }
    #[cfg(feature = "deflate")]
    #[derive(Clone, Copy)]
    pub(super) struct Lz77ProbeParams {
        pub(super) hash_shift: u32,
        pub(super) hash_mask: usize,
        pub(super) prev_mask: usize,
        pub(super) max_dist: u32,
        pub(super) max_chain: usize,
        pub(super) nice_match: usize,
        pub(super) max_insert: usize,
    }
    #[derive(Clone, Debug)]
    pub(super) struct HashChain<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev = u32> {
        head: alloc::vec::Vec<u32>,
        prev: alloc::vec::Vec<Prev>,
    }
    impl<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev> Default for HashChain<HASH_BITS, PREV_SIZE, MAX_DIST, MAX_MATCH, Prev> {
        fn default() -> Self {
            Self::new()
        }
    }
    impl<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev> HashChain<HASH_BITS, PREV_SIZE, MAX_DIST, MAX_MATCH, Prev> {
        const NO_POS: u32 = 0;
        pub(super) const fn new() -> Self {
            Self { head: alloc::vec::Vec::new(), prev: alloc::vec::Vec::new() }
        }
        pub(super) fn reset(&mut self) {
            if !self.head.is_empty() {
                self.head.fill(Self::NO_POS);
            }
        }
        #[inline(always)]
        pub(super) fn advance_base(&mut self, win_base: &mut u32, delta: u32, headroom: u32) {
            match win_base.checked_add(delta) {
                Some(nb) if nb < u32::MAX - headroom => *win_base = nb,
                _ => {
                    *win_base = 1;
                    self.reset();
                }
            }
        }
    }
    impl<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev: PrevDelta> HashChain<HASH_BITS, PREV_SIZE, MAX_DIST, MAX_MATCH, Prev> {
        pub(super) fn ensure_sized(&mut self, hash_size: usize, prev_len: usize) {
            if self.head.len() < hash_size {
                self.head.resize(hash_size, Self::NO_POS);
            }
            if prev_len > 0 && self.prev.len() < prev_len {
                self.prev.resize(prev_len, Prev::default());
            }
        }
    }
    #[cfg(any(feature = "brotli", feature = "zstd"))]
    #[derive(Clone, Copy)]
    pub(crate) struct ProbeLimits {
        pub(crate) max_chain: usize,
        pub(crate) max_dist: usize,
    }
    #[cfg(any(feature = "brotli", feature = "zstd"))]
    impl<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev: PrevDelta> HashChain<HASH_BITS, PREV_SIZE, MAX_DIST, MAX_MATCH, Prev> {
        const HASH_SIZE: usize = 1 << HASH_BITS;
        const HASH_SHIFT: u32 = 32 - (HASH_BITS as u32);
        #[inline(always)]
        pub(super) fn reset_advance(&mut self, win_base: &mut u32, used_len: usize) {
            if self.head.is_empty() {
                *win_base = 1;
                return;
            }
            self.advance_base(win_base, (used_len as u32).max(1), PREV_SIZE as u32 * 4);
        }
        #[inline(always)]
        fn step_prev(&self, c: usize, cand: u32, probes: &mut usize, max_chain: usize, use_prev: bool) -> Option<u32> {
            *probes += 1;
            if !use_prev || *probes >= max_chain {
                return None;
            }
            let d = self.prev[c & (self.prev.len() - 1)].to_u32();
            (d != 0).then(|| cand.saturating_sub(d))
        }
        #[inline(always)]
        fn record_match(best: &mut (usize, usize), mlen: usize, dist: usize) -> bool {
            if mlen > best.0 {
                *best = (mlen, dist);
                return best.0 >= 64;
            }
            false
        }
        pub(super) fn probe_dict(&self, dict: &[u8], win: &[u8], pos: usize, dict_dist_base: usize, mut best: (usize, usize), limits: ProbeLimits) -> (usize, usize) {
            let (max_chain, max_dist) = (limits.max_chain, limits.max_dist);
            if self.head.is_empty() || dict.len() < 4 || pos + 4 > win.len() {
                return best;
            }
            let mut cand = self.head[hash4(win, pos, Self::HASH_SHIFT)];
            let (use_prev, max_m, target, mut probes) = (max_chain > 1 && !self.prev.is_empty(), (win.len() - pos).min(MAX_MATCH), le_u32(win, pos), 0usize);
            while cand >= 1 && probes < max_chain {
                let c = (cand - 1) as usize;
                let dist = dict_dist_base.wrapping_sub(c);
                if c + 4 > dict.len() || dist > max_dist {
                    break;
                }
                if le_u32(dict, c) == target && Self::record_match(&mut best, match_len_slices(dict, c, win, pos, 4, (dict.len() - c).min(max_m)), dist) {
                    break;
                }
                let Some(next) = self.step_prev(c, cand, &mut probes, max_chain, use_prev) else { break };
                cand = next;
            }
            best
        }
        pub(super) fn ensure_tables_for(&mut self, use_prev: bool, max_dist: usize) {
            let prev_len = if use_prev { max_dist.next_power_of_two().clamp(1024, 1 << 20) } else { 0 };
            self.ensure_sized(Self::HASH_SIZE, prev_len);
        }
        #[inline(always)]
        pub(super) fn insert(&mut self, win: &[u8], pos: usize, win_base: u32, use_prev: bool, max_dist: usize) -> u32 {
            let gpos = win_base + (pos as u32);
            let h = hash4(win, pos, Self::HASH_SHIFT);
            let cand = self.head[h];
            self.head[h] = gpos;
            if use_prev {
                let mask = self.prev.len() - 1;
                self.prev[pos & mask] = Prev::from_u32(if cand >= win_base && cand < gpos && (gpos - cand) <= max_dist as u32 { gpos - cand } else { 0 });
            }
            cand
        }
        #[inline(always)]
        pub(super) fn probe(&self, win: &[u8], pos: usize, win_base: u32, mut cand: u32, mut best: (usize, usize), limits: ProbeLimits) -> (usize, usize) {
            let (max_chain, max_dist) = (limits.max_chain, limits.max_dist);
            let gpos = win_base + (pos as u32);
            let (use_prev, min_cand, max_m, mut probes) = (max_chain > 1, gpos.saturating_sub(max_dist as u32).max(win_base), (win.len() - pos).min(MAX_MATCH), 0usize);
            while cand >= min_cand && cand < gpos && probes < max_chain {
                let c = (cand - win_base) as usize;
                if le_u32(win, c) == le_u32(win, pos) && Self::record_match(&mut best, match_len_u64(win, c, pos, 4, max_m), pos - c) {
                    break;
                }
                let Some(next) = self.step_prev(c, cand, &mut probes, max_chain, use_prev) else { break };
                cand = next;
            }
            best
        }
        #[inline(always)]
        pub(super) fn probe_with_dict(
            &self, win: &[u8], (pos, win_base, cand): (usize, u32, u32), mut best: (usize, usize), dict: Option<(&Self, &[u8], usize)>, require_gain3: bool, limits: ProbeLimits,
        ) -> (usize, usize) {
            if best.0 < 32 {
                let hc_best = self.probe(win, pos, win_base, cand, best, limits);
                if !require_gain3 || best.0 == 0 || hc_best.0 >= best.0 + 3 {
                    best = hc_best;
                }
                if best.0 < 32
                    && let Some((dhc, dprefix, dict_slid)) = dict
                    && pos + dict_slid < limits.max_dist
                {
                    best = dhc.probe_dict(dprefix, win, pos, dprefix.len() + pos + dict_slid, best, limits);
                }
            }
            best
        }
        #[inline(always)]
        pub(super) fn try_lazy_match(&mut self, win: &[u8], span: (usize, usize, u32), use_prev: bool, max_chain: usize, lens: (usize, usize), max_dist: usize) -> Option<(usize, usize)> {
            let ((pos, end, win_base), (best_len, probe_floor)) = (span, lens);
            if best_len < 32 && pos + 5 <= end {
                let next_cand = self.insert(win, pos + 1, win_base, use_prev, max_dist);
                let next_best = self.probe(win, pos + 1, win_base, next_cand, (probe_floor, 0), ProbeLimits { max_chain: max_chain >> 1, max_dist });
                if next_best.0 >= best_len + 2 {
                    return Some(next_best);
                }
            }
            None
        }
        #[inline(always)]
        pub(super) fn insert_intermediate(&mut self, win: &[u8], pos: usize, best_len: usize, win_base: u32, use_prev: bool, max_dist: usize) {
            let insert_end = (pos + best_len).min(win.len().saturating_sub(3)).min(pos + 4);
            for ip in (pos + 1)..insert_end {
                let _ = self.insert(win, ip, win_base, use_prev, max_dist);
            }
        }
        pub(super) fn slide_window_tracked(&mut self, window: &mut alloc::vec::Vec<u8>, block_start: &mut usize, win_base: &mut u32, dict_slid: &mut usize, max_dist: usize) {
            let prev_len = window.len();
            self.slide_window(window, block_start, win_base, max_dist);
            *dict_slid = dict_slid.saturating_add(prev_len - window.len());
        }
        pub(super) fn slide_window(&mut self, window: &mut alloc::vec::Vec<u8>, block_start: &mut usize, win_base: &mut u32, max_dist: usize) {
            let len = window.len();
            if len > max_dist {
                let drop_len = len - max_dist;
                window.copy_within(drop_len..len, 0);
                window.truncate(max_dist);
                *block_start = window.len();
                self.advance_base(win_base, drop_len as u32, (max_dist as u32).saturating_mul(2));
            } else {
                *block_start = len;
            }
        }
    }
    #[cfg(feature = "deflate")]
    impl<const HASH_BITS: usize, const PREV_SIZE: usize, const MAX_DIST: usize, const MAX_MATCH: usize, Prev: PrevDelta> HashChain<HASH_BITS, PREV_SIZE, MAX_DIST, MAX_MATCH, Prev> {
        pub(super) fn is_empty(&self) -> bool {
            self.head.is_empty()
        }
        #[inline(always)]
        pub(super) fn slices_mut(&mut self, head_len: usize, prev_len: usize) -> (&mut [u32], &mut [Prev]) {
            (&mut self.head[..head_len], &mut self.prev[..prev_len])
        }
        #[inline(always)]
        fn hash_at<const HASH4: bool>(buf: &[u8], idx: usize, shift: u32, mask: usize) -> usize {
            if HASH4 {
                hash4(buf, idx, shift) & mask
            } else {
                let v = if idx + 4 <= buf.len() { le_u32(buf, idx) & 0x00FF_FFFF } else { u32::from(buf[idx]) | (u32::from(buf[idx + 1]) << 8) | (u32::from(buf[idx + 2]) << 16) };
                (v.wrapping_mul(0x1E35_A7BD) >> shift) as usize & mask
            }
        }
        #[inline(always)]
        fn insert_at_slices<const HASH4: bool, const DIRECT: bool>(head: &mut [u32], prev: &mut [Prev], buf: &[u8], pos: usize, win_base: u32, p: Lz77ProbeParams) -> u32 {
            let h = Self::hash_at::<HASH4>(buf, pos, p.hash_shift, p.hash_mask);
            let gpos = win_base + (pos as u32);
            let cand = head[h];
            if !DIRECT {
                let min_cand = gpos.saturating_sub(MAX_DIST as u32).max(win_base);
                let delta = if cand >= min_cand && cand < gpos { gpos - cand } else { 0 };
                prev[(gpos as usize) & p.prev_mask] = Prev::from_u32(delta);
            }
            head[h] = gpos;
            cand
        }
        #[inline(always)]
        pub(super) fn find_best_match_slices<const HASH4: bool, const DIRECT: bool>(head: &mut [u32], prev: &mut [Prev], buf: &[u8], pos: usize, avail: usize, win_base: u32, p: Lz77ProbeParams) -> (usize, usize) {
            let min_need = if HASH4 { 4 } else { 3 };
            if avail < min_need {
                return (0, 0);
            }
            let gpos = win_base + (pos as u32);
            let min_cand = gpos.saturating_sub(p.max_dist).max(win_base);
            let mut cand = Self::insert_at_slices::<HASH4, DIRECT>(head, prev, buf, pos, win_base, p);
            if cand < min_cand || cand >= gpos {
                return (0, 0);
            }
            let max_len = avail.min(MAX_MATCH);
            let cur_s = &buf[pos..pos + max_len];
            let mut steps = p.max_chain;
            let cur_u32 = if max_len >= 4 { le_u32(cur_s, 0) } else { 0 };
            let cur_u24 = cur_u32 & 0x00FF_FFFF;
            let (b0, b1, b2) = (cur_s[0], cur_s[1], cur_s[2]);
            let (mut best_len, mut best_dist) = (0usize, 0usize);
            while steps > 0 && cand >= min_cand && cand < gpos {
                let cpos = (cand - win_base) as usize;
                let cand_s = &buf[cpos..cpos + max_len];
                let prefix_ok = if HASH4 {
                    (best_len < 4 || cand_s[best_len] == cur_s[best_len]) && le_u32(cand_s, 0) == cur_u32
                } else if max_len >= 4 {
                    (best_len < 3 || cand_s[best_len] == cur_s[best_len]) && (le_u32(cand_s, 0) & 0x00FF_FFFF) == cur_u24
                } else {
                    (best_len < 3 || cand_s[best_len] == cur_s[best_len]) && cand_s[0] == b0 && cand_s[1] == b1 && cand_s[2] == b2
                };
                if prefix_ok {
                    let mlen = match_len_u64(buf, cpos, pos, min_need, max_len);
                    if mlen > best_len {
                        (best_len, best_dist) = (mlen, pos - cpos);
                        if best_len >= p.nice_match || best_len == max_len {
                            break;
                        }
                    }
                }
                if DIRECT {
                    break;
                }
                steps -= 1;
                if steps == 0 {
                    break;
                }
                let delta = prev[(cand as usize) & p.prev_mask].to_u32();
                if delta == 0 || cand < delta {
                    break;
                }
                cand -= delta;
            }
            (best_len, best_dist)
        }
        #[inline(always)]
        pub(super) fn insert_range_slices<const HASH4: bool, const DIRECT: bool>(
            head: &mut [u32], prev: &mut [Prev], buf: &[u8], (pos, best_len, start_off): (usize, usize, usize), end: usize, win_base: u32, p: Lz77ProbeParams,
        ) {
            let tail_guard = if HASH4 { 3 } else { 2 };
            let cap = (pos + 1 + p.max_insert).min((pos + best_len).min(end.saturating_sub(tail_guard)));
            for cur in (pos + start_off)..cap {
                let _ = Self::insert_at_slices::<HASH4, DIRECT>(head, prev, buf, cur, win_base, p);
            }
        }
    }
    pub(super) trait BitOut {
        fn push_byte(&mut self, b: u8);
        fn push_slice(&mut self, s: &[u8]);
        #[cfg(any(feature = "deflate", feature = "brotli"))]
        fn reserve_extra(&mut self, extra: usize);
        #[cfg(feature = "brotli")]
        fn cur_len(&self) -> usize {
            0
        }
        #[cfg(feature = "brotli")]
        fn truncate_to(&mut self, _len: usize) {}
    }
    impl BitOut for alloc::vec::Vec<u8> {
        #[inline(always)]
        fn push_byte(&mut self, b: u8) {
            self.push(b);
        }
        #[inline(always)]
        fn push_slice(&mut self, s: &[u8]) {
            self.extend_from_slice(s);
        }
        #[cfg(any(feature = "deflate", feature = "brotli"))]
        #[inline(always)]
        fn reserve_extra(&mut self, extra: usize) {
            self.reserve(extra);
        }
        #[cfg(feature = "brotli")]
        #[inline(always)]
        fn cur_len(&self) -> usize {
            self.len()
        }
        #[cfg(feature = "brotli")]
        #[inline(always)]
        fn truncate_to(&mut self, len: usize) {
            self.truncate(len);
        }
    }
    #[cfg(feature = "deflate")]
    pub(super) struct SliceOrVecOut<'a> {
        dst: &'a mut [u8],
        pub(super) pos: usize,
        overflow: &'a mut alloc::vec::Vec<u8>,
    }
    #[cfg(feature = "deflate")]
    impl<'a> SliceOrVecOut<'a> {
        pub(super) fn new(dst: &'a mut [u8], overflow: &'a mut alloc::vec::Vec<u8>) -> Self {
            Self { dst, pos: 0, overflow }
        }
        #[cold]
        #[inline(never)]
        fn push_byte_overflow(&mut self, b: u8) {
            self.overflow.push(b);
        }
        #[cold]
        #[inline(never)]
        fn push_slice_overflow(&mut self, s: &[u8]) {
            if self.overflow.is_empty() {
                let avail = self.dst.len() - self.pos;
                if avail > 0 {
                    self.dst[self.pos..self.pos + avail].copy_from_slice(&s[..avail]);
                    self.pos += avail;
                    self.overflow.extend_from_slice(&s[avail..]);
                    return;
                }
            }
            self.overflow.extend_from_slice(s);
        }
        #[cold]
        #[inline(never)]
        fn reserve_extra_overflow(&mut self, extra: usize) {
            self.overflow.reserve(extra.saturating_sub(self.dst.len() - self.pos));
        }
    }
    #[cfg(feature = "deflate")]
    impl BitOut for SliceOrVecOut<'_> {
        #[inline(always)]
        fn push_byte(&mut self, b: u8) {
            if self.overflow.is_empty() && self.pos < self.dst.len() {
                self.dst[self.pos] = b;
                self.pos += 1;
            } else {
                self.push_byte_overflow(b);
            }
        }
        #[inline(always)]
        fn push_slice(&mut self, s: &[u8]) {
            if self.overflow.is_empty() && s.len() <= self.dst.len() - self.pos {
                self.dst[self.pos..self.pos + s.len()].copy_from_slice(s);
                self.pos += s.len();
            } else {
                self.push_slice_overflow(s);
            }
        }
        #[inline(always)]
        fn reserve_extra(&mut self, extra: usize) {
            if !self.overflow.is_empty() || extra > self.dst.len() - self.pos {
                self.reserve_extra_overflow(extra);
            }
        }
    }
    #[cfg(feature = "zstd")]
    pub(super) struct SliceOut<'a, const CHECKED: bool = false> {
        dst: &'a mut [u8],
        pub(super) pos: usize,
    }
    #[cfg(feature = "zstd")]
    impl<'a, const CHECKED: bool> SliceOut<'a, CHECKED> {
        pub(super) fn new(dst: &'a mut [u8]) -> Self {
            Self { dst, pos: 0 }
        }
    }
    #[cfg(feature = "zstd")]
    impl<const CHECKED: bool> BitOut for SliceOut<'_, CHECKED> {
        #[inline(always)]
        fn push_byte(&mut self, b: u8) {
            if CHECKED {
                if let Some(slot) = self.dst.get_mut(self.pos) {
                    *slot = b;
                    self.pos += 1;
                } else {
                    self.pos = usize::MAX;
                }
            } else {
                self.dst[self.pos] = b;
                self.pos += 1;
            }
        }
        #[inline(always)]
        fn push_slice(&mut self, s: &[u8]) {
            if CHECKED {
                let next = self.pos.saturating_add(s.len());
                if next <= self.dst.len() {
                    self.dst[self.pos..next].copy_from_slice(s);
                    self.pos = next;
                } else {
                    self.pos = usize::MAX;
                }
            } else {
                self.dst[self.pos..self.pos + s.len()].copy_from_slice(s);
                self.pos += s.len();
            }
        }
        #[cfg(any(feature = "deflate", feature = "brotli"))]
        #[inline(always)]
        fn reserve_extra(&mut self, _extra: usize) {}
    }
    #[cfg(feature = "deflate")]
    pub(super) enum DeflateBitSink<'a, 'b> {
        Vec(&'a mut alloc::vec::Vec<u8>),
        SliceOrVec(&'a mut SliceOrVecOut<'b>),
    }
    #[cfg(feature = "deflate")]
    impl BitOut for DeflateBitSink<'_, '_> {
        #[inline(never)]
        fn push_byte(&mut self, b: u8) {
            match self {
                Self::Vec(v) => v.push(b),
                Self::SliceOrVec(sv) => sv.push_byte(b),
            }
        }
        #[inline(never)]
        fn push_slice(&mut self, s: &[u8]) {
            match self {
                Self::Vec(v) => v.extend_from_slice(s),
                Self::SliceOrVec(sv) => sv.push_slice(s),
            }
        }
        #[inline(always)]
        fn reserve_extra(&mut self, extra: usize) {
            match self {
                Self::Vec(v) => v.reserve(extra),
                Self::SliceOrVec(sv) => sv.reserve_extra(extra),
            }
        }
    }
    /// Shared non-zero code-length scanner used by canonical Huffman builders.
    #[inline(always)]
    pub(super) fn for_each_nonzero_len(lengths: &[u8], mut f: impl FnMut(usize, u8) -> Result<(), super::CodecError>) -> Result<(), super::CodecError> {
        let (chunks, rem) = lengths.as_chunks::<8>();
        for (ci, ch) in chunks.iter().enumerate() {
            let mut w = u64::from_le_bytes(*ch);
            if w == 0 {
                continue;
            }
            let base = ci << 3;
            while w != 0 {
                let tz = (w.trailing_zeros() >> 3) as usize;
                f(base + tz, ch[tz])?;
                w &= !(0xFFu64 << (tz << 3));
            }
        }
        let rem_base = chunks.len() << 3;
        for (j, &l) in rem.iter().enumerate() {
            if l > 0 {
                f(rem_base + j, l)?;
            }
        }
        Ok(())
    }
    /// Computes canonical Huffman starting codes per bit length from `bl_count`.
    #[inline(always)]
    pub(super) fn canonical_next_codes<const N: usize>(bl_count: &[u16; N], max_bits: usize) -> [u16; N] {
        let (mut next_code, mut code) = ([0u16; N], 0u16);
        for b in 1..=max_bits {
            code = code.wrapping_add(bl_count[b - 1]) << 1;
            next_code[b] = code;
        }
        next_code
    }
    /// Fills strided fast-lookup Huffman decode table entries with 4x unrolling.
    #[cfg(any(feature = "deflate", feature = "brotli"))]
    #[inline(always)]
    pub(super) fn fill_huff_stride<T: Copy>(fast: &mut [T], entry: T, l: usize, rev: u16) {
        let (step, mut idx, len) = (1usize << l, usize::from(rev), fast.len());
        let step4 = step << 2;
        while idx + step4 <= len {
            (fast[idx], fast[idx + step], fast[idx + step * 2], fast[idx + step * 3]) = (entry, entry, entry, entry);
            idx += step4;
        }
        while idx < len {
            fast[idx] = entry;
            idx += step;
        }
    }
    /// Shared canonical Huffman length validation and `next_code` preparation for DEFLATE.
    #[cfg(feature = "deflate")]
    pub(super) fn prepare_canonical_huff(lengths: &[u8], nz_out: &mut [u16], allow_single_sym: bool, allow_incomplete_single: bool) -> Result<(u8, usize, u16, [u16; 16], bool), CodecError> {
        let (mut counts, mut max_bits, mut non_zero, mut last_sym) = ([0u16; 16], 0u8, 0usize, 0u16);
        for_each_nonzero_len(lengths, |sym, l| {
            bail_if!(l > 15, CodecError::InvalidData);
            counts[usize::from(l)] += 1;
            max_bits = max_bits.max(l);
            if non_zero < nz_out.len() {
                nz_out[non_zero] = ((sym as u16) << 4) | u16::from(l);
            }
            non_zero += 1;
            last_sym = sym as u16;
            Ok(())
        })?;
        if max_bits == 0 || (allow_single_sym && non_zero == 1) {
            return Ok((max_bits, non_zero, last_sym, [0u16; 16], false));
        }
        let mut left = 1i32;
        for &c in &counts[1..=usize::from(max_bits)] {
            left = (left << 1) - i32::from(c);
            bail_if!(left < 0, CodecError::InvalidData);
        }
        bail_if!(left > 0 && !(allow_incomplete_single && max_bits == 1 && counts[1] == 1), CodecError::InvalidData);
        let next_code = canonical_next_codes(&counts, usize::from(max_bits));
        Ok((max_bits, non_zero, last_sym, next_code, left > 0))
    }
    /// Shared LSB-first bit-writer used by DEFLATE, Zstandard, and Brotli encoders.
    pub(super) struct LsbBitWriter<'a, W: BitOut = alloc::vec::Vec<u8>> {
        pub(super) out: &'a mut W,
        bit_buf: u64,
        bit_len: u8,
    }
    impl<'a, W: BitOut> LsbBitWriter<'a, W> {
        #[cfg(feature = "zstd")]
        pub(super) fn new(out: &'a mut W) -> Self {
            Self { out, bit_buf: 0, bit_len: 0 }
        }
        #[inline(always)]
        pub(super) fn from_parts(out: &'a mut W, bit_buf: u64, bit_len: u8) -> Self {
            Self { out, bit_buf, bit_len }
        }
        /// Appends pre-masked `nbits` bits and flushes 32 bits at a time (DEFLATE hot path).
        #[inline(always)]
        pub(super) fn put_bits_fast(&mut self, bits: u32, nbits: u8) {
            self.bit_buf |= u64::from(bits) << self.bit_len;
            self.bit_len += nbits;
            if self.bit_len >= 32 {
                self.out.push_slice(&(self.bit_buf as u32).to_le_bytes());
                self.bit_buf >>= 32;
                self.bit_len -= 32;
            }
        }
        /// Appends `nbits` low bits of `val` (masking any higher bits) and flushes 32 bits at a time.
        #[cfg(any(feature = "brotli", feature = "zstd"))]
        #[inline(always)]
        pub(super) fn put_bits(&mut self, val: u32, nbits: u8) {
            if nbits > 0 {
                let mask = if nbits >= 32 { u32::MAX } else { (1u32 << nbits) - 1 };
                self.put_bits_fast(val & mask, nbits);
            }
        }
        /// Flushes all complete bytes currently buffered in `bit_buf`, leaving `bit_len < 8`.
        #[inline(always)]
        pub(super) fn flush_bytes(&mut self) {
            while self.bit_len >= 8 {
                self.out.push_byte((self.bit_buf & 0xFF) as u8);
                self.bit_buf >>= 8;
                self.bit_len -= 8;
            }
        }
        /// Pads any remaining partial byte with zero bits and flushes it.
        #[inline(always)]
        pub(super) fn align_zero(&mut self) {
            self.flush_bytes();
            if self.bit_len > 0 {
                self.out.push_byte((self.bit_buf & 0xFF) as u8);
                self.bit_buf = 0;
                self.bit_len = 0;
            }
        }
        /// Writes a single `1` sentinel bit and flushes the final partial byte (RFC 8878 reverse streams).
        #[cfg(feature = "zstd")]
        #[inline(always)]
        pub(super) fn finish_with_sentinel(mut self) {
            self.put_bits_fast(1, 1);
            self.flush_bytes();
            if self.bit_len > 0 {
                self.out.push_byte((self.bit_buf & 0xFF) as u8);
            }
        }
        #[cfg(any(feature = "deflate", feature = "brotli"))]
        pub(super) fn into_parts(self) -> (u64, u8) {
            (self.bit_buf, self.bit_len)
        }
        #[cfg(feature = "brotli")]
        #[inline(always)]
        pub(super) fn into_parts_flushed(mut self) -> (u64, u8) {
            self.flush_bytes();
            (self.bit_buf, self.bit_len)
        }
    }
    fn copy_match_overlap(output: &mut [u8], start: usize, dist: usize, take: usize) {
        let src = start - dist;
        let (prev, cur) = output.split_at_mut(start);
        let dst = &mut cur[..take];
        if dist < 8 {
            let mut pat = [0u8; 16];
            pat[..dist].copy_from_slice(&prev[src..start]);
            let mut plen = dist;
            while plen <= 8 {
                pat.copy_within(0..plen, plen);
                plen <<= 1;
            }
            let mut pos = 0usize;
            while pos + plen <= take {
                dst[pos..pos + plen].copy_from_slice(&pat[..plen]);
                pos += plen;
            }
            if pos < take {
                dst[pos..take].copy_from_slice(&pat[..take - pos]);
            }
            return;
        }
        dst[..dist].copy_from_slice(&prev[src..start]);
        let mut copied = dist;
        while copied < take {
            let step = copied.min(take - copied);
            let (done, rest) = dst.split_at_mut(copied);
            rest[..step].copy_from_slice(&done[..step]);
            copied += step;
        }
    }
    #[inline(always)]
    pub(super) fn copy_match_in_output(output: &mut [u8], start: usize, dist: usize, take: usize) {
        if dist >= take {
            let src = start - dist;
            let (prev, cur) = output.split_at_mut(start);
            let s = &prev[src..src + take];
            let d = &mut cur[..take];
            if take <= 32 {
                if take >= 16 {
                    d[..16].copy_from_slice(&s[..16]);
                    d[take - 16..].copy_from_slice(&s[take - 16..]);
                } else if take >= 8 {
                    d[..8].copy_from_slice(&s[..8]);
                    d[take - 8..].copy_from_slice(&s[take - 8..]);
                } else if take >= 4 {
                    d[..4].copy_from_slice(&s[..4]);
                    d[take - 4..].copy_from_slice(&s[take - 4..]);
                } else if take > 0 {
                    d[0] = s[0];
                    if take >= 2 {
                        d[1] = s[1];
                        if take == 3 {
                            d[2] = s[2];
                        }
                    }
                }
            } else {
                d.copy_from_slice(s);
            }
        } else if dist == 1 {
            let b = output[start - 1];
            output[start..start + take].fill(b);
        } else {
            copy_match_overlap(output, start, dist, take);
        }
    }
    /// Bounded circular history window shared by DEFLATE, Zstandard, and Brotli decoders.
    #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
    #[derive(Clone, Debug)]
    pub(super) struct RingWindow {
        buf: alloc::vec::Vec<u8>,
        pub(super) cap: usize,
        head: usize,
        pub(super) total_written: u64,
    }
    #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
    impl RingWindow {
        pub(super) const fn with_cap(cap: usize) -> Self {
            Self { buf: alloc::vec::Vec::new(), cap, head: 0, total_written: 0 }
        }
        #[cfg(any(feature = "brotli", feature = "zstd"))]
        pub(super) const fn new() -> Self {
            Self::with_cap(0)
        }
        #[cfg(feature = "deflate")]
        #[inline(always)]
        pub(super) fn len(&self) -> usize {
            self.buf.len()
        }
        pub(super) fn reset(&mut self, cap: usize) {
            self.buf.clear();
            (self.cap, self.head, self.total_written) = (cap, 0, 0);
        }
        pub(super) fn push_slice(&mut self, data: &[u8]) {
            let (len, cap) = (data.len(), self.cap);
            if len == 0 {
                return;
            }
            self.total_written = self.total_written.saturating_add(len as u64);
            if cap == 0 {
                return;
            }
            if len >= cap {
                let src = &data[len - cap..];
                if self.buf.len() < cap {
                    self.buf.clear();
                    self.buf.extend_from_slice(src);
                } else {
                    self.buf[..cap].copy_from_slice(src);
                }
                self.head = 0;
                return;
            }
            if self.buf.len() < cap {
                let room = cap - self.buf.len();
                if len <= room {
                    self.buf.extend_from_slice(data);
                    self.head = if self.buf.len() == cap { 0 } else { self.buf.len() };
                    return;
                }
                self.buf.extend_from_slice(&data[..room]);
                self.buf[..len - room].copy_from_slice(&data[room..]);
                self.head = len - room;
                return;
            }
            let first = (cap - self.head).min(len);
            self.buf[self.head..self.head + first].copy_from_slice(&data[..first]);
            let rem = len - first;
            if rem > 0 {
                self.buf[..rem].copy_from_slice(&data[first..]);
                self.head = rem;
            } else {
                self.head = if self.head + first == cap { 0 } else { self.head + first };
            }
        }
        /// Copies `dst.len()` bytes starting `offset` bytes back in the history window into `dst` without mutating the ring (`dst.len() <= offset` required).
        pub(super) fn copy_from_history(&self, offset: usize, dst: &mut [u8]) {
            let len = dst.len();
            let buf_len = self.buf.len();
            if len == 0 || offset == 0 || offset > buf_len {
                return;
            }
            let src_idx = if self.head >= offset { self.head - offset } else { buf_len + self.head - offset };
            let first = (buf_len - src_idx).min(len);
            dst[..first].copy_from_slice(&self.buf[src_idx..src_idx + first]);
            if first < len {
                dst[first..].copy_from_slice(&self.buf[..len - first]);
            }
        }
        /// Copies a `take`-byte LZ match at `offset` bytes back into `output[op..op + take]`, reading from `output[start_out..op]` when possible and falling back to ring history.
        #[inline(always)]
        pub(super) fn copy_match_direct(&self, start_out: usize, op: usize, offset: usize, take: usize, output: &mut [u8]) {
            let op_rel = op - start_out;
            if offset <= op_rel {
                copy_match_in_output(output, op, offset, take);
            } else {
                let from_ring = offset - op_rel;
                let ring_take = take.min(from_ring);
                self.copy_from_history(from_ring, &mut output[op..op + ring_take]);
                let mut copied = ring_take;
                while copied < take {
                    let src_pos = start_out + (copied - from_ring);
                    let step = offset.min(take - copied);
                    output.copy_within(src_pos..src_pos + step, op + copied);
                    copied += step;
                }
            }
        }
    }
    #[inline(always)]
    fn sort_small<T: Ord + Copy, const THRESH: usize>(s: &mut [T]) {
        if s.len() <= THRESH {
            for i in 1..s.len() {
                let key = s[i];
                let mut j = i;
                while j > 0 && s[j - 1] > key {
                    s[j] = s[j - 1];
                    j -= 1;
                }
                s[j] = key;
            }
        } else {
            s.sort_unstable();
        }
    }
    #[inline(never)]
    fn build_huff_core(n: usize, max_bits: u8, lens: &mut [u8], a: &mut [u32], sym_ids: &mut [u16]) -> [u16; 16] {
        sort_small::<u32, 48>(&mut a[..n]);
        for i in 0..n {
            sym_ids[i] = (a[i] & 0x3FF) as u16;
            a[i] >>= 10;
        }
        // Phase 1: build internal nodes and parent pointers in a[0..n-1].
        let (mut leaf, mut root) = (0usize, 0usize);
        for next in 0..(n - 1) {
            let mut pop = || {
                if leaf >= n || (root < next && a[root] < a[leaf]) {
                    let v = a[root];
                    a[root] = next as u32;
                    root += 1;
                    v
                } else {
                    let v = a[leaf];
                    leaf += 1;
                    v
                }
            };
            a[next] = pop().saturating_add(pop());
        }
        // Phase 2: convert internal-node parent pointers into node depths.
        a[n - 2] = 0;
        for i in (0..(n - 2)).rev() {
            a[i] = a[a[i] as usize] + 1;
        }
        // Phase 3: tally leaf depths directly into bl_count and clamp to max_bits.
        let mut bl_count = [0u16; 16];
        let mb = usize::from(max_bits);
        let mut kraft = 0u32;
        let target = 1u32 << mb;
        let (mut avail, mut depth, mut cur_root, mut leaves_left) = (1usize, 0usize, (n - 2) as isize, n);
        while leaves_left > 0 {
            let mut used = 0usize;
            while cur_root >= 0 && a[cur_root as usize] as usize == depth {
                used += 1;
                cur_root -= 1;
            }
            let leaf_cnt = avail - used;
            if leaf_cnt > 0 {
                let cd = depth.min(mb);
                bl_count[cd] += leaf_cnt as u16;
                kraft += (leaf_cnt as u32) << (mb - cd);
                leaves_left -= leaf_cnt;
            }
            avail = used * 2;
            depth += 1;
        }
        while kraft > target {
            let mut d = mb - 1;
            while d > 0 && bl_count[d] == 0 {
                d -= 1;
            }
            if d == 0 {
                break;
            }
            bl_count[d] -= 1;
            bl_count[d + 1] += 1;
            kraft -= 1u32 << (mb - d - 1);
        }
        while kraft < target {
            let mut moved = false;
            let mut d = 2usize;
            while d <= mb {
                let gain = 1u32 << (mb - d);
                if bl_count[d] > 0 && kraft + gain <= target {
                    bl_count[d] -= 1;
                    bl_count[d - 1] += 1;
                    kraft += gain;
                    moved = true;
                    break;
                }
                d += 1;
            }
            if !moved {
                break;
            }
        }
        let mut sym_idx = n;
        for (d, &cnt) in bl_count.iter().enumerate().take(mb + 1).skip(1) {
            for _ in 0..cnt {
                if sym_idx == 0 {
                    break;
                }
                sym_idx -= 1;
                lens[sym_ids[sym_idx] as usize] = d as u8;
            }
        }
        bl_count
    }
    #[inline(always)]
    fn next_rev_code(next_code: &mut [u16; 16], l: u8) -> u16 {
        let c = next_code[usize::from(l)];
        next_code[usize::from(l)] = c + 1;
        bit_rev_u16(c, l)
    }
    /// Scratch-backed Moffat-Katajainen length-limited Huffman code-length (and optional canonical code) builder (`N <= 1024`, `max_bits <= 15`).
    #[inline(never)]
    pub(super) fn build_huff_lengths_opt_codes(freqs: &[u32], max_bits: u8, lens: &mut [u8], codes: Option<&mut [u16]>, a: &mut [u32], sym_ids: &mut [u16]) {
        let mut limit = freqs.len().min(lens.len()).min(a.len()).min(sym_ids.len());
        if let Some(ref c) = codes {
            limit = limit.min(c.len());
        }
        lens[..limit].fill(0);
        let mut n = 0usize;
        for (s, &f) in freqs[..limit].iter().enumerate() {
            if f > 0 {
                a[n] = (f.min((1 << 22) - 1) << 10) | (s as u32);
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        if n == 1 {
            let s = (a[0] & 0x3FF) as usize;
            lens[s] = 1;
            if let Some(c) = codes {
                c[s] = 0;
            }
            return;
        }
        let bl_count = build_huff_core(n, max_bits, lens, a, sym_ids);
        if let Some(codes) = codes {
            let mut next_code = canonical_next_codes(&bl_count, usize::from(max_bits));
            let _ = for_each_nonzero_len(&lens[..limit], |s, l| {
                codes[s] = next_rev_code(&mut next_code, l);
                Ok(())
            });
        }
    }
    /// Sparse Moffat-Katajainen Huffman code-length + canonical code builder operating only on pre-collected `active` symbol indices (caller guarantees `lens` is pre-zeroed).
    #[cfg(feature = "brotli")]
    #[inline(never)]
    pub(super) fn build_huff_lengths_from_active(active: &mut [u16], freqs: &[u32], max_bits: u8, lens: &mut [u8], codes: &mut [u16], a: &mut [u32], sym_ids: &mut [u16]) {
        let n = active.len();
        if n <= 1 {
            if n == 1 {
                let s = usize::from(active[0]);
                lens[s] = 1;
                codes[s] = 0;
            }
            return;
        }
        sort_small::<u16, 32>(active);
        for (i, &sym) in active.iter().enumerate() {
            let s = usize::from(sym);
            a[i] = (freqs[s].min((1 << 22) - 1) << 10) | u32::from(sym);
        }
        let bl_count = build_huff_core(n, max_bits, lens, a, sym_ids);
        let mut next_code = canonical_next_codes(&bl_count, usize::from(max_bits));
        for &sym in active.iter() {
            let s = usize::from(sym);
            codes[s] = next_rev_code(&mut next_code, lens[s]);
        }
    }
    /// Scratch-backed Moffat-Katajainen length-limited Huffman code-length builder (`N <= 1024`, `max_bits <= 15`).
    #[cfg(any(feature = "deflate", feature = "zstd"))]
    pub(super) fn build_huff_lengths_with_scratch(freqs: &[u32], max_bits: u8, lens: &mut [u8], a: &mut [u32], sym_ids: &mut [u16]) {
        build_huff_lengths_opt_codes(freqs, max_bits, lens, None, a, sym_ids);
    }
    /// Fused Moffat-Katajainen length-limited Huffman code-length + LSB-first canonical code builder (single pass).
    #[cfg(feature = "brotli")]
    pub(super) fn build_huff_lengths_and_codes_with_scratch(freqs: &[u32], max_bits: u8, lens: &mut [u8], codes: &mut [u16], a: &mut [u32], sym_ids: &mut [u16]) {
        build_huff_lengths_opt_codes(freqs, max_bits, lens, Some(codes), a, sym_ids);
    }
    /// Stack-allocated Moffat-Katajainen length-limited Huffman code-length builder (`N <= 1024`, `max_bits <= 15`).
    #[cfg(feature = "deflate")]
    #[inline(never)]
    pub(super) fn build_huff_lengths<const N: usize>(freqs: &[u32], max_bits: u8, lens: &mut [u8]) {
        let mut a = [0u32; N];
        let mut sym_ids = [0u16; N];
        build_huff_lengths_with_scratch(freqs, max_bits, lens, &mut a, &mut sym_ids);
    }
    /// Builds LSB-first bit-reversed canonical Huffman codes from symbol bit-lengths (`lens <= 15`).
    #[cfg(feature = "deflate")]
    pub(super) fn build_canonical_codes(lens: &[u8], codes: &mut [u16]) {
        let mut bl_count = [0u16; 16];
        let mut nz = [0u16; 64];
        let mut nz_cnt = 0usize;
        let _ = for_each_nonzero_len(lens, |sym, l| {
            bl_count[usize::from(l)] += 1;
            if nz_cnt < 64 {
                nz[nz_cnt] = ((sym as u16) << 4) | u16::from(l);
            }
            nz_cnt += 1;
            Ok(())
        });
        let mut next_code = canonical_next_codes(&bl_count, 15);
        if nz_cnt <= 64 {
            for &p in &nz[..nz_cnt] {
                codes[(p >> 4) as usize] = next_rev_code(&mut next_code, (p & 0x0F) as u8);
            }
        } else {
            for (i, &l) in lens.iter().enumerate() {
                codes[i] = if l > 0 { next_rev_code(&mut next_code, l) } else { 0 };
            }
        }
    }
}
#[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
use lz_common::*;
#[cfg(feature = "deflate")]
mod inflate_deflate {
    use super::inflate::finish_step;
    use super::{adler32_update, bit_rev_u16, check_done, crc32_update, fill_fixed, CodecError as CE, CodecProgress, GzipHeader, StreamCodec, ZlibDict, DEFAULT_MAX_GZIP_HEADER_BYTES, DEFLATE_TABLES};
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use marbhttp_header_secure::bail_if;
    const LIT_FAST_BITS: usize = 10;
    const LIT_FAST_SIZE: usize = 1 << LIT_FAST_BITS;
    const DIST_FAST_BITS: usize = 8;
    const DIST_FAST_SIZE: usize = 1 << DIST_FAST_BITS;
    const FIXED_LIT_BITS: usize = 9;
    const FIXED_LIT_SIZE: usize = 1 << FIXED_LIT_BITS;
    const FIXED_LIT_MASK: u64 = (FIXED_LIT_SIZE as u64) - 1;
    const SUB_FLAG: u32 = 1u32 << 31;
    const TAG_EOB: u32 = 1u32 << 28;
    const TAG_LEN: u32 = 2u32 << 28;
    const TAG_INV: u32 = 3u32 << 28;
    const TAG_MASK: u32 = 3u32 << 28;
    const DIST_INV_FLAG: u32 = 1u32 << 15;
    #[inline(always)]
    const fn pack_lit_entry(sym: usize, len: usize) -> u32 {
        if sym < 256 {
            ((sym as u32) << 16) | (len as u32)
        } else if sym == 256 {
            TAG_EOB | (len as u32)
        } else if sym <= 285 {
            let idx = sym - 257;
            TAG_LEN | ((DEFLATE_TABLES.len_base[idx] as u32) << 16) | ((DEFLATE_TABLES.len_extra[idx] as u32) << 8) | (len as u32)
        } else {
            TAG_INV | (len as u32)
        }
    }
    #[inline(always)]
    const fn pack_dist_entry(sym: usize, len: usize) -> u32 {
        if sym < 30 {
            ((DEFLATE_TABLES.dist_base[sym] as u32) << 16) | ((DEFLATE_TABLES.dist_extra[sym] as u32) << 8) | (len as u32)
        } else {
            DIST_INV_FLAG | (len as u32)
        }
    }
    #[inline(always)]
    const fn pack_entry<const KIND: u8>(sym: usize, len: usize) -> u32 {
        match KIND {
            1 => pack_lit_entry(sym, len),
            2 => pack_dist_entry(sym, len),
            _ => ((len as u32) << 9) | (sym as u32),
        }
    }
    static FIXED_LIT_FAST: super::Aligned64<[u32; FIXED_LIT_SIZE]> = {
        let mut fast = [0u32; FIXED_LIT_SIZE];
        let mut sym = 0usize;
        while sym < 288 {
            let (raw, len) = if sym <= 143 {
                ((0x30 + sym) as u16, 8usize)
            } else if sym <= 255 {
                ((0x190 + (sym - 144)) as u16, 9usize)
            } else if sym <= 279 {
                ((sym - 256) as u16, 7usize)
            } else {
                ((0xC0 + (sym - 280)) as u16, 8usize)
            };
            let entry = pack_lit_entry(sym, len);
            let step = 1usize << len;
            let mut p = bit_rev_u16(raw, len as u8) as usize;
            while p < FIXED_LIT_SIZE {
                fast[p] = entry;
                p += step;
            }
            sym += 1;
        }
        super::Aligned64(fast)
    };
    static FIXED_DIST_FAST: super::Aligned64<[u32; 32]> = {
        let mut fast = [0u32; 32];
        let mut i = 0usize;
        while i < 32 {
            fast[i] = pack_dist_entry(bit_rev_u16(i as u16, 5) as usize, 5);
            i += 1;
        }
        super::Aligned64(fast)
    };
    #[inline(always)]
    fn decode_fixed_lit(bits: u64, nbits: u8) -> Option<u32> {
        let entry = FIXED_LIT_FAST.0[(bits & FIXED_LIT_MASK) as usize];
        let len = (entry & 0xFF) as u8;
        (nbits >= len).then_some(entry)
    }
    #[inline(always)]
    fn decode_fixed_dist(bits: u64, nbits: u8) -> Option<u32> {
        (nbits >= 5).then_some(FIXED_DIST_FAST.0[(bits & 31) as usize])
    }
    #[repr(C, align(64))]
    #[derive(Clone, Debug)]
    struct HuffTable<const MAX_SYMS: usize, const FAST_BITS: usize, const FAST_SIZE: usize, const SUB_CAP: usize, const KIND: u8> {
        fast: [u32; FAST_SIZE],
        sub: [u32; SUB_CAP],
        fast_mask: u64,
        max_bits: u8,
        direct_complete: bool,
    }
    impl<const MAX_SYMS: usize, const FAST_BITS: usize, const FAST_SIZE: usize, const SUB_CAP: usize, const KIND: u8> HuffTable<MAX_SYMS, FAST_BITS, FAST_SIZE, SUB_CAP, KIND> {
        const fn empty() -> Self {
            Self { fast: [0u32; FAST_SIZE], sub: [0u32; SUB_CAP], fast_mask: 0, max_bits: 0, direct_complete: false }
        }
        #[cold]
        #[inline(never)]
        fn sub_entry(&self, entry: u32, bits: u64) -> u32 {
            let sub_bits = ((entry >> 16) & 0xFF) as u8;
            let sub_off = (entry & 0xFFFF) as usize;
            self.sub[(sub_off + (((bits >> FAST_BITS) & ((1u64 << sub_bits) - 1)) as usize)) & (SUB_CAP - 1)]
        }
        #[inline(always)]
        fn decode(&self, bits: u64, nbits: u8) -> Result<Option<u32>, CE> {
            bail_if!(self.max_bits == 0, CE::InvalidData);
            let mut entry = self.fast[((bits & self.fast_mask) as usize) & (FAST_SIZE - 1)];
            if entry == 0 {
                return if nbits == 0 { Ok(None) } else { Err(CE::InvalidData) };
            }
            if (entry & SUB_FLAG) != 0 {
                entry = self.sub_entry(entry, bits);
                bail_if!(entry == 0, CE::InvalidData);
            }
            let len = (entry & 0xFF) as u8;
            Ok((nbits >= len).then_some(entry))
        }
        #[inline(always)]
        fn decode_fast_with_mask(&self, bits: u64, mask: u64) -> Result<u32, CE> {
            let mut entry = self.fast[((bits & mask) as usize) & (FAST_SIZE - 1)];
            if (entry & SUB_FLAG) != 0 {
                entry = self.sub_entry(entry, bits);
            }
            bail_if!(entry == 0, CE::InvalidData);
            Ok(entry)
        }
        #[inline(always)]
        fn fill_fast(fast: &mut [u32], sym: usize, l: usize, rev: u16) {
            super::fill_huff_stride(fast, pack_entry::<KIND>(sym, l), l, rev);
        }
        #[cold]
        fn build_with_long(&mut self, lengths: &[u8], next_code: &mut [u16; 16], table_size: usize) -> Result<(), CE> {
            let mut long_syms = [(0u16, 0u8, 0u16); MAX_SYMS];
            let mut n_long = 0usize;
            let fast = &mut self.fast[..table_size];
            for (sym, &len) in lengths.iter().enumerate() {
                if len == 0 {
                    continue;
                }
                let l = len as usize;
                let rev = bit_rev_u16(next_code[l], len);
                next_code[l] += 1;
                if l <= FAST_BITS {
                    Self::fill_fast(fast, sym, l, rev);
                } else {
                    long_syms[n_long] = (sym as u16, len, rev);
                    n_long += 1;
                }
            }
            let mut sub_max = [0u8; FAST_SIZE];
            for &(_, len, rev) in &long_syms[..n_long] {
                let p = (rev as usize) & (FAST_SIZE - 1);
                sub_max[p] = sub_max[p].max(len - FAST_BITS as u8);
            }
            let mut sub_used = 0usize;
            for &(sym, len, rev) in &long_syms[..n_long] {
                let p = (rev as usize) & (FAST_SIZE - 1);
                if self.fast[p] == 0 {
                    let sb = sub_max[p];
                    let sub_size = 1usize << sb;
                    bail_if!(sub_used + sub_size > SUB_CAP, CE::InvalidData);
                    self.sub[sub_used..sub_used + sub_size].fill(0);
                    self.fast[p] = SUB_FLAG | (u32::from(sb) << 16) | (sub_used as u32);
                    sub_used += sub_size;
                }
                let f = self.fast[p];
                let (base, sub_size, entry, step) = ((f & 0xFFFF) as usize, 1usize << ((f >> 16) & 0xFF), pack_entry::<KIND>(sym as usize, len as usize), 1usize << (usize::from(len) - FAST_BITS));
                let sub = &mut self.sub[base..base + sub_size];
                let mut idx = (rev as usize) >> FAST_BITS;
                while idx < sub.len() {
                    sub[idx] = entry;
                    idx += step;
                }
            }
            Ok(())
        }
        fn build(&mut self, lengths: &[u8], allow_single: bool) -> Result<(), CE> {
            bail_if!(lengths.len() > MAX_SYMS, CE::InvalidData);
            let mut nz = [0u16; MAX_SYMS];
            let (max_bits, nz_cnt, _, mut next_code, incomplete) = super::prepare_canonical_huff(lengths, &mut nz, false, allow_single)?;
            self.max_bits = max_bits;
            self.direct_complete = max_bits > 0 && !incomplete && usize::from(max_bits) <= FAST_BITS;
            if max_bits == 0 {
                bail_if!(!allow_single, CE::InvalidData);
                (self.fast_mask, self.fast[0]) = (0, 0);
                return Ok(());
            }
            let table_size = 1usize << usize::from(max_bits).min(FAST_BITS);
            self.fast_mask = (table_size as u64) - 1;
            if incomplete || usize::from(max_bits) > FAST_BITS {
                self.fast[..table_size].fill(0);
            }
            if MAX_SYMS > 19 && usize::from(max_bits) > FAST_BITS {
                return self.build_with_long(lengths, &mut next_code, table_size);
            }
            let fast = &mut self.fast[..table_size];
            for &p in &nz[..nz_cnt] {
                let (sym, len) = ((p >> 4) as usize, (p & 0x0F) as u8);
                let l = usize::from(len);
                let rev = bit_rev_u16(next_code[l], len);
                next_code[l] += 1;
                Self::fill_fast(fast, sym, l, rev);
            }
            Ok(())
        }
    }
    #[derive(Clone, Debug)]
    struct DynTables {
        lit: HuffTable<288, LIT_FAST_BITS, LIT_FAST_SIZE, 1024, 1>,
        dist: HuffTable<32, DIST_FAST_BITS, DIST_FAST_SIZE, 512, 2>,
        cl: HuffTable<19, 7, 128, 1, 0>,
        cl_lens: [u8; 19],
        code_lens: [u8; 320],
    }
    impl DynTables {
        fn new() -> Self {
            Self { lit: HuffTable::empty(), dist: HuffTable::empty(), cl: HuffTable::empty(), cl_lens: [0; 19], code_lens: [0; 320] }
        }
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum InfState {
        #[default]
        BlockHeader,
        StoredLen,
        StoredData,
        DynHeader,
        DynCodeLens,
        DynLengths,
        HuffLitLen,
        HuffLenExtra(u16, u8),
        HuffDist(u16),
        HuffDistExtra(u16, u16, u8),
        Copy(u16, u16),
        Done,
        Errored(CE),
    }
    /// Pure-Rust, zero-dependency streaming RFC 1951 DEFLATE decoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct DeflateDecoder {
        state: InfState,
        bfinal: bool,
        use_fixed: bool,
        nbits: u8,
        stored_rem: u16,
        hlit: u16,
        hdist: u16,
        hclen: u8,
        cl_idx: u16,
        bits: u64,
        ring: super::RingWindow,
        dyn_tables: Option<Box<DynTables>>,
    }
    const _: () = assert!(core::mem::size_of::<DeflateDecoder>() <= 96);
    marbhttp_header_secure::impl_default!(DeflateDecoder => Self::new());
    impl DeflateDecoder {
        /// Creates a new streaming RFC 1951 DEFLATE decoder (lazily allocates its 32 KiB sliding window and dynamic tables on first use).
        pub fn new() -> Self {
            Self::with_window_bits(15)
        }
        /// Creates a new streaming RFC 1951 DEFLATE decoder with an LZ77 sliding window of `2^window_bits` bytes (`window_bits` clamped to `8..=15`).
        pub fn with_window_bits(window_bits: u8) -> Self {
            let wb = window_bits.clamp(8, 15);
            Self {
                state: InfState::BlockHeader,
                bfinal: false,
                use_fixed: false,
                nbits: 0,
                stored_rem: 0,
                hlit: 0,
                hdist: 0,
                hclen: 0,
                cl_idx: 0,
                bits: 0,
                ring: super::RingWindow::with_cap(1usize << wb),
                dyn_tables: None,
            }
        }
        /// Returns the configured LZ77 sliding-window bits (`8..=15`).
        #[inline(always)]
        pub const fn window_bits(&self) -> u8 {
            self.ring.cap.trailing_zeros() as u8
        }
        #[inline(always)]
        pub(crate) const fn is_at_block_boundary(&self) -> bool {
            matches!(self.state, InfState::BlockHeader | InfState::Done) && self.nbits < 8
        }
        /// Seeds the 32 KiB DEFLATE history window with the trailing bytes of a preset dictionary without producing output.
        pub(super) fn seed_dictionary(&mut self, dict: &[u8]) {
            self.ring.push_slice(dict);
        }
        #[inline(always)]
        fn decode_lit(&self) -> Result<Option<u32>, CE> {
            if !self.use_fixed
                && let Some(dt) = self.dyn_tables.as_deref()
            {
                return dt.lit.decode(self.bits, self.nbits);
            }
            Ok(decode_fixed_lit(self.bits, self.nbits))
        }
        #[inline(always)]
        fn decode_dist(&self) -> Result<Option<u32>, CE> {
            if !self.use_fixed
                && let Some(dt) = self.dyn_tables.as_deref()
            {
                return dt.dist.decode(self.bits, self.nbits);
            }
            Ok(decode_fixed_dist(self.bits, self.nbits))
        }
        #[inline(always)]
        fn refill(&mut self, input: &[u8], in_pos: &mut usize) {
            if self.nbits < 56 && !super::refill_lsb64::<true>(input, in_pos, &mut self.bits, &mut self.nbits) {
                while self.nbits <= 56 && *in_pos < input.len() {
                    self.bits |= u64::from(input[*in_pos]) << self.nbits;
                    self.nbits += 8;
                    *in_pos += 1;
                }
            }
        }
        #[inline(always)]
        fn take_bits(&mut self, n: u8) -> Option<u32> {
            if self.nbits < n {
                return None;
            }
            let v = (self.bits & ((1u64 << n) - 1)) as u32;
            self.bits >>= n;
            self.nbits -= n;
            Some(v)
        }
        #[inline(always)]
        pub(super) fn copy_match_in_output(output: &mut [u8], start: usize, dist: usize, take: usize) {
            super::copy_match_in_output(output, start, dist, take);
        }
        #[inline(always)]
        fn copy_match(&self, take: usize, dist: usize, output: &mut [u8], out_pos: &mut usize) {
            self.ring.copy_match_direct(0, *out_pos, dist, take, output);
            *out_pos += take;
        }
        fn rewind_unused_bytes(&mut self, in_pos: &mut usize) {
            let back = ((self.nbits / 8) as usize).min(*in_pos);
            if back > 0 {
                *in_pos -= back;
                self.nbits -= (back as u8) * 8;
                self.bits &= (1u64 << self.nbits) - 1;
            }
        }
        #[inline(always)]
        const fn has_unused_bytes(&self) -> bool {
            self.nbits >= 8
        }
        fn drain_unused_bytes(&mut self, dst: &mut [u8]) -> usize {
            let pad = self.nbits & 7;
            self.bits >>= pad;
            self.nbits -= pad;
            let mut n = 0;
            while self.nbits >= 8 && n < dst.len() {
                dst[n] = (self.bits & 0xFF) as u8;
                self.bits >>= 8;
                self.nbits -= 8;
                n += 1;
            }
            n
        }
        #[inline(always)]
        fn refill_fast64(input: &[u8], ip: &mut usize, bits: &mut u64, nbits: &mut u8) -> bool {
            super::refill_lsb64::<true>(input, ip, bits, nbits)
        }
        fn inflate_huff_fast_loop<const MIN_BITS: u8>(
            &mut self, input: &[u8], output: &mut [u8], win_filled: usize, state: (&mut u64, &mut u8, &mut usize, &mut usize),
            (dec_lit, dec_lit2, dec_dist): (impl Fn(u64) -> Result<u32, CE>, impl Fn(u64) -> u32, impl Fn(u64) -> Result<u32, CE>),
        ) -> Result<bool, CE> {
            let (mut bits, mut nbits, mut ip, mut op) = (*state.0, *state.1, *state.2, *state.3);
            let out_len = output.len();
            if nbits >= 64 && ip > 0 {
                ip -= 1;
                nbits -= 8;
                bits &= (1u64 << nbits) - 1;
            }
            let res: Result<bool, CE> = (|| {
                while op < out_len {
                    if nbits < MIN_BITS {
                        if let Some(ch) = input[ip..].first_chunk::<8>() {
                            bits |= u64::from_le_bytes(*ch) << nbits;
                            ip += ((63 - nbits) >> 3) as usize;
                            nbits |= 56;
                        } else {
                            bits &= (1u64 << nbits) - 1;
                            while ip < input.len() && nbits <= 56 {
                                bits |= u64::from(input[ip]) << nbits;
                                nbits += 8;
                                ip += 1;
                            }
                            if nbits < MIN_BITS {
                                // Inline end-of-block tail for the last few bytes when MIN_BITS <= 36 (direct_complete/FIXED).
                                while nbits > 0 {
                                    let entry = dec_lit(bits)?;
                                    let bu = (entry & 0xFF) as u8;
                                    if nbits < bu {
                                        break;
                                    }
                                    if entry < TAG_EOB {
                                        if op >= out_len {
                                            break;
                                        }
                                        bits >>= bu;
                                        nbits -= bu;
                                        output[op] = (entry >> 16) as u8;
                                        op += 1;
                                    } else if (entry & TAG_MASK) == TAG_EOB {
                                        bits >>= bu;
                                        nbits -= bu;
                                        self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                                        return Ok(true);
                                    } else {
                                        break;
                                    }
                                }
                                break;
                            }
                        }
                    }
                    let entry = dec_lit(bits)?;
                    let bu = (entry & 0xFF) as u8;
                    bits >>= bu;
                    nbits -= bu;
                    if entry < TAG_EOB {
                        output[op] = (entry >> 16) as u8;
                        op += 1;
                        for _ in 0..3 {
                            if op >= out_len || nbits < LIT_FAST_BITS as u8 {
                                break;
                            }
                            let e2 = dec_lit2(bits);
                            if e2.wrapping_sub(1) < TAG_EOB - 1 {
                                let l2 = (e2 & 0xFF) as u8;
                                bits >>= l2;
                                nbits -= l2;
                                output[op] = (e2 >> 16) as u8;
                                op += 1;
                            } else {
                                break;
                            }
                        }
                    } else if (entry & TAG_MASK) == TAG_EOB {
                        self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                        return Ok(true);
                    } else if (entry & TAG_MASK) == TAG_LEN {
                        let le = ((entry >> 8) & 0xFF) as u8;
                        let mlen = (((entry >> 16) & 0x1FF) as usize) + ((bits & ((1u64 << le) - 1)) as usize);
                        bits >>= le;
                        nbits -= le;
                        let dentry = dec_dist(bits)?;
                        let dbu = (dentry & 0xFF) as u8;
                        bits >>= dbu;
                        nbits -= dbu;
                        let de = ((dentry >> 8) & 0xFF) as u8;
                        let dist = ((dentry >> 16) as usize) + ((bits & ((1u64 << de) - 1)) as usize);
                        bits >>= de;
                        nbits -= de;
                        bail_if!(dist > self.ring.cap, CE::InvalidData);
                        if op + mlen <= out_len {
                            if dist <= op {
                                Self::copy_match_in_output(output, op, dist, mlen);
                                op += mlen;
                            } else {
                                bail_if!(dist > win_filled.saturating_add(op), CE::InvalidData);
                                self.copy_match(mlen, dist, output, &mut op);
                            }
                        } else {
                            let take = out_len - op;
                            if dist <= op {
                                if take > 0 {
                                    Self::copy_match_in_output(output, op, dist, take);
                                    op += take;
                                }
                            } else {
                                bail_if!(dist > win_filled.saturating_add(op), CE::InvalidData);
                                if take > 0 {
                                    self.copy_match(take, dist, output, &mut op);
                                }
                            }
                            self.state = InfState::Copy((mlen - take) as u16, dist as u16);
                            return Ok(false);
                        }
                    } else {
                        return Err(CE::InvalidData);
                    }
                }
                Ok(false)
            })();
            if nbits < 64 {
                bits &= (1u64 << nbits) - 1;
            }
            (*state.0, *state.1, *state.2, *state.3) = (bits, nbits, ip, op);
            res
        }
        #[inline(always)]
        fn check_dist_entry(d: u32) -> Result<u32, CE> {
            bail_if!((d & DIST_INV_FLAG) != 0, CE::InvalidData);
            Ok(d)
        }
        #[inline(never)]
        fn inflate_huff_loop<const FIXED: bool>(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            let (mut bits, mut nbits, mut ip, mut op) = (self.bits, self.nbits, *in_pos, *out_pos);
            let (in_len, out_len, win_filled) = (input.len(), output.len(), self.ring.len());
            let fast_res: Result<bool, CE> = if op < out_len && in_len >= 8 {
                let state = (&mut bits, &mut nbits, &mut ip, &mut op);
                if FIXED {
                    self.inflate_huff_fast_loop::<32>(
                        input,
                        output,
                        win_filled,
                        state,
                        (|b| Ok(FIXED_LIT_FAST.0[(b & FIXED_LIT_MASK) as usize]), |b| FIXED_LIT_FAST.0[(b & FIXED_LIT_MASK) as usize], |b| Self::check_dist_entry(FIXED_DIST_FAST.0[(b & 31) as usize])),
                    )
                } else {
                    let dt_opt = self.dyn_tables.take();
                    let r = match dt_opt.as_deref() {
                        None => Err(CE::InvalidData),
                        Some(t) => {
                            let lit_mask = t.lit.fast_mask & (LIT_FAST_SIZE as u64 - 1);
                            let dist_mask = t.dist.fast_mask & (DIST_FAST_SIZE as u64 - 1);
                            let lit_m = (lit_mask as usize) & (LIT_FAST_SIZE - 1);
                            let dist_m = (dist_mask as usize) & (DIST_FAST_SIZE - 1);
                            if t.lit.direct_complete && t.dist.direct_complete {
                                self.inflate_huff_fast_loop::<36>(
                                    input,
                                    output,
                                    win_filled,
                                    state,
                                    (|b| Ok(t.lit.fast[(b as usize) & lit_m]), |b| t.lit.fast[(b as usize) & lit_m], |b| Self::check_dist_entry(t.dist.fast[(b as usize) & dist_m])),
                                )
                            } else {
                                self.inflate_huff_fast_loop::<48>(
                                    input,
                                    output,
                                    win_filled,
                                    state,
                                    (|b| t.lit.decode_fast_with_mask(b, lit_mask), |b| t.lit.fast[(b as usize) & lit_m], |b| Self::check_dist_entry(t.dist.decode_fast_with_mask(b, dist_mask)?)),
                                )
                            }
                        }
                    };
                    self.dyn_tables = dt_opt;
                    r
                }
            } else {
                Ok(false)
            };
            (self.bits, self.nbits, *in_pos, *out_pos) = (bits, nbits, ip, op);
            if fast_res? {
                return Ok(true);
            }
            if !matches!(self.state, InfState::HuffLitLen) {
                return Ok(false);
            }
            self.inflate_huff_tail(input, in_pos, output, out_pos)
        }
        fn consume_dist_entry(&mut self, input: &[u8], in_pos: &mut usize) -> Result<Option<(u16, u8)>, CE> {
            self.refill(input, in_pos);
            let Some(dentry) = self.decode_dist()? else {
                return Ok(None);
            };
            bail_if!((dentry & DIST_INV_FLAG) != 0, CE::InvalidData);
            let dbu = (dentry & 0xFF) as u8;
            self.bits >>= dbu;
            self.nbits -= dbu;
            Ok(Some(((dentry >> 16) as u16, ((dentry >> 8) & 0xFF) as u8)))
        }
        #[inline(never)]
        fn inflate_huff_tail(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            loop {
                self.refill(input, in_pos);
                let Some(entry) = self.decode_lit()? else {
                    return Ok(false);
                };
                let bu = (entry & 0xFF) as u8;
                if entry < TAG_EOB {
                    if *out_pos >= output.len() {
                        return Ok(false);
                    }
                    self.bits >>= bu;
                    self.nbits -= bu;
                    output[*out_pos] = (entry >> 16) as u8;
                    *out_pos += 1;
                } else if (entry & TAG_MASK) == TAG_EOB {
                    self.bits >>= bu;
                    self.nbits -= bu;
                    self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                    return Ok(true);
                } else if (entry & TAG_MASK) == TAG_LEN {
                    self.bits >>= bu;
                    self.nbits -= bu;
                    let (mut mlen, le) = (((entry >> 16) & 0x1FF) as u16, ((entry >> 8) & 0xFF) as u8);
                    if le > 0 {
                        let Some(v) = self.take_bits(le) else {
                            self.state = InfState::HuffLenExtra(mlen, le);
                            return Ok(false);
                        };
                        mlen += v as u16;
                    }
                    let Some((db, de)) = self.consume_dist_entry(input, in_pos)? else {
                        self.state = InfState::HuffDist(mlen);
                        return Ok(false);
                    };
                    let dist = if de == 0 {
                        db
                    } else {
                        let Some(v) = self.take_bits(de) else {
                            self.state = InfState::HuffDistExtra(mlen, db, de);
                            return Ok(false);
                        };
                        db + v as u16
                    };
                    bail_if!(usize::from(dist) > self.ring.cap || usize::from(dist) > self.ring.len().saturating_add(*out_pos), CE::InvalidData);
                    let take = usize::from(mlen).min(output.len() - *out_pos);
                    if take > 0 {
                        self.copy_match(take, usize::from(dist), output, out_pos);
                    }
                    if take < usize::from(mlen) {
                        self.state = InfState::Copy(mlen - take as u16, dist);
                        return Ok(false);
                    }
                } else {
                    return Err(CE::InvalidData);
                }
            }
        }
        #[cold]
        #[inline(never)]
        fn process_stored(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            if matches!(self.state, InfState::StoredLen) {
                self.refill(input, in_pos);
                let Some(v) = self.take_bits(32) else {
                    return Ok(false);
                };
                let (len, nlen) = ((v & 0xFFFF) as u16, (v >> 16) as u16);
                bail_if!(len != !nlen, CE::InvalidData);
                self.stored_rem = len;
                if len == 0 {
                    self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                    return Ok(true);
                }
                self.state = InfState::StoredData;
            }
            while self.stored_rem > 0 && *out_pos < output.len() {
                if self.nbits >= 8 {
                    output[*out_pos] = (self.bits & 0xFF) as u8;
                    (self.bits, self.nbits, *out_pos, self.stored_rem) = (self.bits >> 8, self.nbits - 8, *out_pos + 1, self.stored_rem - 1);
                } else if *in_pos < input.len() {
                    let av = (input.len() - *in_pos).min(output.len() - *out_pos).min(usize::from(self.stored_rem));
                    output[*out_pos..*out_pos + av].copy_from_slice(&input[*in_pos..*in_pos + av]);
                    (*in_pos, *out_pos, self.stored_rem) = (*in_pos + av, *out_pos + av, self.stored_rem - av as u16);
                } else {
                    return Ok(false);
                }
            }
            if self.stored_rem == 0 {
                self.state = if self.bfinal { InfState::Done } else { InfState::BlockHeader };
                Ok(true)
            } else {
                Ok(false)
            }
        }
        #[inline(never)]
        fn process_dyn_tables(&mut self, input: &[u8], in_pos: &mut usize) -> Result<bool, CE> {
            let (mut bits, mut nbits, mut ip) = (self.bits, self.nbits, *in_pos);
            let in_len = input.len();
            macro_rules! refill_local {
                () => {
                    if !Self::refill_fast64(input, &mut ip, &mut bits, &mut nbits) {
                        while ip < in_len && nbits <= 56 {
                            bits |= u64::from(input[ip]) << nbits;
                            nbits += 8;
                            ip += 1;
                        }
                    }
                };
            }
            if matches!(self.state, InfState::DynHeader) {
                refill_local!();
                if nbits < 14 {
                    (self.bits, self.nbits, *in_pos) = (bits, nbits, ip);
                    return Ok(false);
                }
                let v = bits & 0x3FFF;
                bits >>= 14;
                nbits -= 14;
                let hlit = (v & 0x1F) as u16 + 257;
                let hdist = ((v >> 5) & 0x1F) as u16 + 1;
                let hclen = ((v >> 10) & 0x0F) as u8 + 4;
                bail_if!(hlit > 286 || hdist > 30, CE::InvalidData);
                (self.hlit, self.hdist, self.hclen, self.cl_idx) = (hlit, hdist, hclen, 0);
                self.state = InfState::DynCodeLens;
            }
            let dt = super::ensure_boxed(&mut self.dyn_tables, DynTables::new);
            if matches!(self.state, InfState::DynCodeLens) {
                let hclen = usize::from(self.hclen);
                let mut cl_idx = usize::from(self.cl_idx);
                if cl_idx == 0 {
                    dt.cl_lens = [0; 19];
                    if nbits < 57 {
                        refill_local!();
                    }
                }
                while cl_idx < hclen {
                    if nbits < 3 {
                        refill_local!();
                        if nbits < 3 {
                            (self.cl_idx, self.bits, self.nbits, *in_pos) = (cl_idx as u16, bits, nbits, ip);
                            return Ok(false);
                        }
                    }
                    dt.cl_lens[usize::from(DEFLATE_TABLES.cl_order[cl_idx])] = (bits & 7) as u8;
                    bits >>= 3;
                    nbits -= 3;
                    cl_idx += 1;
                }
                dt.cl.build(&dt.cl_lens, false)?;
                (self.cl_idx, self.state) = (0, InfState::DynLengths);
            }
            let total = usize::from(self.hlit) + usize::from(self.hdist);
            let mut cur = usize::from(self.cl_idx);
            let cl_mask = dt.cl.fast_mask & 127;
            macro_rules! save_incomplete {
                () => {{
                    (self.cl_idx, self.bits, self.nbits, *in_pos) = (cur as u16, bits, nbits, ip);
                    return Ok(false);
                }};
            }
            while cur < total {
                if nbits < 15 {
                    refill_local!();
                }
                let entry = dt.cl.fast[((bits & cl_mask) as usize) & 127];
                if entry == 0 {
                    if nbits == 0 {
                        save_incomplete!();
                    }
                    return Err(CE::InvalidData);
                }
                let (sym, bu) = (entry & 0x1FF, (entry >> 9) as u8);
                if nbits < bu {
                    save_incomplete!();
                }
                if sym <= 15 {
                    bits >>= bu;
                    nbits -= bu;
                    dt.code_lens[cur] = sym as u8;
                    cur += 1;
                } else {
                    let (eb, base, val) = match sym {
                        16 => {
                            bail_if!(cur == 0, CE::InvalidData);
                            (2u8, 3usize, dt.code_lens[cur - 1])
                        }
                        17 => (3, 3, 0),
                        18 => (7, 11, 0),
                        _ => return Err(CE::InvalidData),
                    };
                    if nbits < bu + eb {
                        save_incomplete!();
                    }
                    bits >>= bu;
                    nbits -= bu;
                    let rep = base + (bits & ((1u64 << eb) - 1)) as usize;
                    bits >>= eb;
                    nbits -= eb;
                    bail_if!(cur + rep > total, CE::InvalidData);
                    dt.code_lens[cur..cur + rep].fill(val);
                    cur += rep;
                }
            }
            (self.cl_idx, self.bits, self.nbits, *in_pos) = (cur as u16, bits, nbits, ip);
            let hlit = usize::from(self.hlit);
            bail_if!(dt.code_lens[256] == 0, CE::InvalidData);
            dt.lit.build(&dt.code_lens[..hlit], false)?;
            dt.dist.build(&dt.code_lens[hlit..total], true)?;
            self.state = InfState::HuffLitLen;
            Ok(true)
        }
        #[cold]
        #[inline(never)]
        fn process_partial_huff(&mut self, input: &[u8], in_pos: &mut usize, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
            match self.state {
                InfState::HuffLenExtra(base, extra) => {
                    self.refill(input, in_pos);
                    let Some(v) = self.take_bits(extra) else {
                        return Ok(false);
                    };
                    self.state = InfState::HuffDist(base + v as u16);
                }
                InfState::HuffDist(len) => {
                    let Some((db, de)) = self.consume_dist_entry(input, in_pos)? else {
                        return Ok(false);
                    };
                    self.state = if de == 0 {
                        bail_if!(usize::from(db) > self.ring.cap || usize::from(db) > self.ring.len().saturating_add(*out_pos), CE::InvalidData);
                        InfState::Copy(len, db)
                    } else {
                        InfState::HuffDistExtra(len, db, de)
                    };
                }
                InfState::HuffDistExtra(len, db, de) => {
                    self.refill(input, in_pos);
                    let Some(v) = self.take_bits(de) else {
                        return Ok(false);
                    };
                    let dist = db + v as u16;
                    bail_if!(usize::from(dist) > self.ring.cap || usize::from(dist) > self.ring.len().saturating_add(*out_pos), CE::InvalidData);
                    self.state = InfState::Copy(len, dist);
                }
                InfState::Copy(mut rem, dist) => {
                    let take = usize::from(rem).min(output.len() - *out_pos);
                    if take > 0 {
                        self.copy_match(take, usize::from(dist), output, out_pos);
                        rem -= take as u16;
                    }
                    if rem == 0 {
                        self.state = InfState::HuffLitLen;
                    } else {
                        self.state = InfState::Copy(rem, dist);
                        return Ok(false);
                    }
                }
                _ => {}
            }
            Ok(true)
        }
    }
    impl StreamCodec for DeflateDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let InfState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, InfState::Done) {
                return check_done(input);
            }
            if matches!(self.state, InfState::BlockHeader) && self.nbits == 0 && self.ring.len() == 0 && is_eof && input.len() >= 8 && output.len() >= 258 && (input[0] & 7) == 5 {
                let mut in_pos = 8usize;
                let mut out_pos = 0usize;
                self.bfinal = true;
                self.use_fixed = false;
                self.bits = u64::from_le_bytes([input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7]]) >> 3;
                self.nbits = 61;
                self.state = InfState::DynHeader;
                let res = (|| -> Result<bool, CE> {
                    if !self.process_dyn_tables(input, &mut in_pos)? {
                        return Ok(false);
                    }
                    if !self.inflate_huff_loop::<false>(input, &mut in_pos, output, &mut out_pos)? {
                        return Ok(false);
                    }
                    if matches!(self.state, InfState::Done) {
                        self.rewind_unused_bytes(&mut in_pos);
                        return Ok(true);
                    }
                    Ok(false)
                })();
                if let Ok(true) = res {
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                }
                if out_pos > 0 && res.is_ok() {
                    self.ring.push_slice(&output[..out_pos]);
                }
                return finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = InfState::Errored(e));
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    InfState::BlockHeader => {
                        self.refill(input, &mut in_pos);
                        let Some(hdr) = self.take_bits(3) else {
                            return Ok(false);
                        };
                        self.bfinal = (hdr & 1) != 0;
                        match hdr >> 1 {
                            0 => {
                                let d = self.nbits & 7;
                                self.bits >>= d;
                                self.nbits -= d;
                                self.state = InfState::StoredLen;
                            }
                            1 => {
                                self.use_fixed = true;
                                self.state = InfState::HuffLitLen;
                            }
                            2 => {
                                self.use_fixed = false;
                                self.state = InfState::DynHeader;
                            }
                            _ => return Err(CE::InvalidData),
                        }
                    }
                    InfState::HuffLitLen => {
                        let done_block =
                            if self.use_fixed { self.inflate_huff_loop::<true>(input, &mut in_pos, output, &mut out_pos)? } else { self.inflate_huff_loop::<false>(input, &mut in_pos, output, &mut out_pos)? };
                        if !done_block {
                            return Ok(false);
                        }
                    }
                    InfState::StoredLen | InfState::StoredData => {
                        if !self.process_stored(input, &mut in_pos, output, &mut out_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::DynHeader | InfState::DynCodeLens | InfState::DynLengths => {
                        if !self.process_dyn_tables(input, &mut in_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::HuffLenExtra(..) | InfState::HuffDist(..) | InfState::HuffDistExtra(..) | InfState::Copy(..) => {
                        if !self.process_partial_huff(input, &mut in_pos, output, &mut out_pos)? {
                            return Ok(false);
                        }
                    }
                    InfState::Done => {
                        self.rewind_unused_bytes(&mut in_pos);
                        return Ok(true);
                    }
                    InfState::Errored(e) => return Err(e),
                }
            })();
            if out_pos > 0 && !matches!(res, Ok(true)) {
                self.ring.push_slice(&output[..out_pos]);
            }
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = InfState::Errored(e))
        }
        fn is_finished(&self) -> bool {
            matches!(self.state, InfState::Done)
        }
        fn reset(&mut self) {
            let cap = self.ring.cap;
            self.ring.reset(cap);
            (self.state, self.bfinal, self.use_fixed, self.bits, self.nbits, self.stored_rem) = (InfState::BlockHeader, false, false, 0, 0, 0);
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ZlibState {
        Header,
        DictId,
        Body,
        Trailer,
        Done,
        Errored(CE),
    }
    /// Pure-Rust, zero-dependency streaming RFC 1950 zlib decoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct ZlibDecoder {
        state: ZlibState,
        deflate: DeflateDecoder,
        buf: [u8; 4],
        buf_len: u8,
        adler: u32,
        dict: Option<Box<ZlibDict>>,
    }
    marbhttp_header_secure::impl_default!(ZlibDecoder => Self::new());
    impl ZlibDecoder {
        /// Creates a new streaming RFC 1950 zlib decoder.
        pub fn new() -> Self {
            Self { state: ZlibState::Header, deflate: DeflateDecoder::new(), buf: [0; 4], buf_len: 0, adler: 1, dict: None }
        }
        /// Creates a new streaming RFC 1950 zlib decoder configured with a preset dictionary for `FDICT` streams.
        ///
        /// The Adler-32 checksum of `dict` is matched against the 4-byte `DICTID` field when `FLG.FDICT` is set,
        /// and the trailing `<= 32 KiB` of `dict` seed the DEFLATE sliding window. The dictionary is preserved across [`StreamCodec::reset`].
        pub fn with_dictionary(dict: &[u8]) -> Self {
            Self { dict: Some(ZlibDict::from_slice(dict)), ..Self::new() }
        }
        /// Returns the expected RFC 1950 Adler-32 `DICTID` if this decoder was configured with a preset dictionary.
        pub fn dictionary_id(&self) -> Option<u32> {
            self.dict.as_deref().map(|d| d.id)
        }
    }
    fn deflate_body_step(
        deflate: &mut DeflateDecoder, (input, in_pos): (&[u8], &mut usize), (output, out_pos): (&mut [u8], &mut usize), is_eof: bool, (trailer_buf, buf_len): (&mut [u8], &mut u8), mut on_out: impl FnMut(&[u8]),
    ) -> Result<bool, CE> {
        let p = deflate.process(&input[*in_pos..], &mut output[*out_pos..], is_eof)?;
        if p.produced > 0 {
            on_out(&output[*out_pos..*out_pos + p.produced]);
            *out_pos += p.produced;
        }
        *in_pos += p.consumed;
        if p.finished {
            *buf_len = deflate.drain_unused_bytes(trailer_buf) as u8;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn deflate_oneshot_framed<const HDR: usize, const TRL: usize, const EXACT_REM: bool, S>(
        deflate: &mut DeflateDecoder, input: &[u8], output: &mut [u8], trl_buf: &mut [u8], state: &mut S, on_out: impl FnOnce(&mut S, &[u8]), check_trl: impl FnOnce(&S, &[u8]) -> Result<(), CE>,
    ) -> Result<(usize, usize, Option<usize>), CE> {
        let p = deflate.process(&input[HDR..], output, true)?;
        let (mut in_pos, out_pos) = (HDR + p.consumed, p.produced);
        if out_pos > 0 {
            on_out(state, &output[..out_pos]);
        }
        if !p.finished {
            return Ok((in_pos, out_pos, None));
        }
        let (unused, rem) = (deflate.drain_unused_bytes(&mut trl_buf[..TRL]), input.len() - in_pos);
        let enough = if EXACT_REM { unused + rem == TRL } else { unused + rem >= TRL && !deflate.has_unused_bytes() };
        if enough {
            let need = TRL - unused;
            trl_buf[unused..TRL].copy_from_slice(&input[in_pos..in_pos + need]);
            in_pos += need;
            check_trl(state, &trl_buf[..TRL])?;
            return Ok((in_pos, out_pos, Some(usize::MAX)));
        }
        Ok((in_pos, out_pos, Some(unused)))
    }
    impl StreamCodec for ZlibDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let ZlibState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, ZlibState::Done) {
                return check_done(input);
            }
            if matches!(self.state, ZlibState::Header) && self.buf_len == 0 && is_eof && input.len() >= 6 {
                let (cmf, flg) = (input[0], input[1]);
                if (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && (flg & 0x20) == 0 && (u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0 {
                    self.state = ZlibState::Body;
                    let res = deflate_oneshot_framed::<2, 4, false, _>(
                        &mut self.deflate,
                        input,
                        output,
                        &mut self.buf,
                        &mut self.adler,
                        |a, out| *a = adler32_update(*a, out),
                        |a, t| {
                            bail_if!(u32::from_be_bytes([t[0], t[1], t[2], t[3]]) != *a, CE::ChecksumMismatch);
                            Ok(())
                        },
                    );
                    let (in_pos, out_pos, trl_state) = res.inspect_err(|&e| self.state = ZlibState::Errored(e))?;
                    if trl_state == Some(usize::MAX) {
                        self.state = ZlibState::Done;
                        return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                    }
                    if let Some(unused) = trl_state {
                        (self.buf_len, self.state) = (unused as u8, ZlibState::Trailer);
                    }
                    return finish_step(Ok(false), true, in_pos, input.len(), out_pos, output.len(), |e| self.state = ZlibState::Errored(e));
                }
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    ZlibState::Header => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, &mut in_pos) {
                            return Ok(false);
                        }
                        let (cmf, flg) = (self.buf[0], self.buf[1]);
                        bail_if!((cmf & 0x0F) != 8 || (cmf >> 4) > 7, CE::UnsupportedMethod);
                        bail_if!((u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0, CE::InvalidData);
                        if (flg & 0x20) != 0 {
                            bail_if!(self.dict.is_none(), CE::UnsupportedMethod);
                            (self.buf_len, self.state) = (0, ZlibState::DictId);
                        } else {
                            (self.buf_len, self.state) = (0, ZlibState::Body);
                        }
                    }
                    ZlibState::DictId => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 4, input, &mut in_pos) {
                            return Ok(false);
                        }
                        let Some(dict) = self.dict.as_deref() else {
                            return Err(CE::UnsupportedMethod);
                        };
                        bail_if!(u32::from_be_bytes(self.buf) != dict.id, CE::InvalidData);
                        self.deflate.seed_dictionary(&dict.bytes);
                        (self.buf_len, self.state) = (0, ZlibState::Body);
                    }
                    ZlibState::Body => {
                        if deflate_body_step(&mut self.deflate, (input, &mut in_pos), (output, &mut out_pos), is_eof, (&mut self.buf, &mut self.buf_len), |s| self.adler = adler32_update(self.adler, s))? {
                            self.state = ZlibState::Trailer;
                        } else {
                            return Ok(false);
                        }
                    }
                    ZlibState::Trailer => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 4, input, &mut in_pos) {
                            return Ok(false);
                        }
                        bail_if!(u32::from_be_bytes(self.buf) != self.adler, CE::ChecksumMismatch);
                        bail_if!(self.deflate.has_unused_bytes(), CE::InvalidData);
                        self.state = ZlibState::Done;
                        return Ok(true);
                    }
                    ZlibState::Done => return Ok(true),
                    ZlibState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = ZlibState::Errored(e))
        }
        fn is_finished(&self) -> bool {
            matches!(self.state, ZlibState::Done)
        }
        fn reset(&mut self) {
            self.state = ZlibState::Header;
            self.deflate.reset();
            (self.buf_len, self.adler) = (0, 1);
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum GzipState {
        Header,
        ExtraLen,
        ExtraData,
        Fname,
        Fcomment,
        Fhcrc,
        Body,
        Trailer,
        MemberEnd,
        Done,
        Errored(CE),
    }
    static DEFAULT_GZIP_HEADER: GzipHeader = GzipHeader::new();
    /// Pure-Rust, zero-dependency streaming RFC 1952 gzip decoder supporting multi-member streams and bounded header DoS protection.
    #[derive(Clone, Debug)]
    pub struct GzipDecoder {
        state: GzipState,
        deflate: DeflateDecoder,
        buf: [u8; 10],
        buf_len: u8,
        flg: u8,
        skip_rem: u16,
        header_bytes: u32,
        max_header_bytes: u32,
        hdr_crc: u32,
        crc: u32,
        isize_mod: u32,
        header: Option<Box<GzipHeader>>,
        header_ready: bool,
        header_is_default: bool,
    }
    const _: () = assert!(core::mem::size_of::<GzipDecoder>() <= 160);
    marbhttp_header_secure::impl_default!(GzipDecoder => Self::new());
    impl GzipDecoder {
        /// Creates a new streaming RFC 1952 gzip decoder with a default 64 KiB header byte cap.
        pub fn new() -> Self {
            Self {
                state: GzipState::Header,
                deflate: DeflateDecoder::new(),
                buf: [0; 10],
                buf_len: 0,
                flg: 0,
                skip_rem: 0,
                header_bytes: 0,
                max_header_bytes: DEFAULT_MAX_GZIP_HEADER_BYTES as u32,
                hdr_crc: 0,
                crc: 0,
                isize_mod: 0,
                header: None,
                header_ready: false,
                header_is_default: false,
            }
        }
        /// Configures the maximum cumulative gzip header bytes allowed across the stream (default: 64 KiB).
        pub const fn with_max_header_bytes(mut self, max_header_bytes: usize) -> Self {
            self.max_header_bytes = if max_header_bytes > u32::MAX as usize { u32::MAX } else { max_header_bytes as u32 };
            self
        }
        /// Returns the parsed RFC 1952 [`GzipHeader`] metadata for the current member once its header has been fully validated.
        pub fn header(&self) -> Option<&GzipHeader> {
            if !self.header_ready {
                return None;
            }
            if self.header_is_default {
                Some(&DEFAULT_GZIP_HEADER)
            } else {
                self.header.as_deref()
            }
        }
        #[cold]
        #[inline(never)]
        fn alloc_header() -> Box<GzipHeader> {
            Box::new(GzipHeader::new())
        }
        fn ensure_header(&mut self) -> &mut GzipHeader {
            self.header.get_or_insert_with(Self::alloc_header)
        }
        fn charge_header(&mut self, bytes: usize) -> Result<(), CE> {
            let add = u32::try_from(bytes).unwrap_or(u32::MAX);
            let next = self.header_bytes.saturating_add(add);
            bail_if!(next > self.max_header_bytes, CE::InvalidData);
            self.header_bytes = next;
            Ok(())
        }
        fn next_hdr_state(&self, after: GzipState) -> GzipState {
            let (f, rank) = (
                self.flg,
                match after {
                    GzipState::Header => 0,
                    GzipState::ExtraData => 1,
                    GzipState::Fname => 2,
                    GzipState::Fcomment => 3,
                    _ => 4,
                },
            );
            if rank < 1 && (f & 0x04) != 0 {
                GzipState::ExtraLen
            } else if rank < 2 && (f & 0x08) != 0 {
                GzipState::Fname
            } else if rank < 3 && (f & 0x10) != 0 {
                GzipState::Fcomment
            } else if rank < 4 && (f & 0x02) != 0 {
                GzipState::Fhcrc
            } else {
                GzipState::Body
            }
        }
        fn advance_hdr_state(&mut self, after: GzipState) {
            self.state = self.next_hdr_state(after);
            if self.state == GzipState::Body {
                self.header_ready = true;
            }
        }
        fn reset_member(&mut self) {
            self.deflate.reset();
            (self.buf_len, self.flg, self.skip_rem, self.hdr_crc, self.crc, self.isize_mod) = (0, 0, 0, 0, 0, 0);
            self.header_ready = false;
            self.header_is_default = false;
            self.state = GzipState::Header;
        }
        fn account_hdr(&mut self, bytes: &[u8]) -> Result<(), CE> {
            self.charge_header(bytes.len())?;
            if (self.flg & 0x02) != 0 && !bytes.is_empty() {
                self.hdr_crc = crc32_update(self.hdr_crc, bytes);
            }
            Ok(())
        }
        #[cold]
        #[inline(never)]
        fn process_optional_header(&mut self, input: &[u8], in_pos: &mut usize) -> Result<bool, CE> {
            match self.state {
                GzipState::ExtraLen => {
                    let before = *in_pos;
                    let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, in_pos);
                    self.account_hdr(&input[before..*in_pos])?;
                    if !ready {
                        return Ok(false);
                    }
                    let xlen = u16::from_le_bytes([self.buf[0], self.buf[1]]);
                    bail_if!(self.header_bytes.saturating_add(u32::from(xlen)) > self.max_header_bytes, CE::InvalidData);
                    self.ensure_header().extra = Some(Vec::with_capacity(usize::from(xlen)));
                    (self.skip_rem, self.buf_len, self.state) = (xlen, 0, GzipState::ExtraData);
                }
                GzipState::ExtraData => {
                    let take = usize::from(self.skip_rem).min(input.len() - *in_pos);
                    let chunk = &input[*in_pos..*in_pos + take];
                    self.account_hdr(chunk)?;
                    if let Some(ref mut extra) = self.ensure_header().extra {
                        extra.extend_from_slice(chunk);
                    }
                    *in_pos += take;
                    self.skip_rem -= take as u16;
                    if self.skip_rem > 0 {
                        return Ok(false);
                    }
                    self.advance_hdr_state(GzipState::ExtraData);
                }
                GzipState::Fname | GzipState::Fcomment => {
                    let cur = self.state;
                    let rem_budget = (self.max_header_bytes.saturating_sub(self.header_bytes)) as usize;
                    let avail = input.len() - *in_pos;
                    let scan_len = avail.min(rem_budget);
                    let found = crate::find_byte_simd(&input[*in_pos..*in_pos + scan_len], 0);
                    bail_if!(found.is_none() && avail > rem_budget, CE::InvalidData);
                    let (data_len, consume_len) = found.map_or((avail, avail), |n| (n, n + 1));
                    self.account_hdr(&input[*in_pos..*in_pos + consume_len])?;
                    let data_slice = &input[*in_pos..*in_pos + data_len];
                    let hdr = self.ensure_header();
                    let slot = if cur == GzipState::Fname { &mut hdr.filename } else { &mut hdr.comment };
                    slot.get_or_insert_with(Vec::new).extend_from_slice(data_slice);
                    *in_pos += consume_len;
                    if found.is_none() {
                        return Ok(false);
                    }
                    self.advance_hdr_state(cur);
                }
                GzipState::Fhcrc => {
                    let before = *in_pos;
                    let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 2, input, in_pos);
                    self.charge_header(*in_pos - before)?;
                    if !ready {
                        return Ok(false);
                    }
                    bail_if!(u16::from_le_bytes([self.buf[0], self.buf[1]]) != (self.hdr_crc & 0xFFFF) as u16, CE::ChecksumMismatch);
                    self.header_ready = true;
                    (self.buf_len, self.state) = (0, GzipState::Body);
                }
                _ => {}
            }
            Ok(true)
        }
        fn apply_fixed_header(&mut self, h: [u8; 10]) {
            let (flg, mtime, xfl, os) = (h[3], u32::from_le_bytes([h[4], h[5], h[6], h[7]]), h[8], h[9]);
            self.flg = flg;
            if flg == 0 && mtime == 0 && xfl == 0 && os == 255 {
                (self.hdr_crc, self.header_is_default, self.header_ready, self.state) = (0, true, true, GzipState::Body);
            } else {
                let fhcrc = (flg & 0x02) != 0;
                let hdr = self.ensure_header();
                (hdr.mtime, hdr.xfl, hdr.os, hdr.fhcrc, hdr.extra, hdr.filename, hdr.comment) = (mtime, xfl, os, fhcrc, None, None, None);
                self.header_is_default = false;
                self.hdr_crc = if fhcrc { crc32_update(0, &h) } else { 0 };
                self.advance_hdr_state(GzipState::Header);
            }
        }
        fn check_trailer(&self) -> Result<(), CE> {
            bail_if!(u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) != self.crc, CE::ChecksumMismatch);
            bail_if!(u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) != self.isize_mod, CE::LengthMismatch);
            Ok(())
        }
    }
    impl StreamCodec for GzipDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let GzipState::Errored(e) = self.state {
                return Err(e);
            } else if matches!(self.state, GzipState::Done) {
                return check_done(input);
            }
            if matches!(self.state, GzipState::Header) && self.buf_len == 0 && is_eof && input.len() >= 18 && input[..4] == [0x1F, 0x8B, 8, 0] && self.header_bytes.saturating_add(10) <= self.max_header_bytes {
                self.header_bytes += 10;
                self.apply_fixed_header([input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7], input[8], input[9]]);
                let mut trl_st = (self.crc, self.isize_mod);
                let res = deflate_oneshot_framed::<10, 8, true, _>(
                    &mut self.deflate,
                    input,
                    output,
                    &mut self.buf,
                    &mut trl_st,
                    |(c, m), out| (*c, *m) = (crc32_update(*c, out), m.wrapping_add(out.len() as u32)),
                    |(c, m), t| {
                        bail_if!(u32::from_le_bytes([t[0], t[1], t[2], t[3]]) != *c, CE::ChecksumMismatch);
                        bail_if!(u32::from_le_bytes([t[4], t[5], t[6], t[7]]) != *m, CE::LengthMismatch);
                        Ok(())
                    },
                );
                (self.crc, self.isize_mod) = trl_st;
                let (mut in_pos, out_pos, trl_state) = res.inspect_err(|&e| self.state = GzipState::Errored(e))?;
                if trl_state == Some(usize::MAX) {
                    self.state = GzipState::Done;
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                }
                if let Some(unused) = trl_state {
                    (self.buf_len, self.state) = (unused as u8, GzipState::Trailer);
                    let rem = input.len() - in_pos;
                    if unused + rem >= 8 {
                        let rest = self.process(&input[in_pos..], &mut output[out_pos..], true)?;
                        return Ok(CodecProgress { consumed: in_pos + rest.consumed, produced: out_pos + rest.produced, finished: rest.finished });
                    }
                    self.buf[unused..unused + rem].copy_from_slice(&input[in_pos..]);
                    (self.buf_len, in_pos) = ((unused + rem) as u8, input.len());
                }
                return finish_step(Ok(false), true, in_pos, input.len(), out_pos, output.len(), |e| self.state = GzipState::Errored(e));
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            let res: Result<bool, CE> = (|| loop {
                match self.state {
                    GzipState::Header => {
                        let before = in_pos;
                        let ready = fill_fixed(&mut self.buf, &mut self.buf_len, 10, input, &mut in_pos);
                        self.charge_header(in_pos - before)?;
                        if !ready {
                            return Ok(false);
                        }
                        bail_if!(self.buf[0] != 0x1F || self.buf[1] != 0x8B, CE::InvalidData);
                        bail_if!(self.buf[2] != 8 || (self.buf[3] & 0xE0) != 0, CE::UnsupportedMethod);
                        self.buf_len = 0;
                        self.apply_fixed_header(self.buf);
                    }
                    GzipState::ExtraLen | GzipState::ExtraData | GzipState::Fname | GzipState::Fcomment | GzipState::Fhcrc => {
                        if !self.process_optional_header(input, &mut in_pos)? {
                            return Ok(false);
                        }
                    }
                    GzipState::Body => {
                        if deflate_body_step(&mut self.deflate, (input, &mut in_pos), (output, &mut out_pos), is_eof, (&mut self.buf[..8], &mut self.buf_len), |s| {
                            self.crc = crc32_update(self.crc, s);
                            self.isize_mod = self.isize_mod.wrapping_add(s.len() as u32);
                        })? {
                            self.state = GzipState::Trailer;
                        } else {
                            return Ok(false);
                        }
                    }
                    GzipState::Trailer => {
                        if !fill_fixed(&mut self.buf, &mut self.buf_len, 8, input, &mut in_pos) {
                            return Ok(false);
                        }
                        self.check_trailer()?;
                        self.state = GzipState::MemberEnd;
                    }
                    GzipState::MemberEnd => {
                        if in_pos < input.len() {
                            bail_if!(input[in_pos] != 0x1F, CE::InvalidData);
                            self.reset_member();
                        } else if is_eof {
                            self.state = GzipState::Done;
                            return Ok(true);
                        } else {
                            return Ok(false);
                        }
                    }
                    GzipState::Done => return Ok(true),
                    GzipState::Errored(e) => return Err(e),
                }
            })();
            finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = GzipState::Errored(e))
        }
        fn is_finished(&self) -> bool {
            matches!(self.state, GzipState::Done)
        }
        fn reset(&mut self) {
            self.header_bytes = 0;
            self.reset_member();
        }
    }
}
#[cfg(feature = "alloc")]
mod inflate {
    #[cfg(feature = "deflate")]
    pub use super::inflate_deflate::{DeflateDecoder, GzipDecoder, ZlibDecoder};
    use super::{
        check_done, AllowedEncodings, CodecError as CE, CodecProgress, ContentEncoding, DecompressionGuard, DecompressionGuardConfig, IdentityCodec, StreamCodec, DEFAULT_MAX_ENCODING_DEPTH, DEFAULT_MAX_GZIP_HEADER_BYTES,
    };
    use crate::body::{Body, BodyFrame};
    use crate::SizeHint;
    #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use marbhttp_header_secure::bail_if;
    const MAX_PENDING_IN_STALL: usize = 64 * 1024;
    #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
    #[inline(always)]
    pub(super) fn finish_step(res: Result<bool, CE>, is_eof: bool, in_pos: usize, in_len: usize, out_pos: usize, out_len: usize, latch: impl FnOnce(CE)) -> Result<CodecProgress, CE> {
        match res {
            Ok(finished) => {
                if !finished && is_eof && in_pos == in_len && out_pos == 0 && out_len > 0 {
                    latch(CE::UnexpectedEof);
                    return Err(CE::UnexpectedEof);
                }
                Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished })
            }
            Err(e) => {
                latch(e);
                Err(e)
            }
        }
    }
    /// Streaming [`Body`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an inner body.
    #[derive(Debug)]
    pub struct CodecBody<B: Body, C, const OUT: usize = 8192> {
        inner: B,
        codec: C,
        current_in: Option<B::Data>,
        cur_pos: usize,
        pending_in: Vec<u8>,
        in_pos: usize,
        scratch: Vec<u8>,
        pending_trailers: Option<B::Trailers>,
        inner_eof: bool,
        codec_done: bool,
        done: bool,
        sync_flush: bool,
        flush_pending: bool,
        latched_err: Option<CE>,
    }
    type CodecFrameRes<D, T, E> = Result<Option<BodyFrame<D, T>>, E>;
    impl<B: Body, C, const OUT: usize> CodecBody<B, C, OUT> {
        /// Wraps `inner` and `codec` into a streaming [`Body`] adapter.
        pub fn new(inner: B, codec: C) -> Self {
            Self {
                inner,
                codec,
                current_in: None,
                cur_pos: 0,
                pending_in: Vec::new(),
                in_pos: 0,
                scratch: Vec::new(),
                pending_trailers: None,
                inner_eof: false,
                codec_done: false,
                done: false,
                sync_flush: false,
                flush_pending: false,
                latched_err: None,
            }
        }
        /// Configures whether [`StreamCodec::sync_flush`] is invoked after each consumed inner data frame so low-latency streaming protocols (such as SSE or NDJSON) emit decodable bytes immediately.
        pub const fn with_sync_flush(mut self, sync_flush: bool) -> Self {
            self.sync_flush = sync_flush;
            self
        }
        /// Enables or disables per-frame [`StreamCodec::sync_flush`].
        pub const fn set_sync_flush(&mut self, sync_flush: bool) {
            self.sync_flush = sync_flush;
        }
        /// Returns `true` if per-frame [`StreamCodec::sync_flush`] is enabled.
        pub const fn sync_flush(&self) -> bool {
            self.sync_flush
        }
        /// Returns a shared reference to the underlying body.
        pub const fn inner(&self) -> &B {
            &self.inner
        }
        /// Returns a shared reference to the codec.
        pub const fn codec(&self) -> &C {
            &self.codec
        }
        /// Consumes this adapter and returns the underlying body and codec.
        pub fn into_parts(self) -> (B, C) {
            (self.inner, self.codec)
        }
        /// Wraps this [`CodecBody`] in [`FallibleCodecBody`] so any fallible inner body error `B::Error` is preserved as [`super::CodecBodyError<B::Error>`] without requiring a [`super::CodecBodyErrorMap`] impl.
        pub const fn into_fallible(self) -> FallibleCodecBody<B, C, OUT> {
            FallibleCodecBody(self)
        }
    }
    macro_rules! impl_ce_decoder_ctors {
        ($ty:ident < $p:ident $(: $bound:path)? >, $err:ty) => {
            impl<$p $(: $bound)?> $ty<$p, ContentEncodingDecoder> {
                /// Wraps the inner stream in a streaming decompression adapter configured from a `Content-Encoding` header value using [`crate::codec::DEFAULT_MAX_ENCODING_DEPTH`].
                pub fn from_content_encoding(inner: $p, content_encoding: &[u8]) -> Result<Self, $err> {
                    Ok(Self::new(inner, ContentEncodingDecoder::from_header(content_encoding)?))
                }
                /// Wraps the inner stream in a streaming decompression adapter configured from a `Content-Encoding` header value with an explicit maximum stacking depth `max_depth`.
                pub fn from_content_encoding_with_max_depth(inner: $p, content_encoding: &[u8], max_depth: usize) -> Result<Self, $err> {
                    Ok(Self::new(inner, ContentEncodingDecoder::from_header_with_max_depth(content_encoding, max_depth)?))
                }
            }
        };
    }
    #[cfg(feature = "std")]
    pub(super) use impl_ce_decoder_ctors;
    impl_ce_decoder_ctors!(CodecBody<B: Body>, CE);
    impl<B: Body<Data: AsRef<[u8]>>, C, const OUT: usize> CodecBody<B, C, OUT> {
        fn compact_pending(&mut self) {
            if self.in_pos >= self.pending_in.len() {
                self.pending_in.clear();
                self.in_pos = 0;
            } else if self.in_pos >= self.pending_in.len() / 2 {
                let rem = self.pending_in.len() - self.in_pos;
                self.pending_in.copy_within(self.in_pos.., 0);
                self.pending_in.truncate(rem);
                self.in_pos = 0;
            }
        }
        #[cold]
        #[inline(never)]
        fn fail(&mut self, e: CE) -> CE {
            self.done = true;
            self.latched_err = Some(e);
            e
        }
        #[cold]
        #[inline(never)]
        fn fail_inner(&mut self, e: B::Error) -> super::CodecBodyError<B::Error> {
            self.done = true;
            super::CodecBodyError::Inner(e)
        }
        fn pull_next_input_fallible(&mut self, append_to_pending: bool) -> Result<(), super::CodecBodyError<B::Error>> {
            if append_to_pending {
                self.compact_pending();
                if let Some(cur) = self.current_in.take() {
                    let s = cur.as_ref();
                    if self.cur_pos < s.len() {
                        self.pending_in.extend_from_slice(&s[self.cur_pos..]);
                    }
                    self.cur_pos = 0;
                }
            }
            loop {
                match self.inner.next_frame() {
                    Ok(Some(BodyFrame::Data(d))) => {
                        let s = d.as_ref();
                        if s.is_empty() {
                            continue;
                        }
                        if append_to_pending || !self.pending_in.is_empty() {
                            bail_if!(self.pending_in.len().saturating_sub(self.in_pos).saturating_add(s.len()) > MAX_PENDING_IN_STALL.max(OUT), super::CodecBodyError::Codec(self.fail(CE::InvalidData)));
                            self.pending_in.extend_from_slice(s);
                        } else {
                            self.current_in = Some(d);
                            self.cur_pos = 0;
                        }
                        return Ok(());
                    }
                    Ok(Some(BodyFrame::Trailers(t))) => {
                        self.pending_trailers = Some(t);
                        self.inner_eof = true;
                        return Ok(());
                    }
                    Ok(None) => {
                        self.inner_eof = true;
                        return Ok(());
                    }
                    Err(e) => return Err(self.fail_inner(e)),
                }
            }
        }
        fn has_unconsumed_input(&self) -> bool {
            self.in_pos < self.pending_in.len() || self.current_in.as_ref().is_some_and(|d| self.cur_pos < d.as_ref().len())
        }
        fn poll_trailers_after_codec_eof_fallible(&mut self) -> Result<Option<B::Trailers>, super::CodecBodyError<B::Error>> {
            bail_if!(self.has_unconsumed_input(), super::CodecBodyError::Codec(self.fail(CE::InvalidData)));
            if let Some(t) = self.pending_trailers.take() {
                if self.inner_eof {
                    self.done = true;
                }
                return Ok(Some(t));
            }
            while !self.inner_eof {
                match self.inner.next_frame() {
                    Ok(Some(BodyFrame::Trailers(t))) => return Ok(Some(t)),
                    Ok(Some(BodyFrame::Data(d))) => bail_if!(!d.as_ref().is_empty(), super::CodecBodyError::Codec(self.fail(CE::InvalidData))),
                    Ok(None) => {
                        self.inner_eof = true;
                        self.done = true;
                        return Ok(None);
                    }
                    Err(e) => return Err(self.fail_inner(e)),
                }
            }
            self.done = true;
            Ok(None)
        }
        fn next_frame_into_slice_fallible(&mut self, dst: &mut [u8]) -> CodecFrameRes<usize, B::Trailers, super::CodecBodyError<B::Error>>
        where
            C: StreamCodec,
        {
            if let Some(e) = self.latched_err {
                return Err(super::CodecBodyError::Codec(e));
            }
            if self.done {
                return Ok(None);
            }
            if self.codec_done {
                return Ok(self.poll_trailers_after_codec_eof_fallible()?.map(BodyFrame::Trailers));
            }
            let out_cap = dst.len();
            loop {
                if self.flush_pending {
                    let fp = self.codec.sync_flush(&mut dst[..out_cap]).map_err(|e| super::CodecBodyError::Codec(self.fail(e)))?;
                    if fp.finished {
                        self.flush_pending = false;
                    }
                    if fp.produced > 0 {
                        return Ok(Some(BodyFrame::Data(fp.produced)));
                    }
                    bail_if!(!fp.finished, super::CodecBodyError::Codec(self.fail(CE::UnexpectedEof)));
                }
                if !self.has_unconsumed_input() && !self.inner_eof {
                    self.pending_in.clear();
                    if let Some(cur) = self.current_in.take() {
                        self.inner.recycle_data(cur);
                    }
                    (self.in_pos, self.cur_pos) = (0, 0);
                    self.pull_next_input_fallible(false)?;
                }
                let (from_pending, slice) = if self.in_pos < self.pending_in.len() {
                    (true, &self.pending_in[self.in_pos..])
                } else if let Some(ref cur) = self.current_in {
                    (false, &cur.as_ref()[self.cur_pos..])
                } else {
                    (false, &[][..])
                };
                let p = self.codec.process(slice, &mut dst[..out_cap], self.inner_eof).map_err(|e| super::CodecBodyError::Codec(self.fail(e)))?;
                if from_pending {
                    self.in_pos += p.consumed;
                    if self.in_pos >= self.pending_in.len() {
                        self.pending_in.clear();
                        self.in_pos = 0;
                    }
                } else if self.current_in.is_some() {
                    self.cur_pos += p.consumed;
                    if self.cur_pos >= self.current_in.as_ref().map_or(0, |c| c.as_ref().len()) {
                        if let Some(cur) = self.current_in.take() {
                            self.inner.recycle_data(cur);
                        }
                        self.cur_pos = 0;
                    }
                }
                if p.finished {
                    self.codec_done = true;
                    self.flush_pending = false;
                }
                let mut produced = p.produced;
                if self.sync_flush && !self.codec_done && !self.inner_eof && !self.has_unconsumed_input() {
                    let fp = self.codec.sync_flush(&mut dst[produced..out_cap]).map_err(|e| super::CodecBodyError::Codec(self.fail(e)))?;
                    produced += fp.produced;
                    self.flush_pending = !fp.finished;
                }
                if produced > 0 {
                    if self.codec_done && self.inner_eof && self.pending_trailers.is_none() && !self.has_unconsumed_input() {
                        self.done = true;
                    }
                    return Ok(Some(BodyFrame::Data(produced)));
                } else if self.codec_done {
                    return Ok(self.poll_trailers_after_codec_eof_fallible()?.map(BodyFrame::Trailers));
                } else if self.flush_pending {
                    continue;
                } else if p.consumed == 0 {
                    bail_if!(self.inner_eof, super::CodecBodyError::Codec(self.fail(CE::UnexpectedEof)));
                    self.pull_next_input_fallible(true)?;
                }
            }
        }
        /// Pulls the next frame directly into caller-owned `out`, preserving any fallible inner body error as [`super::CodecBodyError<B::Error>`].
        pub fn next_frame_into_fallible(&mut self, out: &mut Vec<u8>) -> CodecFrameRes<usize, B::Trailers, super::CodecBodyError<B::Error>>
        where
            C: StreamCodec,
        {
            let out_cap = OUT.max(64);
            if out.len() < out_cap {
                out.resize(out_cap, 0);
            }
            let res = self.next_frame_into_slice_fallible(&mut out[..out_cap]);
            match &res {
                Ok(Some(BodyFrame::Data(produced))) => out.truncate(*produced),
                Ok(Some(BodyFrame::Trailers(_))) | Ok(None) | Err(_) => out.clear(),
            }
            res
        }
        /// Pulls the next frame, preserving any fallible inner body error as [`super::CodecBodyError<B::Error>`].
        pub fn next_frame_fallible(&mut self) -> CodecFrameRes<Vec<u8>, B::Trailers, super::CodecBodyError<B::Error>>
        where
            C: StreamCodec,
        {
            let out_cap = OUT.max(64);
            let mut scratch = core::mem::take(&mut self.scratch);
            if scratch.len() < out_cap {
                scratch.resize(out_cap, 0);
            }
            let out = match self.next_frame_into_slice_fallible(&mut scratch[..out_cap]) {
                Ok(Some(BodyFrame::Data(produced))) => {
                    if self.codec_done || produced >= out_cap / 2 {
                        scratch.truncate(produced);
                        return Ok(Some(BodyFrame::Data(scratch)));
                    }
                    Ok(Some(BodyFrame::Data(scratch[..produced].to_vec())))
                }
                Ok(Some(BodyFrame::Trailers(t))) => Ok(Some(BodyFrame::Trailers(t))),
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            };
            self.scratch = scratch;
            out
        }
        pub(crate) fn map_body_err<M: super::CodecBodyErrorMap>(err: super::CodecBodyError<M>) -> M::Error {
            match err {
                super::CodecBodyError::Inner(e) => M::from_inner(e),
                super::CodecBodyError::Codec(e) => M::from_codec(e),
            }
        }
        /// Pulls the next frame directly into caller-owned `out` (reusing its capacity with zero per-frame heap allocation once warm), returning `Some(BodyFrame::Data(n))` with `out[..n]` populated,
        /// `Some(BodyFrame::Trailers(t))`, or `None` at end-of-stream.
        pub fn next_frame_into(&mut self, out: &mut Vec<u8>) -> CodecFrameRes<usize, B::Trailers, <B::Error as super::CodecBodyErrorMap>::Error>
        where
            B::Error: super::CodecBodyErrorMap,
            C: StreamCodec,
        {
            self.next_frame_into_fallible(out).map_err(Self::map_body_err)
        }
    }
    impl<B: Body<Data: AsRef<[u8]>, Error: super::CodecBodyErrorMap>, C: StreamCodec, const OUT: usize> Body for CodecBody<B, C, OUT> {
        type Data = Vec<u8>;
        type Trailers = B::Trailers;
        type Error = <B::Error as super::CodecBodyErrorMap>::Error;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.next_frame_fallible().map_err(Self::map_body_err)
        }
        fn is_end_stream(&self) -> bool {
            self.done
        }
        fn size_hint(&self) -> SizeHint {
            crate::body::size_hint_done(self.done)
        }
        fn recycle_data(&mut self, data: Self::Data) {
            self.recycle_data_vec(data);
        }
    }
    impl<B: Body, C, const OUT: usize> CodecBody<B, C, OUT> {
        pub(crate) const fn is_done(&self) -> bool {
            self.done
        }
        pub(crate) fn recycle_data_vec(&mut self, data: Vec<u8>) {
            if data.capacity() >= self.scratch.capacity() {
                self.scratch = data;
            }
        }
    }
    /// Zero-cost wrapper around [`CodecBody`] that implements [`Body`] with [`super::CodecBodyError<B::Error>`]
    /// for any inner body error type `B::Error` (even custom error types without [`super::CodecBodyErrorMap`]).
    pub struct FallibleCodecBody<B: Body, C, const OUT: usize = 8192>(CodecBody<B, C, OUT>);
    impl<B: Body, C, const OUT: usize> FallibleCodecBody<B, C, OUT> {
        /// Wraps `inner` and `codec` into a fallible streaming [`Body`] adapter.
        pub fn new(inner: B, codec: C) -> Self {
            Self(CodecBody::new(inner, codec))
        }
    }
    macro_rules! impl_fallible_body_wrapper {
        ($wrapper:ident, $inner:ident, $data:ty, $done:expr, $hint:expr, $recycle:expr) => {
            impl<B, C, const OUT: usize> core::fmt::Debug for $wrapper<B, C, OUT>
            where
                B: Body + core::fmt::Debug,
                B::Data: core::fmt::Debug,
                B::Trailers: core::fmt::Debug,
                C: core::fmt::Debug,
            {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_tuple(stringify!($wrapper)).field(&self.0).finish()
                }
            }
            impl<B: Body, C, const OUT: usize> $wrapper<B, C, OUT> {
                #[doc = concat!("Returns a shared reference to the underlying [`", stringify!($inner), "`].")]
                pub const fn get_ref(&self) -> &$inner<B, C, OUT> {
                    &self.0
                }
                #[doc = concat!("Returns a mutable reference to the underlying [`", stringify!($inner), "`].")]
                pub const fn get_mut(&mut self) -> &mut $inner<B, C, OUT> {
                    &mut self.0
                }
                #[doc = concat!("Unwraps and returns the underlying [`", stringify!($inner), "`].")]
                pub fn into_inner(self) -> $inner<B, C, OUT> {
                    self.0
                }
            }
            impl<B: Body<Data: AsRef<[u8]>>, C: StreamCodec, const OUT: usize> Body for $wrapper<B, C, OUT> {
                type Data = $data;
                type Trailers = B::Trailers;
                type Error = crate::codec::CodecBodyError<B::Error>;
                fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                    self.0.next_frame_fallible()
                }
                fn is_end_stream(&self) -> bool {
                    ($done)(&self.0)
                }
                fn size_hint(&self) -> SizeHint {
                    ($hint)(&self.0)
                }
                fn recycle_data(&mut self, data: Self::Data) {
                    ($recycle)(&mut self.0, data);
                }
            }
        };
    }
    pub(crate) use impl_fallible_body_wrapper;
    impl_fallible_body_wrapper!(
        FallibleCodecBody,
        CodecBody,
        Vec<u8>,
        |inner: &CodecBody<B, C, OUT>| inner.done,
        |inner: &CodecBody<B, C, OUT>| if inner.done { SizeHint::with_exact(0) } else { SizeHint::default() },
        |inner: &mut CodecBody<B, C, OUT>, data: Vec<u8>| inner.recycle_data_vec(data)
    );
    fn parse_content_encoding_with(header_value: &[u8], max_depth: usize, allowed: AllowedEncodings, mut push: impl FnMut(ContentEncoding)) -> Result<(), CE> {
        let mut count = 0usize;
        for part in header_value.split(|&b| b == b',') {
            let tok = marbhttp_header_secure::trim_ows(part);
            if tok.is_empty() {
                continue;
            }
            let enc = ContentEncoding::from_token(tok)?;
            bail_if!(!allowed.allows(enc), CE::UnsupportedEncoding);
            match enc {
                ContentEncoding::Identity => {}
                enc => {
                    bail_if!(count >= max_depth, CE::EncodingDepthExceeded);
                    push(enc);
                    count += 1;
                }
            }
        }
        bail_if!(count == 0 && !allowed.allows(ContentEncoding::Identity), CE::UnsupportedEncoding);
        Ok(())
    }
    /// Parses an HTTP `Content-Encoding` header value into non-identity [`ContentEncoding`] layers ordered in RFC 9110 §8.4 decoding order (reverse of application order), enforcing `max_depth`.
    pub fn parse_content_encoding(header_value: &[u8], max_depth: usize) -> Result<Vec<ContentEncoding>, CE> {
        let mut layers = Vec::new();
        parse_content_encoding_with(header_value, max_depth, AllowedEncodings::all(), |enc| layers.push(enc))?;
        layers.reverse();
        Ok(layers)
    }
    #[derive(Clone, Copy, Debug)]
    pub(super) struct UnsupportedCodec(pub(super) ContentEncoding);
    impl StreamCodec for UnsupportedCodec {
        fn process(&mut self, _input: &[u8], _output: &mut [u8], _is_eof: bool) -> Result<CodecProgress, CE> {
            Err(CE::UnsupportedEncoding)
        }
        fn is_finished(&self) -> bool {
            false
        }
        fn reset(&mut self) {}
    }
    macro_rules! dispatch_codec {
        ($this:expr, $e:ident, $method:ident ( $($arg:expr),* )) => {
            match $this {
                $e::Identity(c) => c.$method($($arg),*),
                #[cfg(feature = "deflate")]
                $e::Gzip(c) => c.$method($($arg),*),
                #[cfg(feature = "deflate")]
                $e::Deflate(c) => c.$method($($arg),*),
                #[cfg(feature = "zstd")]
                $e::Zstd(c) => c.$method($($arg),*),
                #[cfg(feature = "brotli")]
                $e::Br(c) => c.$method($($arg),*),
                $e::Unsupported(c) => c.$method($($arg),*),
            }
        };
    }
    pub(super) use dispatch_codec;
    #[derive(Clone, Debug)]
    enum LayerCodec {
        Identity(IdentityCodec),
        #[cfg(feature = "deflate")]
        Gzip(Box<GzipDecoder>),
        #[cfg(feature = "deflate")]
        Deflate(Box<ZlibDecoder>),
        #[cfg(feature = "zstd")]
        Zstd(Box<super::ZstdDecoder>),
        #[cfg(feature = "brotli")]
        Br(Box<super::BrotliDecoder>),
        Unsupported(UnsupportedCodec),
    }
    const _: () = assert!(core::mem::size_of::<LayerCodec>() <= 16);
    impl LayerCodec {
        fn from_encoding(enc: ContentEncoding, _max_gzip_header_bytes: usize, _max_zstd_window_bytes: usize, _max_brotli_window_bytes: usize) -> Option<Self> {
            match enc {
                ContentEncoding::Identity => None,
                #[cfg(feature = "deflate")]
                ContentEncoding::Gzip => Some(Self::Gzip(Box::new(GzipDecoder::new().with_max_header_bytes(_max_gzip_header_bytes)))),
                #[cfg(feature = "deflate")]
                ContentEncoding::Deflate => Some(Self::Deflate(Box::default())),
                #[cfg(feature = "zstd")]
                ContentEncoding::Zstd => Some(Self::Zstd(Box::new(super::ZstdDecoder::with_max_window_bytes(_max_zstd_window_bytes)))),
                #[cfg(feature = "brotli")]
                ContentEncoding::Br => Some(Self::Br(Box::new(super::BrotliDecoder::with_max_window_bytes(_max_brotli_window_bytes)))),
                other => Some(Self::Unsupported(UnsupportedCodec(other))),
            }
        }
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            dispatch_codec!(self, Self, process(input, output, is_eof))
        }
        fn is_finished(&self) -> bool {
            dispatch_codec!(self, Self, is_finished())
        }
        fn reset(&mut self) {
            dispatch_codec!(self, Self, reset())
        }
    }
    #[derive(Clone, Debug)]
    struct StackLayer {
        codec: LayerCodec,
        guard: Option<DecompressionGuard>,
    }
    impl StackLayer {
        fn new(codec: LayerCodec, guard_cfg: Option<DecompressionGuardConfig>) -> Self {
            Self { codec, guard: guard_cfg.map(DecompressionGuard::new) }
        }
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let Some(ref mut g) = self.guard {
                g.guard_step(input.len(), output, |o| self.codec.process(input, o, is_eof))
            } else {
                self.codec.process(input, output, is_eof)
            }
        }
        fn is_finished(&self) -> bool {
            self.guard.as_ref().is_none_or(|g| g.latched_error().is_none()) && self.codec.is_finished()
        }
        fn reset(&mut self) {
            self.codec.reset();
            if let Some(ref mut g) = self.guard {
                g.reset();
            }
        }
    }
    const INTER_BUF_CAP: usize = 8192;
    #[derive(Clone, Debug)]
    pub(crate) struct SpillBuf<const BUF: usize> {
        pub(crate) buf: Vec<u8>,
        pub(crate) pos: usize,
        pub(crate) filled: usize,
    }
    impl<const BUF: usize> SpillBuf<BUF> {
        pub(crate) const fn new() -> Self {
            Self { buf: Vec::new(), pos: 0, filled: 0 }
        }
        pub(crate) fn is_empty(&self) -> bool {
            self.pos == self.filled
        }
        pub(crate) fn buffered(&self) -> &[u8] {
            &self.buf[self.pos..self.filled]
        }
        pub(crate) fn readable(&self) -> &[u8] {
            self.buffered()
        }
        pub(crate) fn consume(&mut self, n: usize) {
            self.pos += n;
            if self.pos == self.filled {
                (self.pos, self.filled) = (0, 0);
            }
        }
        pub(crate) fn writable(&mut self) -> &mut [u8] {
            if self.buf.is_empty() {
                self.buf.resize(BUF.max(1), 0);
            } else if self.pos > 0 && self.filled == self.buf.len() {
                let live = self.filled - self.pos;
                self.buf.copy_within(self.pos..self.filled, 0);
                (self.pos, self.filled) = (0, live);
            }
            &mut self.buf[self.filled..]
        }
        pub(crate) fn commit(&mut self, n: usize) {
            self.filled += n;
        }
        pub(crate) fn reset(&mut self) {
            (self.pos, self.filled) = (0, 0);
        }
    }
    #[cfg(feature = "std")]
    impl<const BUF: usize> SpillBuf<BUF> {
        pub(crate) fn with_prefill(prefill: &[u8]) -> Self {
            if prefill.is_empty() {
                return Self::new();
            }
            let mut buf = Vec::with_capacity(prefill.len());
            buf.extend_from_slice(prefill);
            Self { buf, pos: 0, filled: prefill.len() }
        }
        pub(crate) fn base_and_slice(&self) -> (usize, &[u8]) {
            (self.buf.as_ptr().addr(), &self.buf[self.pos..self.filled])
        }
        pub(crate) fn slice_range(&self, start: usize, end: usize) -> &[u8] {
            &self.buf[start..end]
        }
        pub(crate) fn maybe_reset(&mut self) {
            if self.pos == self.filled {
                (self.pos, self.filled) = (0, 0);
                let steady = BUF.max(64);
                if self.buf.len() > steady {
                    self.buf.truncate(steady);
                    if self.buf.capacity() > steady.saturating_mul(4) {
                        self.buf.shrink_to(steady);
                    }
                }
            }
        }
        pub(crate) fn advance(&mut self, consumed: usize, allow_reset: bool) {
            self.pos += consumed;
            if allow_reset {
                self.maybe_reset();
            }
        }
        pub(crate) fn into_remaining_vec(mut self) -> Vec<u8> {
            self.buf.truncate(self.filled);
            if self.pos > 0 {
                self.buf.drain(..self.pos);
            }
            self.buf
        }
    }
    type InterBuf = SpillBuf<INTER_BUF_CAP>;
    #[derive(Clone, Debug)]
    enum DecoderMode {
        Single(StackLayer),
        Stack { layers: Vec<StackLayer>, inter: Vec<InterBuf> },
    }
    /// Dynamic header-driven streaming `Content-Encoding` decoder supporting `identity`, `gzip`/`x-gzip`,
    /// `deflate`, `zstd`, `br`, and stacked coding chains (e.g. `br, gzip`) in RFC 9110 §8.4 reverse application order.
    #[derive(Clone, Debug)]
    pub struct ContentEncodingDecoder {
        mode: DecoderMode,
        latched_err: Option<CE>,
    }
    const _: () = assert!(core::mem::size_of::<ContentEncodingDecoder>() <= 128);
    #[derive(Clone, Copy)]
    struct DecoderPolicy {
        max_depth: usize,
        guard_cfg: Option<DecompressionGuardConfig>,
        allowed: AllowedEncodings,
        max_gzip_header_bytes: usize,
        max_zstd_window_bytes: usize,
        max_brotli_window_bytes: usize,
        outer_guarded: bool,
    }
    impl DecoderPolicy {
        const fn with_max_depth(max_depth: usize) -> Self {
            Self {
                max_depth,
                guard_cfg: None,
                allowed: AllowedEncodings::all(),
                max_gzip_header_bytes: DEFAULT_MAX_GZIP_HEADER_BYTES,
                max_zstd_window_bytes: super::DEFAULT_MAX_ZSTD_WINDOW_BYTES,
                max_brotli_window_bytes: super::DEFAULT_MAX_BROTLI_WINDOW_BYTES,
                outer_guarded: false,
            }
        }
    }
    impl ContentEncodingDecoder {
        /// Parses `content_encoding` and builds a streaming decoder using [`DEFAULT_MAX_ENCODING_DEPTH`].
        pub fn from_header(content_encoding: &[u8]) -> Result<Self, CE> {
            Self::from_header_with_max_depth(content_encoding, DEFAULT_MAX_ENCODING_DEPTH)
        }
        /// Parses `content_encoding` and builds a streaming decoder enforcing `max_depth`.
        pub fn from_header_with_max_depth(content_encoding: &[u8], max_depth: usize) -> Result<Self, CE> {
            Self::from_header_inner(content_encoding, DecoderPolicy::with_max_depth(max_depth))
        }
        /// Parses `content_encoding` and builds a streaming decoder enforcing `max_depth` and per-layer [`DecompressionGuardConfig`] limits across every stacked layer.
        pub fn from_header_guarded(content_encoding: &[u8], max_depth: usize, guard: DecompressionGuardConfig) -> Result<Self, CE> {
            Self::from_header_guarded_with_max_zstd_window(content_encoding, max_depth, guard, super::DEFAULT_MAX_ZSTD_WINDOW_BYTES)
        }
        /// Parses `content_encoding` and builds a streaming decoder enforcing `max_depth`, per-layer [`DecompressionGuardConfig`] limits, and `max_zstd_window_bytes` for any `zstd` layer.
        pub fn from_header_guarded_with_max_zstd_window(content_encoding: &[u8], max_depth: usize, guard: DecompressionGuardConfig, max_zstd_window_bytes: usize) -> Result<Self, CE> {
            Self::from_header_inner(content_encoding, DecoderPolicy { guard_cfg: Some(guard), max_zstd_window_bytes, ..DecoderPolicy::with_max_depth(max_depth) })
        }
        #[doc(hidden)]
        pub fn from_header_outer_guarded_with_policy(
            content_encoding: &[u8], max_depth: usize, guard: DecompressionGuardConfig, allowed: AllowedEncodings, max_gzip_header_bytes: usize, max_zstd_window_bytes: usize, max_brotli_window_bytes: usize,
        ) -> Result<Self, CE> {
            Self::from_header_inner(content_encoding, DecoderPolicy { max_depth, guard_cfg: Some(guard), allowed, max_gzip_header_bytes, max_zstd_window_bytes, max_brotli_window_bytes, outer_guarded: true })
        }
        #[doc(hidden)]
        pub fn from_header_outer_guarded_with_policy_and_outer(
            content_encoding: &[u8], max_depth: usize, guard: DecompressionGuardConfig, allowed: AllowedEncodings, max_gzip_header_bytes: usize, max_zstd_window_bytes: usize, max_brotli_window_bytes: usize,
        ) -> Result<(Option<ContentEncoding>, Self), CE> {
            let policy = DecoderPolicy { max_depth, guard_cfg: Some(guard), allowed, max_gzip_header_bytes, max_zstd_window_bytes, max_brotli_window_bytes, outer_guarded: true };
            Self::parse_and_build(content_encoding, &policy)
        }
        /// Builds a streaming decoder directly from a single typed [`ContentEncoding`] without header parsing.
        pub fn from_encoding(encoding: ContentEncoding) -> Self {
            Self::build(&[encoding], &DecoderPolicy::with_max_depth(DEFAULT_MAX_ENCODING_DEPTH))
        }
        /// Builds a streaming decoder directly from a single typed [`ContentEncoding`], returning `Err(CodecError::UnsupportedEncoding)` if the encoding's crate feature is disabled or requires a dictionary (`dcb`/`dcz`).
        pub fn try_from_encoding(encoding: ContentEncoding) -> Result<Self, CE> {
            bail_if!(!encoding.is_supported() || encoding.is_dictionary(), CE::UnsupportedEncoding);
            Ok(Self::from_encoding(encoding))
        }
        #[doc(hidden)]
        pub fn from_encoding_outer_guarded_with_policy(
            encoding: ContentEncoding, max_depth: usize, guard: DecompressionGuardConfig, allowed: AllowedEncodings, max_gzip_header_bytes: usize, max_zstd_window_bytes: usize, max_brotli_window_bytes: usize,
        ) -> Result<Self, CE> {
            bail_if!(!allowed.allows(encoding) || !encoding.is_supported() || encoding.is_dictionary(), CE::UnsupportedEncoding);
            bail_if!(encoding != ContentEncoding::Identity && max_depth == 0, CE::EncodingDepthExceeded);
            Ok(Self::build(&[encoding], &DecoderPolicy { max_depth, guard_cfg: Some(guard), allowed, max_gzip_header_bytes, max_zstd_window_bytes, max_brotli_window_bytes, outer_guarded: true }))
        }
        fn parse_and_build(content_encoding: &[u8], policy: &DecoderPolicy) -> Result<(Option<ContentEncoding>, Self), CE> {
            let allowed = policy.allowed.intersect(AllowedEncodings::supported()).with_dcb(false).with_dcz(false);
            if policy.max_depth <= 4 {
                let (mut inline, mut count) = ([ContentEncoding::Identity; 4], 0usize);
                parse_content_encoding_with(content_encoding, policy.max_depth, allowed, |enc| (inline[count], count) = (enc, count + 1))?;
                let outer = count.checked_sub(1).map(|i| inline[i]);
                inline[..count].reverse();
                return Ok((outer, Self::build(&inline[..count], policy)));
            }
            let mut encodings = Vec::new();
            parse_content_encoding_with(content_encoding, policy.max_depth, allowed, |enc| encodings.push(enc))?;
            let outer = encodings.last().copied();
            encodings.reverse();
            Ok((outer, Self::build(&encodings, policy)))
        }
        pub(crate) fn from_header_outer_guarded_with_outer(content_encoding: &[u8], max_depth: usize, guard: DecompressionGuardConfig) -> Result<Option<(ContentEncoding, Self)>, CE> {
            let policy = DecoderPolicy { guard_cfg: Some(guard), outer_guarded: true, ..DecoderPolicy::with_max_depth(max_depth) };
            let (outer, dec) = Self::parse_and_build(content_encoding, &policy)?;
            Ok(outer.map(|o| (o, dec)))
        }
        fn from_header_inner(content_encoding: &[u8], policy: DecoderPolicy) -> Result<Self, CE> {
            Self::parse_and_build(content_encoding, &policy).map(|(_, dec)| dec)
        }
        /// Builds a streaming decoder from an explicit slice of [`ContentEncoding`] values in decode order (outermost first; [`ContentEncoding::Identity`] entries are ignored).
        pub fn from_encodings(encodings: &[ContentEncoding]) -> Self {
            Self::build(encodings, &DecoderPolicy::with_max_depth(DEFAULT_MAX_ENCODING_DEPTH))
        }
        /// Builds a streaming decoder from an explicit slice of [`ContentEncoding`] values in decode order, returning `Err(CodecError::UnsupportedEncoding)` if any layer's crate feature is disabled or requires a dictionary.
        pub fn try_from_encodings(encodings: &[ContentEncoding]) -> Result<Self, CE> {
            for &enc in encodings {
                bail_if!(!enc.is_supported() || enc.is_dictionary(), CE::UnsupportedEncoding);
            }
            Ok(Self::from_encodings(encodings))
        }
        fn build(encodings: &[ContentEncoding], p: &DecoderPolicy) -> Self {
            let non_id = encodings.iter().filter(|&&e| e != ContentEncoding::Identity).count();
            let mode = match non_id {
                0 | 1 => {
                    let lc = encodings
                        .iter()
                        .find_map(|&enc| LayerCodec::from_encoding(enc, p.max_gzip_header_bytes, p.max_zstd_window_bytes, p.max_brotli_window_bytes))
                        .unwrap_or_else(|| LayerCodec::Identity(IdentityCodec::new()));
                    DecoderMode::Single(StackLayer::new(lc, if p.outer_guarded { None } else { p.guard_cfg }))
                }
                _ => {
                    let mut layers = Vec::with_capacity(non_id);
                    for &enc in encodings {
                        if let Some(lc) = LayerCodec::from_encoding(enc, p.max_gzip_header_bytes, p.max_zstd_window_bytes, p.max_brotli_window_bytes) {
                            let layer_guard = if p.outer_guarded && layers.len() + 1 == non_id { None } else { p.guard_cfg };
                            layers.push(StackLayer::new(lc, layer_guard));
                        }
                    }
                    let inter = (0..layers.len().saturating_sub(1)).map(|_| InterBuf::new()).collect();
                    DecoderMode::Stack { layers, inter }
                }
            };
            Self { mode, latched_err: None }
        }
        /// Returns the number of active non-identity decompression layers (`0` for `identity`).
        pub fn depth(&self) -> usize {
            match &self.mode {
                DecoderMode::Single(layer) => usize::from(!matches!(layer.codec, LayerCodec::Identity(_))),
                DecoderMode::Stack { layers, .. } => layers.len(),
            }
        }
        #[cold]
        #[inline(never)]
        fn latch(&mut self, err: CE) -> CE {
            self.latched_err = Some(err);
            err
        }
        fn stack_finished(layers: &[StackLayer], inter: &[InterBuf]) -> bool {
            layers.iter().all(StackLayer::is_finished) && inter.iter().all(InterBuf::is_empty)
        }
        fn step_from_inter(layer: &mut StackLayer, prev_done: bool, src: &mut InterBuf, dst: &mut [u8]) -> Result<(usize, bool), CE> {
            if layer.is_finished() {
                return if src.is_empty() { Ok((0, false)) } else { Err(CE::InvalidData) };
            }
            if (!src.is_empty() || prev_done) && !dst.is_empty() {
                let p = layer.process(src.readable(), dst, prev_done)?;
                src.consume(p.consumed);
                bail_if!(p.finished && !src.is_empty(), CE::InvalidData);
                return Ok((p.produced, p.consumed > 0 || p.produced > 0 || p.finished));
            }
            Ok((0, false))
        }
    }
    impl StreamCodec for ContentEncodingDecoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let Some(err) = self.latched_err {
                return Err(err);
            }
            if self.is_finished() {
                return check_done(input);
            }
            let res = match &mut self.mode {
                DecoderMode::Single(layer) => layer.process(input, output, is_eof),
                DecoderMode::Stack { layers, inter } => {
                    if Self::stack_finished(layers, inter) {
                        check_done(input)
                    } else {
                        let n = layers.len();
                        (|| {
                            let (mut in_pos, mut out_pos) = (0usize, 0usize);
                            loop {
                                let mut progressed = false;
                                // Stage 0: external input -> inter[0]
                                if !layers[0].is_finished() && (in_pos < input.len() || is_eof) {
                                    let dst = inter[0].writable();
                                    if !dst.is_empty() {
                                        let p = layers[0].process(&input[in_pos..], dst, is_eof)?;
                                        in_pos += p.consumed;
                                        inter[0].commit(p.produced);
                                        progressed |= p.consumed > 0 || p.produced > 0 || p.finished;
                                    }
                                }
                                // Intermediate stages 1..n-1: inter[i-1] -> inter[i]
                                for i in 1..n - 1 {
                                    let prev_done = layers[i - 1].is_finished();
                                    let (left, right) = inter.split_at_mut(i);
                                    let (produced, step_prog) = Self::step_from_inter(&mut layers[i], prev_done, &mut left[i - 1], right[0].writable())?;
                                    right[0].commit(produced);
                                    progressed |= step_prog;
                                }
                                // Final stage n-1: inter[n-2] -> external output
                                let last = n - 1;
                                let prev_done = layers[last - 1].is_finished();
                                let (produced, step_prog) = Self::step_from_inter(&mut layers[last], prev_done, &mut inter[last - 1], &mut output[out_pos..])?;
                                out_pos += produced;
                                progressed |= step_prog;
                                if Self::stack_finished(layers, inter) {
                                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                                }
                                if !progressed || out_pos == output.len() {
                                    bail_if!(!progressed && is_eof && in_pos == input.len() && out_pos == 0 && !output.is_empty(), CE::UnexpectedEof);
                                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                                }
                            }
                        })()
                    }
                }
            };
            res.map_err(|e| self.latch(e))
        }
        fn is_identity(&self) -> bool {
            self.latched_err.is_none() && matches!(&self.mode, DecoderMode::Single(layer) if matches!(layer.codec, LayerCodec::Identity(_)) && layer.guard.is_none())
        }
        fn is_finished(&self) -> bool {
            if self.latched_err.is_some() {
                return false;
            }
            match &self.mode {
                DecoderMode::Single(layer) => layer.is_finished(),
                DecoderMode::Stack { layers, inter } => Self::stack_finished(layers, inter),
            }
        }
        fn reset(&mut self) {
            match &mut self.mode {
                DecoderMode::Single(layer) => layer.reset(),
                DecoderMode::Stack { layers, inter } => {
                    for l in layers {
                        l.reset();
                    }
                    for b in inter {
                        b.reset();
                    }
                }
            }
            self.latched_err = None;
        }
    }
}
#[cfg(feature = "brotli")]
#[path = "brotli.rs"]
mod brotli;
#[cfg(feature = "zstd")]
#[path = "zstd.rs"]
mod zstd;
#[cfg(feature = "brotli")]
pub use brotli::{BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, DEFAULT_MAX_BROTLI_DICT_BYTES};
#[cfg(feature = "std")]
pub(crate) use inflate::SpillBuf;
#[cfg(feature = "alloc")]
pub use inflate::{parse_content_encoding, CodecBody, ContentEncodingDecoder, FallibleCodecBody};
#[cfg(feature = "deflate")]
pub use inflate::{DeflateDecoder, GzipDecoder, ZlibDecoder};
#[cfg(feature = "zstd")]
pub use zstd::{ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary, ZstdSharedDictionary, DEFAULT_MAX_ZSTD_DICT_BYTES};
#[cfg(any(feature = "brotli", feature = "zstd"))]
#[inline(always)]
fn copy_match_with_dict(ring: &RingWindow, dict: &[u8], frame_out_start: usize, op: usize, dist: usize, len: usize, output: &mut [u8]) {
    let in_out = op - frame_out_start;
    if dist <= in_out {
        copy_match_in_output(output, op, dist, len);
        return;
    }
    let frame_avail = ring.total_written.saturating_add(in_out as u64);
    if (dist as u64) <= frame_avail {
        ring.copy_match_direct(frame_out_start, op, dist, len, output);
        return;
    }
    let dict_back = dist - (frame_avail as usize);
    let dict_start = dict.len() - dict_back;
    let from_dict = len.min(dict_back);
    output[op..op + from_dict].copy_from_slice(&dict[dict_start..dict_start + from_dict]);
    if len > from_dict {
        ring.copy_match_direct(frame_out_start, op + from_dict, dist, len - from_dict, output);
    }
}
#[cfg(feature = "alloc")]
mod deflate_level {
    /// Compression level for `DeflateEncoder`, `ZlibEncoder`, `GzipEncoder`, `ZstdEncoder`, and `BrotliEncoder`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum CompressionLevel {
        /// No compression (stored/uncompressed blocks, fastest possible framing; numeric level `0`).
        None,
        /// Fast LZ77 + entropy compression with shallow hash-chain search (numeric level `1`).
        Fast,
        /// Balanced LZ77 + entropy compression (default; numeric level `5`).
        #[default]
        Default,
        /// High-ratio LZ77 + entropy/dictionary/context compression (numeric level `9`).
        Best,
        /// Fine-grained numeric compression level (`0` = none, `1..=3` = fast, `4..=6` = balanced, `7..=11` = high/best).
        Level(u8),
    }
    impl CompressionLevel {
        /// Maximum supported numeric compression level (`11`).
        pub const MAX_LEVEL: u8 = 11;
        /// Creates a [`CompressionLevel`] from a numeric level (`0..=11`, clamped to [`Self::MAX_LEVEL`]).
        pub const fn level(level: u8) -> Self {
            match level {
                0 => Self::None,
                1 => Self::Fast,
                5 => Self::Default,
                9 => Self::Best,
                n if n > Self::MAX_LEVEL => Self::Level(Self::MAX_LEVEL),
                n => Self::Level(n),
            }
        }
        /// Alias for [`Self::level`], converting a numeric compression level (`0..=11`, clamped) into a [`CompressionLevel`].
        pub const fn from_level(level: u8) -> Self {
            Self::level(level)
        }
        /// Returns the normalized numeric compression level in `0..=11`.
        pub const fn as_level(self) -> u8 {
            match self {
                Self::None => 0,
                Self::Fast => 1,
                Self::Default => 5,
                Self::Best => 9,
                Self::Level(n) => {
                    if n > Self::MAX_LEVEL {
                        Self::MAX_LEVEL
                    } else {
                        n
                    }
                }
            }
        }
        /// Returns `true` if compression is disabled (numeric level `0`).
        pub const fn is_none(self) -> bool {
            self.as_level() == 0
        }
        /// Returns `true` if this level uses the fast single-probe tier (`1..=3`).
        pub const fn is_fast(self) -> bool {
            let l = self.as_level();
            l >= 1 && l <= 3
        }
        #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
        pub(super) const fn max_chain(self) -> usize {
            [0, 1, 2, 3, 4, 4, 8, 12, 16, 24, 32, 48][self.as_level() as usize]
        }
    }
    #[cfg(feature = "deflate")]
    impl CompressionLevel {
        pub(super) const fn nice_match(self) -> usize {
            [0, 32, 32, 32, 32, 32, 64, 64, 128, 128, 258, 258][self.as_level() as usize]
        }
        pub(super) const fn max_insert(self) -> usize {
            [0, 1, 2, 2, 3, 3, 6, 6, 12, 12, 24, 24][self.as_level() as usize]
        }
        pub(super) const fn zlib_flg(self) -> u8 {
            [0x01, 0x5E, 0x5E, 0x5E, 0x9C, 0x9C, 0x9C, 0xDA, 0xDA, 0xDA, 0xDA, 0xDA][self.as_level() as usize]
        }
        pub(super) const fn gzip_xfl(self) -> u8 {
            [0, 4, 4, 4, 0, 0, 0, 2, 2, 2, 2, 2][self.as_level() as usize]
        }
    }
    #[cfg(feature = "zstd")]
    impl CompressionLevel {
        pub(super) const fn zstd_huff_min_literals(self) -> usize {
            [usize::MAX, usize::MAX, usize::MAX, usize::MAX, 256, 256, 256, 32, 32, 32, 32, 32][self.as_level() as usize]
        }
        pub(super) const fn zstd_use_adaptive_fse(self) -> bool {
            self.as_level() >= 7
        }
    }
    #[cfg(feature = "brotli")]
    impl CompressionLevel {
        pub(super) const fn brotli_use_static_dict(self) -> bool {
            self.as_level() >= 4
        }
        pub(super) const fn brotli_use_context_model(self) -> bool {
            self.as_level() >= 7
        }
    }
}
#[cfg(feature = "alloc")]
pub use deflate_level::CompressionLevel;
#[cfg(feature = "deflate")]
mod deflate_enc {
    use super::{
        adler32_update, bit_rev_u16, build_canonical_codes, build_huff_lengths, check_done, crc32_update, drain_vec_out, CodecError as CE, CodecProgress, CompressionLevel, HashChain, LsbBitWriter, Lz77ProbeParams,
        StreamCodec, ZlibDict, DEFLATE_TABLES,
    };
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use marbhttp_header_secure::bail_if;
    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    const MAX_MATCH: usize = 258;
    const MIN_MATCH: usize = 3;
    const SLIDE_TRIGGER: usize = 2 * WIN_SIZE;
    const WIN_BUF_LEN: usize = 2 * WIN_SIZE + MAX_MATCH;
    const HASH_BITS: usize = 14;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const HASH_MASK: usize = HASH_SIZE - 1;
    const TOK_CAP: usize = 16384;
    const MAX_STORED_BLOCK: usize = 65535;
    type DeflateHashChain = HashChain<HASH_BITS, WIN_SIZE, WIN_SIZE, MAX_MATCH, u16>;
    #[repr(C, align(64))]
    struct FixedLitLen {
        codes: [u16; 286],
        lens: [u8; 286],
    }
    static FIXED_LITLEN: FixedLitLen = {
        let mut codes = [0u16; 286];
        let mut lens = [0u8; 286];
        let mut sym = 0usize;
        while sym < 286 {
            let (raw, len) = if sym <= 143 {
                ((0x30 + sym) as u16, 8u8)
            } else if sym <= 255 {
                ((0x190 + (sym - 144)) as u16, 9u8)
            } else if sym <= 279 {
                ((sym - 256) as u16, 7u8)
            } else {
                ((0xC0 + (sym - 280)) as u16, 8u8)
            };
            codes[sym] = bit_rev_u16(raw, len);
            lens[sym] = len;
            sym += 1;
        }
        FixedLitLen { codes, lens }
    };
    static LEN_CODE_TABLE: super::Aligned64<[u8; 256]> = super::Aligned64({
        let mut t = [0u8; 256];
        let mut idx = 0usize;
        while idx < 29 {
            let base = DEFLATE_TABLES.len_base[idx] as usize;
            let end = if idx == 28 { 259 } else { DEFLATE_TABLES.len_base[idx + 1] as usize };
            let mut l = base;
            while l < end {
                t[l - MIN_MATCH] = idx as u8;
                l += 1;
            }
            idx += 1;
        }
        t
    });
    #[inline(always)]
    fn dist_code_index(dist: usize) -> usize {
        if dist <= 4 {
            return dist - 1;
        }
        let d = dist - 1;
        let msb = (usize::BITS - 1 - d.leading_zeros()) as usize;
        ((msb - 1) * 2 + ((d >> (msb - 1)) & 1)) + 2
    }
    #[inline(always)]
    fn put_bits<W: super::BitOut>(out: &mut W, bit_buf: &mut u64, bit_len: &mut u8, bits: u32, nbits: u8) {
        let mut bw = LsbBitWriter::from_parts(out, *bit_buf, *bit_len);
        bw.put_bits_fast(bits, nbits);
        (*bit_buf, *bit_len) = bw.into_parts();
    }
    fn rle_encode_lengths(lens: &[u8], out: &mut [(u8, u8); 320]) -> usize {
        let (mut n, mut i) = (0usize, 0usize);
        while i < lens.len() {
            let v = lens[i];
            let mut run = 1usize;
            while i + run < lens.len() && lens[i + run] == v {
                run += 1;
            }
            i += run;
            if v == 0 {
                while run >= 11 {
                    let take = run.min(138);
                    out[n] = (18, (take - 11) as u8);
                    n += 1;
                    run -= take;
                }
                if run >= 3 {
                    out[n] = (17, (run - 3) as u8);
                    n += 1;
                    run = 0;
                }
            } else {
                out[n] = (v, 0);
                n += 1;
                run -= 1;
                while run >= 3 {
                    let take = run.min(6);
                    out[n] = (16, (take - 3) as u8);
                    n += 1;
                    run -= take;
                }
            }
            while run > 0 {
                out[n] = (v, 0);
                n += 1;
                run -= 1;
            }
        }
        n
    }
    #[inline(always)]
    const fn cl_extra_bits(sym: u8) -> u8 {
        match sym {
            16 => 2,
            17 => 3,
            18 => 7,
            _ => 0,
        }
    }
    #[inline(always)]
    fn weighted_bits(freqs: &[u32], lens: &[u8]) -> u64 {
        let mut total = 0u64;
        for (&f, &l) in freqs.iter().zip(lens) {
            total += u64::from(f) * u64::from(l);
        }
        total
    }
    #[inline(always)]
    fn push_stored_payload<W: super::BitOut>(out: &mut W, raw: &[u8]) {
        let len16 = raw.len() as u16;
        out.push_slice(&len16.to_le_bytes());
        out.push_slice(&(!len16).to_le_bytes());
        out.push_slice(raw);
    }
    #[repr(C, align(64))]
    #[derive(Clone, Debug)]
    struct BlockFreqsBuf {
        lit: [u32; 286],
        dist: [u32; 30],
        extra_bits: u64,
        match_count: usize,
    }
    impl BlockFreqsBuf {
        const fn new() -> Self {
            Self { lit: [0; 286], dist: [0; 30], extra_bits: 0, match_count: 0 }
        }
        fn reset(&mut self) {
            self.lit.fill(0);
            self.dist.fill(0);
            self.extra_bits = 0;
            self.match_count = 0;
        }
        #[inline(always)]
        fn record_lit(&mut self, b: u8) {
            self.lit[usize::from(b)] += 1;
        }
        #[inline(always)]
        fn record_match(&mut self, len: usize, dist: usize) {
            let lidx = usize::from(LEN_CODE_TABLE[len - MIN_MATCH]);
            self.lit[257 + lidx] += 1;
            self.extra_bits += u64::from(DEFLATE_TABLES.len_extra[lidx]);
            let didx = dist_code_index(dist);
            self.dist[didx] += 1;
            self.extra_bits += u64::from(DEFLATE_TABLES.dist_extra[didx]);
            self.match_count += 1;
        }
    }
    #[inline(always)]
    fn flush_bit_buf<W: super::BitOut>(out: &mut W, bit_buf: &mut u64, bit_len: &mut u8) {
        let mut bw = LsbBitWriter::from_parts(out, *bit_buf, *bit_len);
        bw.align_zero();
        (*bit_buf, *bit_len) = bw.into_parts();
    }
    #[inline(always)]
    fn lz77_scan_block_core<const HASH4: bool, const DIRECT: bool, const LAZY: bool>(
        buf: &[u8], (mut pos, end, min_lookahead, raw_limit, win_base): (usize, usize, usize, usize, u32), hc: &mut DeflateHashChain, (tokens, mut tok_len): (&mut [u16], usize), freqs: &mut BlockFreqsBuf,
        params: Lz77ProbeParams, misses: &mut usize,
    ) -> (usize, usize) {
        let (head, prev) = hc.slices_mut(params.hash_mask + 1, if DIRECT { 0 } else { params.prev_mask + 1 });
        let tok_cap = tokens.len();
        while end - pos >= min_lookahead && tok_len + 2 <= tok_cap && pos < raw_limit {
            let avail = end - pos;
            let (mut best_len, mut best_dist) = DeflateHashChain::find_best_match_slices::<HASH4, DIRECT>(head, prev, buf, pos, avail, win_base, params);
            if best_len >= MIN_MATCH {
                let mut start_off = 1usize;
                if LAZY && best_len < params.nice_match && pos + 1 < raw_limit && end - (pos + 1) >= min_lookahead && tok_len + 3 <= tok_cap {
                    let (next_len, next_dist) = DeflateHashChain::find_best_match_slices::<HASH4, DIRECT>(head, prev, buf, pos + 1, end - (pos + 1), win_base, params);
                    if next_len > best_len {
                        let b = buf[pos];
                        tokens[tok_len] = u16::from(b);
                        tok_len += 1;
                        freqs.record_lit(b);
                        pos += 1;
                        (best_len, best_dist) = (next_len, next_dist);
                    } else {
                        start_off = 2;
                    }
                }
                *misses = 0;
                tokens[tok_len] = 256 + (best_len - MIN_MATCH) as u16;
                tokens[tok_len + 1] = (best_dist - 1) as u16;
                tok_len += 2;
                freqs.record_match(best_len, best_dist);
                DeflateHashChain::insert_range_slices::<HASH4, DIRECT>(head, prev, buf, (pos, best_len, start_off), end, win_base, params);
                pos += best_len;
            } else {
                *misses += 1;
                let max_step = avail.saturating_sub(min_lookahead - 1).min(raw_limit - pos).min(tok_cap - tok_len);
                let step = (1 + (*misses >> 5)).min(16).min(max_step).max(1);
                for &b in &buf[pos..pos + step] {
                    tokens[tok_len] = u16::from(b);
                    tok_len += 1;
                    freqs.record_lit(b);
                }
                pos += step;
            }
        }
        (pos, tok_len)
    }
    fn lz77_scan_block<const HASH4: bool, const DIRECT: bool>(
        buf: &[u8], bounds: (usize, usize, usize, usize, u32), hc: &mut DeflateHashChain, tok: (&mut [u16], usize), freqs: &mut BlockFreqsBuf, params: Lz77ProbeParams, misses: &mut usize,
    ) -> (usize, usize) {
        lz77_scan_block_core::<HASH4, DIRECT, false>(buf, bounds, hc, tok, freqs, params, misses)
    }
    #[cold]
    #[inline(never)]
    fn lz77_scan_block_lazy<const HASH4: bool>(
        buf: &[u8], bounds: (usize, usize, usize, usize, u32), hc: &mut DeflateHashChain, tok: (&mut [u16], usize), freqs: &mut BlockFreqsBuf, params: Lz77ProbeParams, misses: &mut usize,
    ) -> (usize, usize) {
        lz77_scan_block_core::<HASH4, false, true>(buf, bounds, hc, tok, freqs, params, misses)
    }
    /// Pure-Rust, zero-dependency streaming RFC 1951 raw DEFLATE encoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct DeflateEncoder {
        level: CompressionLevel,
        window_bits: u8,
        win: Vec<u8>,
        hc: DeflateHashChain,
        tokens: Vec<u16>,
        freqs: Option<Box<BlockFreqsBuf>>,
        win_base: u32,
        pos: usize,
        end: usize,
        block_raw_start: usize,
        tok_len: usize,
        misses: usize,
        out_buf: Vec<u8>,
        out_pos: usize,
        bit_buf: u64,
        bit_len: u8,
        finished_encoding: bool,
        sync_flushing: bool,
        done: bool,
        hash_dirty: bool,
        freqs_dirty: bool,
    }
    marbhttp_header_secure::impl_default!(DeflateEncoder => Self::new());
    impl DeflateEncoder {
        /// Creates a new streaming raw DEFLATE encoder using [`CompressionLevel::Default`].
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }
        /// Creates a new streaming raw DEFLATE encoder with the given [`CompressionLevel`].
        pub fn with_level(level: CompressionLevel) -> Self {
            Self::with_level_and_window_bits(level, 15)
        }
        /// Creates a new streaming raw DEFLATE encoder with the given [`CompressionLevel`] and LZ77 window bits (`8..=15`, clamped).
        pub fn with_level_and_window_bits(level: CompressionLevel, window_bits: u8) -> Self {
            Self {
                level,
                window_bits: window_bits.clamp(8, 15),
                win: Vec::new(),
                hc: DeflateHashChain::new(),
                tokens: Vec::new(),
                freqs: None,
                win_base: 1,
                pos: 0,
                end: 0,
                block_raw_start: 0,
                tok_len: 0,
                misses: 0,
                out_buf: Vec::new(),
                out_pos: 0,
                bit_buf: 0,
                bit_len: 0,
                finished_encoding: false,
                sync_flushing: false,
                done: false,
                hash_dirty: false,
                freqs_dirty: false,
            }
        }
        /// Returns the configured [`CompressionLevel`].
        pub const fn level(&self) -> CompressionLevel {
            self.level
        }
        /// Returns the configured LZ77 sliding-window bits (`8..=15`).
        #[inline(always)]
        pub const fn window_bits(&self) -> u8 {
            self.window_bits
        }
        #[inline(always)]
        const fn max_dist(&self) -> u32 {
            1u32 << self.window_bits
        }
        fn seed_window_history(&mut self, history_len: usize) {
            let params = Lz77ProbeParams {
                hash_shift: 32 - HASH_BITS as u32,
                hash_mask: HASH_MASK,
                prev_mask: WIN_MASK,
                max_dist: self.max_dist(),
                max_chain: self.level.max_chain(),
                nice_match: self.level.nice_match(),
                max_insert: history_len,
            };
            let is_fast = self.level.max_chain() <= 1;
            let (head, prev) = self.hc.slices_mut(HASH_SIZE, if is_fast { 0 } else { WIN_SIZE });
            if self.level.as_level() >= 6 {
                DeflateHashChain::insert_range_slices::<false, false>(head, prev, &self.win, (0, history_len, 0), history_len, self.win_base, params);
            } else if is_fast {
                DeflateHashChain::insert_range_slices::<true, true>(head, prev, &self.win, (0, history_len, 0), history_len, self.win_base, params);
            } else {
                DeflateHashChain::insert_range_slices::<true, false>(head, prev, &self.win, (0, history_len, 0), history_len, self.win_base, params);
            }
        }
        /// Seeds the LZ77 history window and hash chain with the trailing `<= 2^window_bits` bytes of `dict` without emitting bytes.
        pub(super) fn seed_dictionary(&mut self, dict: &[u8]) {
            if self.level.is_none() || dict.is_empty() {
                return;
            }
            let seed = &dict[dict.len().saturating_sub(self.max_dist() as usize)..];
            self.ensure_lz77_tables(4096);
            self.win[..seed.len()].copy_from_slice(seed);
            self.seed_window_history(seed.len());
            (self.pos, self.end, self.block_raw_start) = (seed.len(), seed.len(), seed.len());
        }
        fn materialize_buffered_to_lz77(&mut self, est_out: usize) {
            if self.win.len() < WIN_BUF_LEN {
                let buffered_len = self.win.len();
                let history_len = self.pos;
                self.ensure_lz77_tables(est_out);
                if history_len > 0 {
                    self.seed_window_history(history_len);
                }
                self.end = buffered_len;
            }
        }
        #[inline(always)]
        pub(super) fn can_buffer_without_output(&self, input_len: usize) -> bool {
            !self.done
                && !self.finished_encoding
                && self.out_pos == self.out_buf.len()
                && !self.level.is_none()
                && self.level.as_level() < 6
                && self.end == 0
                && self.pos == 0
                && self.win.len() < WIN_BUF_LEN
                && self.win.len().saturating_add(input_len) <= 65_535
        }
        pub(super) fn sync_flush_to_sink<S: marbhttp_header_secure::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), marbhttp_header_secure::websocket::WsFrameError> {
            let p = self.flush_impl(&mut [], false).map_err(|_| marbhttp_header_secure::websocket::WsFrameError::CompressionFailed)?;
            let _ = p;
            if self.out_pos < self.out_buf.len() {
                out.try_extend_from_slice(&self.out_buf[self.out_pos..])?;
                self.out_buf.clear();
                self.out_pos = 0;
            }
            self.done |= self.finished_encoding;
            self.sync_flushing = false;
            Ok(())
        }
        fn flush_impl(&mut self, output: &mut [u8], reset_history: bool) -> Result<CodecProgress, CE> {
            if self.done {
                return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
            }
            let mut produced = 0usize;
            if !self.finished_encoding && !self.sync_flushing {
                let lazy_uninit = self.end == 0 && self.pos == 0 && self.win.len() < WIN_BUF_LEN;
                if lazy_uninit && !self.level.is_none() && self.level.as_level() < 6 {
                    if self.win.is_empty() {
                        self.emit_sync_marker();
                    } else if self.win.len() < MIN_MATCH {
                        self.emit_tiny_fixed_bits(&[], false);
                        self.emit_sync_marker();
                        if reset_history {
                            self.win.clear();
                        } else {
                            let h = self.win.len();
                            (self.pos, self.end, self.block_raw_start) = (h, h, h);
                        }
                    } else {
                        let mut buf = core::mem::take(&mut self.win);
                        produced = self.encode_oneshot_mode::<false>(&buf, output);
                        if reset_history {
                            buf.clear();
                        } else {
                            let max_d = self.max_dist() as usize;
                            if buf.len() > max_d {
                                buf.drain(..buf.len() - max_d);
                            }
                            let h = buf.len();
                            (self.pos, self.end, self.block_raw_start) = (h, h, h);
                        }
                        self.win = buf;
                    }
                } else {
                    if !self.win.is_empty() {
                        if self.level.is_none() {
                            self.emit_stored_block(false);
                        } else {
                            self.materialize_buffered_to_lz77(output.len().max(4096));
                            if self.pos < self.end {
                                self.encode_lz77(false, true, usize::MAX);
                            }
                            if self.tok_len > 0 {
                                self.flush_block(false);
                            }
                        }
                    }
                    self.emit_sync_marker();
                    if reset_history {
                        self.advance_win_base();
                        (self.pos, self.end, self.block_raw_start, self.misses) = (0, 0, 0, 0);
                    }
                }
                self.sync_flushing = true;
            }
            if produced < output.len() {
                produced += self.drain_out(&mut output[produced..]);
            }
            let drained = self.out_pos == self.out_buf.len();
            if drained {
                self.done |= self.finished_encoding;
                self.sync_flushing = false;
            }
            Ok(CodecProgress { consumed: 0, produced, finished: drained })
        }
        /// Flushes all pending bytes to a byte boundary (`Z_FULL_FLUSH`) and resets the LZ77 history window so subsequent compressed blocks do not reference data emitted before this flush point.
        pub fn full_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            self.flush_impl(output, true)
        }
        fn advance_win_base(&mut self) {
            if !self.hc.is_empty() && self.end > 0 {
                let advance = (self.end as u32).saturating_add(1);
                if let Some(next) = self.win_base.checked_add(advance)
                    && next < u32::MAX - 16
                {
                    self.win_base = next;
                } else {
                    (self.win_base, self.hash_dirty) = (1, true);
                }
            }
        }
        #[inline(always)]
        fn reset_hash_fields(hc: &mut DeflateHashChain, win_base: &mut u32, hash_dirty: &mut bool, advance: u32) {
            if *hash_dirty || *win_base == 0 || win_base.checked_add(advance).is_none_or(|n| n == u32::MAX) {
                hc.reset();
                *win_base = 1;
                *hash_dirty = false;
            }
        }
        fn ensure_lz77_tables(&mut self, est_out: usize) {
            let init = self.win.len() < WIN_BUF_LEN;
            if init {
                self.win.resize(WIN_BUF_LEN, 0);
                let _ = super::ensure_boxed(&mut self.freqs, BlockFreqsBuf::new);
                self.out_buf.reserve(est_out.clamp(256, 8192));
            }
            if self.tokens.len() < TOK_CAP {
                self.tokens.resize(TOK_CAP, 0);
            }
            self.hc.ensure_sized(HASH_SIZE, if self.level.max_chain() > 1 { WIN_SIZE } else { 0 });
            Self::reset_hash_fields(&mut self.hc, &mut self.win_base, &mut self.hash_dirty, WIN_BUF_LEN as u32 + 16);
            if self.freqs_dirty
                && let Some(f) = self.freqs.as_deref_mut()
            {
                f.reset();
                self.freqs_dirty = false;
            }
        }
        #[inline(always)]
        fn flush_bits(&mut self) {
            flush_bit_buf(&mut self.out_buf, &mut self.bit_buf, &mut self.bit_len);
        }
        #[inline(always)]
        fn finish_drain(&mut self, output: &mut [u8], mut out_pos: usize, consumed: usize) -> CodecProgress {
            out_pos += self.drain_out(&mut output[out_pos..]);
            if self.finished_encoding && self.out_buf.is_empty() {
                self.done = true;
            }
            CodecProgress { consumed, produced: out_pos, finished: self.done }
        }
        fn drain_out(&mut self, output: &mut [u8]) -> usize {
            let mut n = 0usize;
            drain_vec_out(&mut self.out_buf, &mut self.out_pos, output, &mut n);
            n
        }
        fn emit_stored_block(&mut self, is_final: bool) {
            self.out_buf.reserve(5 + self.win.len());
            self.out_buf.push(u8::from(is_final));
            push_stored_payload(&mut self.out_buf, &self.win);
            self.win.clear();
        }
        fn emit_sync_marker(&mut self) {
            put_bits(&mut self.out_buf, &mut self.bit_buf, &mut self.bit_len, 0, 3);
            self.flush_bits();
            self.out_buf.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        }
        fn slide_window(&mut self) {
            self.win.copy_within(WIN_SIZE..self.end, 0);
            self.pos -= WIN_SIZE;
            self.end -= WIN_SIZE;
            self.block_raw_start = self.block_raw_start.saturating_sub(WIN_SIZE);
            self.hc.advance_base(&mut self.win_base, WIN_SIZE as u32, WIN_BUF_LEN as u32 + 16);
        }
        fn emit_tokens<const IS_DYN: bool, W: super::BitOut>(bw: &mut LsbBitWriter<'_, W>, tokens: &[u16], (lit_codes, lit_lens): (&[u16; 286], &[u8; 286]), (dist_codes, dist_lens): (&[u16; 30], &[u8; 30])) {
            let mut i = 0usize;
            while i < tokens.len() {
                let t = tokens[i];
                if t < 256 {
                    let s = usize::from(t);
                    bw.put_bits_fast(u32::from(lit_codes[s]), lit_lens[s]);
                    i += 1;
                } else {
                    let len_adj = usize::from(t - 256);
                    let len = len_adj + MIN_MATCH;
                    let dist = usize::from(tokens[i + 1]) + 1;
                    i += 2;
                    let lidx = usize::from(LEN_CODE_TABLE[len_adj]);
                    let lsym = 257 + lidx;
                    let llen = lit_lens[lsym];
                    let lextra = DEFLATE_TABLES.len_extra[lidx];
                    let lbits = u32::from(lit_codes[lsym]) | (((len - usize::from(DEFLATE_TABLES.len_base[lidx])) as u32) << llen);
                    bw.put_bits_fast(lbits, llen + lextra);
                    let didx = dist_code_index(dist);
                    let (dcode, dlen) = if IS_DYN { (u32::from(dist_codes[didx]), dist_lens[didx]) } else { (u32::from((didx as u8).reverse_bits() >> 3), 5) };
                    let dextra = DEFLATE_TABLES.dist_extra[didx];
                    let dbits = dcode | (((dist - usize::from(DEFLATE_TABLES.dist_base[didx])) as u32) << dlen);
                    bw.put_bits_fast(dbits, dlen + dextra);
                }
            }
            bw.put_bits_fast(u32::from(lit_codes[256]), lit_lens[256]);
        }
        #[inline(never)]
        fn prepare_dynamic_block(
            freqs: &BlockFreqsBuf, min_other_bits: u64, (lit_lens, dist_lens, cl_lens): (&mut [u8; 286], &mut [u8; 30], &mut [u8; 19]),
            (lit_codes, dist_codes, cl_codes): (&mut [u16; 286], &mut [u16; 30], &mut [u16; 19]), rle: &mut [(u8, u8); 320],
        ) -> Option<(usize, usize, usize, usize, u64)> {
            let (lit_freq, dist_freq) = (&freqs.lit, &freqs.dist);
            let mut lens = [0u8; 316];
            build_huff_lengths::<286>(lit_freq, 15, &mut lens[..286]);
            if lens[256] == 1 && lit_freq.iter().filter(|&&f| f > 0).count() == 1 {
                lens[0] = 1;
            }
            let mut hlit = 286usize;
            while hlit > 257 && lens[hlit - 1] == 0 {
                hlit -= 1;
            }
            if freqs.match_count > 0 {
                let (mut active, mut syms) = (0usize, [0usize; 2]);
                for (sym, &f) in dist_freq.iter().enumerate() {
                    if f > 0 {
                        if active < 2 {
                            syms[active] = sym;
                        }
                        active += 1;
                        if active >= 3 {
                            break;
                        }
                    }
                }
                if active >= 3 {
                    build_huff_lengths::<30>(dist_freq, 15, dist_lens);
                } else {
                    for &s in &syms[..active] {
                        dist_lens[s] = 1;
                    }
                }
            }
            let mut hdist = 30usize;
            while hdist > 1 && dist_lens[hdist - 1] == 0 {
                hdist -= 1;
            }
            lens[hlit..hlit + hdist].copy_from_slice(&dist_lens[..hdist]);
            let rle_len = rle_encode_lengths(&lens[..hlit + hdist], rle);
            let mut cl_freq = [0u32; 19];
            for &(sym, _) in &rle[..rle_len] {
                cl_freq[usize::from(sym)] += 1;
            }
            build_huff_lengths::<19>(&cl_freq, 7, cl_lens);
            if cl_freq.iter().filter(|&&f| f > 0).count() == 1 {
                let only = cl_freq.iter().position(|&f| f > 0).unwrap_or(0);
                let other = if only == 0 { 1 } else { 0 };
                cl_lens[only] = 1;
                cl_lens[other] = 1;
            }
            let mut hclen = 19usize;
            while hclen > 4 && cl_lens[usize::from(DEFLATE_TABLES.cl_order[hclen - 1])] == 0 {
                hclen -= 1;
            }
            let mut dyn_bits = 3u64 + 14 + (hclen as u64) * 3 + freqs.extra_bits + weighted_bits(&lit_freq[..hlit], &lens[..hlit]) + weighted_bits(&dist_freq[..hdist], &dist_lens[..hdist]);
            for &(sym, _) in &rle[..rle_len] {
                dyn_bits += u64::from(cl_lens[usize::from(sym)]) + u64::from(cl_extra_bits(sym));
            }
            if dyn_bits >= min_other_bits {
                return None;
            }
            lit_lens.copy_from_slice(&lens[..286]);
            build_canonical_codes(&lit_lens[..hlit], &mut lit_codes[..hlit]);
            build_canonical_codes(&dist_lens[..hdist], &mut dist_codes[..hdist]);
            build_canonical_codes(cl_lens, cl_codes);
            Some((hlit, hdist, hclen, rle_len, dyn_bits))
        }
        #[inline(never)]
        fn try_write_dynamic_block(out_buf: &mut super::DeflateBitSink<'_, '_>, bit_buf: &mut u64, bit_len: &mut u8, tokens: &[u16], freqs: &BlockFreqsBuf, min_other_bits: u64, is_final: bool) -> bool {
            let (mut lit_lens, mut dist_lens, mut cl_lens) = ([0u8; 286], [0u8; 30], [0u8; 19]);
            let (mut lit_codes, mut dist_codes, mut cl_codes) = ([0u16; 286], [0u16; 30], [0u16; 19]);
            let mut rle = [(0u8, 0u8); 320];
            let Some((hlit, hdist, hclen, rle_len, dyn_bits)) =
                Self::prepare_dynamic_block(freqs, min_other_bits, (&mut lit_lens, &mut dist_lens, &mut cl_lens), (&mut lit_codes, &mut dist_codes, &mut cl_codes), &mut rle)
            else {
                return false;
            };
            super::BitOut::reserve_extra(out_buf, (dyn_bits as usize / 8) + 16);
            let mut bw = LsbBitWriter::from_parts(out_buf, *bit_buf, *bit_len);
            bw.put_bits_fast(u32::from(is_final) | 0b100, 3);
            bw.put_bits_fast((hlit - 257) as u32, 5);
            bw.put_bits_fast((hdist - 1) as u32, 5);
            bw.put_bits_fast((hclen - 4) as u32, 4);
            for &ord in &DEFLATE_TABLES.cl_order[..hclen] {
                bw.put_bits_fast(u32::from(cl_lens[usize::from(ord)]), 3);
            }
            for &(sym, extra) in &rle[..rle_len] {
                let s = usize::from(sym);
                bw.put_bits_fast(u32::from(cl_codes[s]), cl_lens[s]);
                let eb = cl_extra_bits(sym);
                if eb > 0 {
                    bw.put_bits_fast(u32::from(extra), eb);
                }
            }
            Self::emit_tokens::<true, _>(&mut bw, tokens, (&lit_codes, &lit_lens), (&dist_codes, &dist_lens));
            (*bit_buf, *bit_len) = bw.into_parts();
            true
        }
        fn emit_stored_block_to<W: super::BitOut>(out_buf: &mut W, bit_buf: &mut u64, bit_len: &mut u8, raw: &[u8], is_final: bool) {
            put_bits(out_buf, bit_buf, bit_len, u32::from(is_final), 3);
            flush_bit_buf(out_buf, bit_buf, bit_len);
            push_stored_payload(out_buf, raw);
        }
        fn write_block(out_buf: &mut super::DeflateBitSink<'_, '_>, bit_buf: &mut u64, bit_len: &mut u8, tokens: &[u16], raw: &[u8], freqs: &BlockFreqsBuf, is_final: bool) {
            let (lit_freq, extra_bits, match_count) = (&freqs.lit, freqs.extra_bits, freqs.match_count);
            let raw_len = raw.len();
            let fixed_bits = 3u64 + extra_bits + weighted_bits(lit_freq, &FIXED_LITLEN.lens) + (match_count as u64) * 5;
            let stored_bits = if raw_len <= MAX_STORED_BLOCK {
                let pad = (8 - ((usize::from(*bit_len) + 3) & 7)) & 7;
                3u64 + pad as u64 + 32 + (raw_len as u64) * 8
            } else {
                u64::MAX
            };
            let skip_dyn = (128..=MAX_STORED_BLOCK).contains(&raw_len)
                && ((match_count == 0 && lit_freq[..256].iter().filter(|&&f| f > 0).count() >= 220) || (match_count * 32 < raw_len && fixed_bits > stored_bits + (stored_bits >> 3)));
            if tokens.len() >= 192 && !skip_dyn && Self::try_write_dynamic_block(out_buf, bit_buf, bit_len, tokens, freqs, stored_bits.min(fixed_bits), is_final) {
                return;
            }
            let best_bits = stored_bits.min(fixed_bits);
            super::BitOut::reserve_extra(out_buf, (best_bits as usize / 8) + 16);
            if stored_bits <= fixed_bits {
                Self::emit_stored_block_to(out_buf, bit_buf, bit_len, raw, is_final);
            } else {
                let mut bw = LsbBitWriter::from_parts(out_buf, *bit_buf, *bit_len);
                bw.put_bits_fast(u32::from(is_final) | 0b010, 3);
                Self::emit_tokens::<false, _>(&mut bw, tokens, (&FIXED_LITLEN.codes, &FIXED_LITLEN.lens), (&[0u16; 30], &[5u8; 30]));
                (*bit_buf, *bit_len) = bw.into_parts();
            }
        }
        fn flush_block(&mut self, is_final: bool) {
            let freqs = super::ensure_boxed(&mut self.freqs, BlockFreqsBuf::new);
            freqs.lit[256] = 1;
            let tokens = &self.tokens[..self.tok_len];
            let raw = &self.win[self.block_raw_start..self.pos];
            let mut sink = super::DeflateBitSink::Vec(&mut self.out_buf);
            Self::write_block(&mut sink, &mut self.bit_buf, &mut self.bit_len, tokens, raw, freqs, is_final);
            freqs.reset();
            self.freqs_dirty = false;
            (self.tok_len, self.block_raw_start) = (0, self.pos);
            if is_final {
                self.flush_bits();
                self.finished_encoding = true;
            }
        }
        fn encode_oneshot(&mut self, input: &[u8], dst: &mut [u8]) -> usize {
            self.encode_oneshot_mode::<true>(input, dst)
        }
        fn encode_oneshot_mode<const FINAL: bool>(&mut self, input: &[u8], dst: &mut [u8]) -> usize {
            let end = input.len();
            let hash_bits: u32 = match end {
                ..=512 => 8,
                513..=4096 => 10,
                4097..=16384 => 12,
                16385..=65536 => 14,
                _ => HASH_BITS as u32,
            };
            let hash_size = 1usize << hash_bits;
            let is_fast = self.level.max_chain() <= 1;
            let use_hash4 = is_fast || end > 8192;
            let prev_len = if is_fast { 0 } else { end.min(WIN_SIZE).next_power_of_two() };
            let params = Lz77ProbeParams {
                hash_shift: 32 - hash_bits,
                hash_mask: hash_size - 1,
                prev_mask: prev_len.saturating_sub(1),
                max_dist: self.max_dist(),
                max_chain: self.level.max_chain(),
                nice_match: self.level.nice_match(),
                max_insert: self.level.max_insert(),
            };
            let tok_cap = end.min(TOK_CAP) + 2;
            self.hc.ensure_sized(hash_size, prev_len);
            let advance = (end as u32).saturating_add(1);
            Self::reset_hash_fields(&mut self.hc, &mut self.win_base, &mut self.hash_dirty, advance);
            let scan_base = self.win_base;
            self.win_base = scan_base + advance;
            if self.tokens.len() < tok_cap {
                self.tokens.resize(tok_cap, 0);
            }
            let (mut pos, mut misses) = (0usize, 0usize);
            let mut sink = super::SliceOrVecOut::new(dst, &mut self.out_buf);
            while pos < end {
                let block_start = pos;
                let raw_limit = (block_start + MAX_STORED_BLOCK).min(end);
                let tokens = &mut self.tokens[..tok_cap];
                let mut stack_freqs = if self.freqs.is_none() { Some(BlockFreqsBuf::new()) } else { None };
                let freqs: &mut BlockFreqsBuf = if let Some(ref mut sf) = stack_freqs {
                    sf
                } else {
                    let f = super::ensure_boxed(&mut self.freqs, BlockFreqsBuf::new);
                    if self.freqs_dirty {
                        f.reset();
                    }
                    self.freqs_dirty = true;
                    f
                };
                let tok_len;
                (pos, tok_len) = Self::lz77_scan_dispatch((is_fast, use_hash4), input, (pos, end, 1, raw_limit, scan_base), &mut self.hc, (tokens, 0), freqs, (params, &mut misses));
                let at_end = pos == end;
                let is_final = FINAL && at_end;
                if is_fast && freqs.match_count == 0 && (pos - block_start) >= 128 && (pos - block_start) <= MAX_STORED_BLOCK {
                    Self::emit_stored_block_to(&mut sink, &mut self.bit_buf, &mut self.bit_len, &input[block_start..pos], is_final);
                } else {
                    freqs.lit[256] = 1;
                    let mut dyn_sink = super::DeflateBitSink::SliceOrVec(&mut sink);
                    Self::write_block(&mut dyn_sink, &mut self.bit_buf, &mut self.bit_len, &tokens[..tok_len], &input[block_start..pos], freqs, is_final);
                }
                if at_end {
                    if FINAL {
                        flush_bit_buf(&mut sink, &mut self.bit_buf, &mut self.bit_len);
                        self.finished_encoding = true;
                    } else {
                        put_bits(&mut sink, &mut self.bit_buf, &mut self.bit_len, 0, 3);
                        flush_bit_buf(&mut sink, &mut self.bit_buf, &mut self.bit_len);
                        super::BitOut::push_slice(&mut sink, &[0x00, 0x00, 0xFF, 0xFF]);
                    }
                }
            }
            sink.pos
        }
        fn maybe_slide(&mut self) {
            if self.pos >= SLIDE_TRIGGER {
                if self.tok_len > 0 {
                    self.flush_block(false);
                }
                self.slide_window();
            }
        }
        #[inline(always)]
        fn lz77_scan_dispatch(
            mode: (bool, bool), win: &[u8], bounds: (usize, usize, usize, usize, u32), hc: &mut DeflateHashChain, tok: (&mut [u16], usize), freqs: &mut BlockFreqsBuf, state: (Lz77ProbeParams, &mut usize),
        ) -> (usize, usize) {
            let ((is_fast, use_hash4), (params, misses)) = (mode, state);
            if is_fast {
                lz77_scan_block::<true, true>(win, bounds, hc, tok, freqs, params, misses)
            } else if use_hash4 {
                lz77_scan_block::<true, false>(win, bounds, hc, tok, freqs, params, misses)
            } else {
                lz77_scan_block::<false, false>(win, bounds, hc, tok, freqs, params, misses)
            }
        }
        fn encode_lz77(&mut self, is_eof: bool, force_flush: bool, out_limit: usize) {
            let params = Lz77ProbeParams {
                hash_shift: 32 - HASH_BITS as u32,
                hash_mask: HASH_MASK,
                prev_mask: WIN_MASK,
                max_dist: self.max_dist(),
                max_chain: self.level.max_chain(),
                nice_match: self.level.nice_match(),
                max_insert: self.level.max_insert(),
            };
            let min_lookahead = if is_eof || force_flush { 1 } else { MAX_MATCH };
            while self.end - self.pos >= min_lookahead && self.out_buf.len() < out_limit {
                self.maybe_slide();
                if self.tok_len + 2 > TOK_CAP || self.pos - self.block_raw_start >= MAX_STORED_BLOCK - MAX_MATCH {
                    self.flush_block(false);
                    if self.out_buf.len() >= out_limit {
                        break;
                    }
                }
                let freqs = super::ensure_boxed(&mut self.freqs, BlockFreqsBuf::new);
                let is_fast = self.level.max_chain() <= 1;
                let tokens = &mut self.tokens[..TOK_CAP];
                let raw_limit = (self.block_raw_start + MAX_STORED_BLOCK - MAX_MATCH).min(SLIDE_TRIGGER);
                (self.pos, self.tok_len) = if self.level.as_level() >= 6 {
                    lz77_scan_block_lazy::<false>(&self.win, (self.pos, self.end, min_lookahead, raw_limit, self.win_base), &mut self.hc, (tokens, self.tok_len), freqs, params, &mut self.misses)
                } else {
                    Self::lz77_scan_dispatch((is_fast, true), &self.win, (self.pos, self.end, min_lookahead, raw_limit, self.win_base), &mut self.hc, (tokens, self.tok_len), freqs, (params, &mut self.misses))
                };
                if self.tok_len > 0 {
                    let final_now = is_eof && self.pos == self.end;
                    if final_now || self.tok_len + 2 > TOK_CAP || self.pos - self.block_raw_start >= MAX_STORED_BLOCK - MAX_MATCH || self.pos >= SLIDE_TRIGGER {
                        self.flush_block(final_now);
                    }
                }
            }
            if is_eof && self.pos == self.end && !self.finished_encoding {
                self.flush_block(true);
            }
        }
        #[cold]
        #[inline(never)]
        fn process_stored_only(&mut self, input: &[u8], output: &mut [u8], mut out_pos: usize, is_eof: bool) -> CodecProgress {
            let mut in_pos = 0usize;
            while in_pos < input.len() {
                let take = (MAX_STORED_BLOCK - self.win.len()).min(input.len() - in_pos);
                self.win.extend_from_slice(&input[in_pos..in_pos + take]);
                in_pos += take;
                if self.win.len() == MAX_STORED_BLOCK {
                    let final_now = is_eof && in_pos == input.len();
                    self.emit_stored_block(final_now);
                    self.finished_encoding |= final_now;
                    out_pos += self.drain_out(&mut output[out_pos..]);
                    if self.out_pos < self.out_buf.len() {
                        return CodecProgress { consumed: in_pos, produced: out_pos, finished: false };
                    }
                }
            }
            if is_eof && !self.finished_encoding {
                self.emit_stored_block(true);
                self.finished_encoding = true;
            }
            self.finish_drain(output, out_pos, in_pos)
        }
        fn emit_tiny_fixed_bits(&mut self, tail: &[u8], is_final: bool) {
            put_bits(&mut self.out_buf, &mut self.bit_buf, &mut self.bit_len, 0b010 | u32::from(is_final), 3);
            for &b in self.win.iter().chain(tail.iter()) {
                let s = usize::from(b);
                put_bits(&mut self.out_buf, &mut self.bit_buf, &mut self.bit_len, u32::from(FIXED_LITLEN.codes[s]), FIXED_LITLEN.lens[s]);
            }
            put_bits(&mut self.out_buf, &mut self.bit_buf, &mut self.bit_len, u32::from(FIXED_LITLEN.codes[256]), FIXED_LITLEN.lens[256]);
        }
        fn emit_tiny_fixed_block(&mut self, tail: &[u8], output: &mut [u8], out_pos: usize, consumed: usize) -> CodecProgress {
            self.emit_tiny_fixed_bits(tail, true);
            self.flush_bits();
            self.win.clear();
            self.finished_encoding = true;
            self.finish_drain(output, out_pos, consumed)
        }
    }
    impl StreamCodec for DeflateEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if self.done {
                return check_done(input);
            }
            let mut out_pos = self.drain_out(output);
            if self.out_pos < self.out_buf.len() {
                return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: false });
            }
            self.sync_flushing = false;
            if self.finished_encoding {
                self.done = true;
                return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: true });
            }
            let mut in_pos = 0usize;
            if self.level.is_none() {
                return Ok(self.process_stored_only(input, output, out_pos, is_eof));
            }
            let lazy_uninit = self.end == 0 && self.pos == 0 && self.win.len() < WIN_BUF_LEN;
            if lazy_uninit && self.level.as_level() < 6 {
                const DEFLATE_LAZY_BUF_MAX: usize = 65_535;
                let total = self.win.len().saturating_add(input.len());
                if !is_eof && total <= DEFLATE_LAZY_BUF_MAX {
                    self.win.extend_from_slice(input);
                    return Ok(CodecProgress { consumed: input.len(), produced: out_pos, finished: false });
                }
                if is_eof && total < MIN_MATCH {
                    return Ok(self.emit_tiny_fixed_block(input, output, out_pos, input.len()));
                }
                if is_eof && total <= (u32::MAX as usize) - 1024 && (total <= 65_536 || output.len() >= total / 2) {
                    let written = if self.win.is_empty() {
                        self.encode_oneshot(input, &mut output[out_pos..])
                    } else {
                        if !input.is_empty() {
                            self.win.extend_from_slice(input);
                        }
                        let mut buf = core::mem::take(&mut self.win);
                        let w = self.encode_oneshot(&buf, &mut output[out_pos..]);
                        buf.clear();
                        self.win = buf;
                        w
                    };
                    out_pos += written;
                    let finished = self.finished_encoding && self.out_pos == self.out_buf.len();
                    if finished {
                        self.done = true;
                    }
                    return Ok(CodecProgress { consumed: input.len(), produced: out_pos, finished });
                }
            } else if self.end == 0 && self.pos == 0 && is_eof && input.len() < MIN_MATCH {
                self.win.clear();
                return Ok(self.emit_tiny_fixed_block(input, output, out_pos, input.len()));
            }
            self.materialize_buffered_to_lz77(output.len().max(input.len() / 2 + 1024));
            let out_limit = output.len().max(4096);
            loop {
                self.maybe_slide();
                let space = self.win.len() - self.end;
                let take = space.min(input.len() - in_pos);
                if take > 0 {
                    self.win[self.end..self.end + take].copy_from_slice(&input[in_pos..in_pos + take]);
                    self.end += take;
                    in_pos += take;
                }
                let at_eof = is_eof && in_pos == input.len();
                self.encode_lz77(at_eof, false, out_limit);
                out_pos += self.drain_out(&mut output[out_pos..]);
                if self.out_pos < self.out_buf.len() || out_pos == output.len() || self.finished_encoding || in_pos == input.len() {
                    break;
                }
            }
            Ok(self.finish_drain(output, out_pos, in_pos))
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            self.flush_impl(output, false)
        }
        fn is_finished(&self) -> bool {
            self.done
        }
        fn reset(&mut self) {
            if self.level.is_none() || self.win.len() < WIN_BUF_LEN {
                self.win.clear();
                if self.hc.is_empty() {
                    self.win_base = 1;
                }
            } else {
                self.advance_win_base();
            }
            if self.tok_len > 0 {
                self.freqs_dirty = true;
            }
            self.out_buf.clear();
            self.misses = 0;
            (self.pos, self.end, self.block_raw_start, self.tok_len, self.out_pos, self.bit_buf, self.bit_len, self.finished_encoding, self.sync_flushing, self.done) = (0, 0, 0, 0, 0, 0, 0, false, false, false);
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WrapperEncState {
        Header,
        Body,
        Trailer,
        Done,
    }
    #[inline(always)]
    fn emit_fixed(bytes: &[u8], pos: &mut u8, output: &mut [u8], out_pos: &mut usize) -> bool {
        let p = usize::from(*pos);
        let rem = bytes.len() - p;
        let take = rem.min(output.len() - *out_pos);
        output[*out_pos..*out_pos + take].copy_from_slice(&bytes[p..p + take]);
        *out_pos += take;
        *pos += take as u8;
        usize::from(*pos) == bytes.len()
    }
    trait WrapperTrailer {
        fn on_consumed(&mut self, chunk: &[u8]);
        fn finish(&self) -> ([u8; 8], usize);
    }
    #[derive(Clone, Debug)]
    struct WrapperEncCore {
        state: WrapperEncState,
        deflate: DeflateEncoder,
        buf_pos: u8,
    }
    impl WrapperEncCore {
        fn with_level(level: CompressionLevel) -> Self {
            Self { state: WrapperEncState::Header, deflate: DeflateEncoder::with_level(level), buf_pos: 0 }
        }
        const fn is_finished(&self) -> bool {
            matches!(self.state, WrapperEncState::Done)
        }
        fn reset(&mut self) {
            self.state = WrapperEncState::Header;
            self.deflate.reset();
            self.buf_pos = 0;
        }
        fn process<T: WrapperTrailer>(&mut self, hdr: &[u8], input: &[u8], output: &mut [u8], is_eof: bool, trl_state: &mut T) -> Result<CodecProgress, CE> {
            if self.state == WrapperEncState::Done {
                return check_done(input);
            }
            let (mut in_pos, mut out_pos) = (0usize, 0usize);
            loop {
                match self.state {
                    WrapperEncState::Header => {
                        if !emit_fixed(hdr, &mut self.buf_pos, output, &mut out_pos) {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                        self.buf_pos = 0;
                        self.state = WrapperEncState::Body;
                    }
                    WrapperEncState::Body => {
                        let p = self.deflate.process(&input[in_pos..], &mut output[out_pos..], is_eof)?;
                        if p.consumed > 0 {
                            trl_state.on_consumed(&input[in_pos..in_pos + p.consumed]);
                            in_pos += p.consumed;
                        }
                        out_pos += p.produced;
                        if p.finished {
                            self.buf_pos = 0;
                            self.state = WrapperEncState::Trailer;
                        } else {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                    }
                    WrapperEncState::Trailer => {
                        let (trl, trl_len) = trl_state.finish();
                        if !emit_fixed(&trl[..trl_len], &mut self.buf_pos, output, &mut out_pos) {
                            return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                        }
                        self.state = WrapperEncState::Done;
                        return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                    }
                    WrapperEncState::Done => return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true }),
                }
            }
        }
        fn flush_with(&mut self, hdr: &[u8], output: &mut [u8], full: bool) -> Result<CodecProgress, CE> {
            let mut out_pos = 0usize;
            loop {
                match self.state {
                    WrapperEncState::Header => {
                        if !emit_fixed(hdr, &mut self.buf_pos, output, &mut out_pos) {
                            return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: false });
                        }
                        self.buf_pos = 0;
                        self.state = WrapperEncState::Body;
                    }
                    WrapperEncState::Body => {
                        let p = if full { self.deflate.full_flush(&mut output[out_pos..])? } else { self.deflate.sync_flush(&mut output[out_pos..])? };
                        return Ok(CodecProgress { consumed: 0, produced: out_pos + p.produced, finished: p.finished });
                    }
                    WrapperEncState::Trailer | WrapperEncState::Done => return Ok(CodecProgress { consumed: 0, produced: out_pos, finished: true }),
                }
            }
        }
        fn sync_flush(&mut self, hdr: &[u8], output: &mut [u8]) -> Result<CodecProgress, CE> {
            self.flush_with(hdr, output, false)
        }
    }
    #[derive(Clone, Copy, Debug)]
    struct ZlibTrailer(u32);
    impl WrapperTrailer for ZlibTrailer {
        #[inline(always)]
        fn on_consumed(&mut self, chunk: &[u8]) {
            self.0 = adler32_update(self.0, chunk);
        }
        #[inline(always)]
        fn finish(&self) -> ([u8; 8], usize) {
            let b = self.0.to_be_bytes();
            ([b[0], b[1], b[2], b[3], 0, 0, 0, 0], 4)
        }
    }
    #[derive(Clone, Copy, Debug)]
    struct GzipTrailer {
        crc: u32,
        isize_mod: u32,
    }
    impl WrapperTrailer for GzipTrailer {
        #[inline(always)]
        fn on_consumed(&mut self, chunk: &[u8]) {
            self.crc = crc32_update(self.crc, chunk);
            self.isize_mod = self.isize_mod.wrapping_add(chunk.len() as u32);
        }
        #[inline(always)]
        fn finish(&self) -> ([u8; 8], usize) {
            let c = self.crc.to_le_bytes();
            let l = self.isize_mod.to_le_bytes();
            ([c[0], c[1], c[2], c[3], l[0], l[1], l[2], l[3]], 8)
        }
    }
    /// Pure-Rust, zero-dependency streaming RFC 1950 zlib encoder implementing [`StreamCodec`].
    #[derive(Clone, Debug)]
    pub struct ZlibEncoder {
        core: WrapperEncCore,
        trailer: ZlibTrailer,
        dict: Option<Box<ZlibDict>>,
    }
    marbhttp_header_secure::impl_default!(ZlibEncoder => Self::new());
    impl ZlibEncoder {
        /// Creates a new streaming RFC 1950 zlib encoder using [`CompressionLevel::Default`].
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }
        /// Creates a new streaming RFC 1950 zlib encoder with the given [`CompressionLevel`].
        pub fn with_level(level: CompressionLevel) -> Self {
            Self { core: WrapperEncCore::with_level(level), trailer: ZlibTrailer(1), dict: None }
        }
        /// Creates a new streaming RFC 1950 zlib encoder using a preset dictionary (`FLG.FDICT = 1`).
        ///
        /// Emits the 4-byte big-endian Adler-32 `DICTID` after the 2-byte zlib header and seeds the DEFLATE LZ77 window with the trailing `<= 32 KiB` of `dict`. The dictionary is preserved across
        /// [`StreamCodec::reset`].
        pub fn with_dictionary(level: CompressionLevel, dict: &[u8]) -> Self {
            let mut enc = Self::with_level(level);
            let zd = ZlibDict::from_slice(dict);
            enc.core.deflate.seed_dictionary(&zd.bytes);
            enc.dict = Some(zd);
            enc
        }
        /// Returns the configured [`CompressionLevel`].
        pub const fn level(&self) -> CompressionLevel {
            self.core.deflate.level()
        }
        /// Returns the RFC 1950 Adler-32 `DICTID` if this encoder was configured with a preset dictionary.
        pub fn dictionary_id(&self) -> Option<u32> {
            self.dict.as_deref().map(|d| d.id)
        }
        fn header_bytes(&self) -> ([u8; 6], usize) {
            let flg_base = self.core.deflate.level().zlib_flg();
            let Some(dict) = self.dict.as_deref() else {
                return ([0x78, flg_base, 0, 0, 0, 0], 2);
            };
            let flg_no_check = (flg_base & 0xC0) | 0x20;
            let rem = (0x7800u16 + u16::from(flg_no_check)) % 31;
            let flg = flg_no_check | if rem == 0 { 0 } else { (31 - rem) as u8 };
            let id = dict.id.to_be_bytes();
            ([0x78, flg, id[0], id[1], id[2], id[3]], 6)
        }
        /// Flushes all pending bytes to a byte boundary (`Z_FULL_FLUSH`) and clears the LZ77 compression history so subsequent blocks are independently decodable from the sync boundary.
        pub fn full_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            let (hdr, hdr_len) = self.header_bytes();
            self.core.flush_with(&hdr[..hdr_len], output, true)
        }
    }
    impl StreamCodec for ZlibEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            let (hdr, hdr_len) = self.header_bytes();
            self.core.process(&hdr[..hdr_len], input, output, is_eof, &mut self.trailer)
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            let (hdr, hdr_len) = self.header_bytes();
            self.core.sync_flush(&hdr[..hdr_len], output)
        }
        fn is_finished(&self) -> bool {
            self.core.is_finished()
        }
        fn reset(&mut self) {
            self.core.reset();
            self.trailer = ZlibTrailer(1);
            if let Some(d) = self.dict.as_deref() {
                self.core.deflate.seed_dictionary(&d.bytes);
            }
        }
    }
    /// Pure-Rust, zero-dependency streaming RFC 1952 gzip encoder implementing [`StreamCodec`] with optional RFC 1952 header metadata ([`super::GzipHeader`]).
    #[derive(Clone, Debug)]
    pub struct GzipEncoder {
        core: WrapperEncCore,
        trailer: GzipTrailer,
        custom_hdr: Option<Vec<u8>>,
        custom_hdr_pos: usize,
        invalid_hdr: bool,
    }
    const _: () = assert!(core::mem::size_of::<GzipEncoder>() <= 256);
    marbhttp_header_secure::impl_default!(GzipEncoder => Self::new());
    impl GzipEncoder {
        /// Creates a new streaming RFC 1952 gzip encoder using [`CompressionLevel::Default`].
        pub fn new() -> Self {
            Self::with_level(CompressionLevel::Default)
        }
        /// Creates a new streaming RFC 1952 gzip encoder with the given [`CompressionLevel`].
        pub fn with_level(level: CompressionLevel) -> Self {
            Self { core: WrapperEncCore::with_level(level), trailer: GzipTrailer { crc: 0, isize_mod: 0 }, custom_hdr: None, custom_hdr_pos: 0, invalid_hdr: false }
        }
        /// Creates a new streaming RFC 1952 gzip encoder with custom [`super::GzipHeader`] metadata, returning [`CodecError::InvalidData`](super::CodecError::InvalidData) if `extra` exceeds 65535 bytes
        /// or `filename`/`comment` contains an embedded NUL byte.
        pub fn try_with_header(level: CompressionLevel, header: &super::GzipHeader) -> Result<Self, CE> {
            Ok(Self { custom_hdr: Some(header.encode_bytes()?), ..Self::with_level(level) })
        }
        /// Creates a new streaming RFC 1952 gzip encoder with custom [`super::GzipHeader`] metadata.
        ///
        /// If `header` violates RFC 1952 constraints (`extra.len() > 65535` or embedded NUL in `filename`/`comment`),
        /// subsequent [`StreamCodec::process`] and [`StreamCodec::sync_flush`] calls return [`super::CodecError::InvalidData`].
        pub fn with_header(level: CompressionLevel, header: super::GzipHeader) -> Self {
            Self::try_with_header(level, &header).unwrap_or_else(|_| Self { invalid_hdr: true, ..Self::with_level(level) })
        }
        /// Returns the configured [`CompressionLevel`].
        pub const fn level(&self) -> CompressionLevel {
            self.core.deflate.level()
        }
        #[cold]
        #[inline(never)]
        fn emit_custom_header(&mut self, output: &mut [u8]) -> (usize, bool) {
            let Some(ref hdr) = self.custom_hdr else {
                return (0, true);
            };
            let rem = hdr.len() - self.custom_hdr_pos;
            let take = rem.min(output.len());
            output[..take].copy_from_slice(&hdr[self.custom_hdr_pos..self.custom_hdr_pos + take]);
            self.custom_hdr_pos += take;
            if self.custom_hdr_pos == hdr.len() {
                self.core.buf_pos = 0;
                self.core.state = WrapperEncState::Body;
                (take, true)
            } else {
                (take, false)
            }
        }
        fn run_with_header(&mut self, output: &mut [u8], step: impl FnOnce(&mut WrapperEncCore, &[u8], &mut [u8], &mut GzipTrailer) -> Result<CodecProgress, CE>) -> Result<CodecProgress, CE> {
            bail_if!(self.invalid_hdr, CE::InvalidData);
            if self.custom_hdr.is_none() {
                let hdr = [0x1Fu8, 0x8B, 8, 0, 0, 0, 0, 0, self.core.deflate.level().gzip_xfl(), 255];
                return step(&mut self.core, &hdr, output, &mut self.trailer);
            }
            if self.core.state == WrapperEncState::Header {
                let (written, done) = self.emit_custom_header(output);
                if !done {
                    return Ok(CodecProgress { consumed: 0, produced: written, finished: false });
                }
                let p = step(&mut self.core, &[], &mut output[written..], &mut self.trailer)?;
                return Ok(CodecProgress { consumed: p.consumed, produced: written + p.produced, finished: p.finished });
            }
            step(&mut self.core, &[], output, &mut self.trailer)
        }
    }
    impl StreamCodec for GzipEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            self.run_with_header(output, |core, hdr, out, trl| core.process(hdr, input, out, is_eof, trl))
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            self.run_with_header(output, |core, hdr, out, _| core.sync_flush(hdr, out))
        }
        fn is_finished(&self) -> bool {
            !self.invalid_hdr && self.core.is_finished()
        }
        fn reset(&mut self) {
            self.core.reset();
            self.trailer = GzipTrailer { crc: 0, isize_mod: 0 };
            self.custom_hdr_pos = 0;
        }
    }
}
#[cfg(feature = "alloc")]
mod deflate {
    #[cfg(feature = "deflate")]
    pub use super::deflate_enc::{DeflateEncoder, GzipEncoder, ZlibEncoder};
    pub use super::CompressionLevel;
    use super::{CodecError as CE, CodecProgress, ContentEncoding, IdentityCodec, StreamCodec};
    #[cfg(feature = "deflate")]
    use alloc::boxed::Box;
    use marbhttp_header_secure::bail_if;
    #[derive(Clone, Debug)]
    enum EncoderInner {
        Identity(IdentityCodec),
        #[cfg(feature = "deflate")]
        Gzip(Box<GzipEncoder>),
        #[cfg(feature = "deflate")]
        Deflate(Box<ZlibEncoder>),
        #[cfg(feature = "zstd")]
        Zstd(super::ZstdEncoder),
        #[cfg(feature = "brotli")]
        Br(super::BrotliEncoder),
        Unsupported(super::inflate::UnsupportedCodec),
    }
    /// Dynamic outbound streaming `Content-Encoding` encoder supporting `identity`, `gzip`, `deflate`, `zstd`, and `br` behind a single concrete [`StreamCodec`] type.
    #[derive(Clone, Debug)]
    pub struct ContentEncodingEncoder {
        inner: EncoderInner,
    }
    const _: () = assert!(core::mem::size_of::<ContentEncodingEncoder>() <= 64);
    marbhttp_header_secure::impl_default!(ContentEncodingEncoder => Self::new(ContentEncoding::Identity));
    impl ContentEncodingEncoder {
        /// Creates a new outbound encoder for `encoding` using [`CompressionLevel::Default`].
        pub fn new(encoding: ContentEncoding) -> Self {
            Self::with_level(encoding, CompressionLevel::Default)
        }
        /// Creates a new outbound encoder for `encoding` using [`CompressionLevel::Default`], returning `Err(CodecError::UnsupportedEncoding)` if the encoding's crate feature is disabled or requires a dictionary.
        pub fn try_new(encoding: ContentEncoding) -> Result<Self, CE> {
            Self::try_with_level(encoding, CompressionLevel::Default)
        }
        /// Creates a new outbound encoder for `encoding` with the given [`CompressionLevel`], returning `Err(CodecError::UnsupportedEncoding)` if the encoding's crate feature is disabled or requires a dictionary (`dcb`/`dcz`).
        pub fn try_with_level(encoding: ContentEncoding, level: CompressionLevel) -> Result<Self, CE> {
            bail_if!(!encoding.is_supported() || encoding.is_dictionary(), CE::UnsupportedEncoding);
            Ok(Self::with_level(encoding, level))
        }
        /// Creates a new outbound encoder for `encoding` with the given [`CompressionLevel`].
        pub fn with_level(encoding: ContentEncoding, _level: CompressionLevel) -> Self {
            let inner = match encoding {
                ContentEncoding::Identity => EncoderInner::Identity(IdentityCodec::new()),
                #[cfg(feature = "deflate")]
                ContentEncoding::Gzip => EncoderInner::Gzip(Box::new(GzipEncoder::with_level(_level))),
                #[cfg(feature = "deflate")]
                ContentEncoding::Deflate => EncoderInner::Deflate(Box::new(ZlibEncoder::with_level(_level))),
                #[cfg(feature = "zstd")]
                ContentEncoding::Zstd => EncoderInner::Zstd(super::ZstdEncoder::with_level(_level)),
                #[cfg(feature = "brotli")]
                ContentEncoding::Br => EncoderInner::Br(super::BrotliEncoder::with_level(_level)),
                other => EncoderInner::Unsupported(super::inflate::UnsupportedCodec(other)),
            };
            Self { inner }
        }
        /// Parses a single `Content-Encoding` / negotiated `Accept-Encoding` token and creates an encoder using [`CompressionLevel::Default`].
        pub fn from_token(token: &[u8]) -> Result<Self, CE> {
            Self::from_token_with_level(token, CompressionLevel::Default)
        }
        /// Parses a single `Content-Encoding` / negotiated `Accept-Encoding` token and creates an encoder with the given [`CompressionLevel`].
        pub fn from_token_with_level(token: &[u8], level: CompressionLevel) -> Result<Self, CE> {
            Self::try_with_level(ContentEncoding::from_token(token)?, level)
        }
        /// Returns the active [`ContentEncoding`] selected for this encoder.
        pub const fn encoding(&self) -> ContentEncoding {
            match self.inner {
                EncoderInner::Identity(_) => ContentEncoding::Identity,
                #[cfg(feature = "deflate")]
                EncoderInner::Gzip(_) => ContentEncoding::Gzip,
                #[cfg(feature = "deflate")]
                EncoderInner::Deflate(_) => ContentEncoding::Deflate,
                #[cfg(feature = "zstd")]
                EncoderInner::Zstd(_) => ContentEncoding::Zstd,
                #[cfg(feature = "brotli")]
                EncoderInner::Br(_) => ContentEncoding::Br,
                EncoderInner::Unsupported(u) => u.0,
            }
        }
        /// Returns the `Content-Encoding` response header value for this encoder, or `None` for [`ContentEncoding::Identity`].
        pub const fn content_encoding_header(&self) -> Option<&'static str> {
            self.encoding().header_value()
        }
    }
    impl StreamCodec for ContentEncodingEncoder {
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            super::inflate::dispatch_codec!(&mut self.inner, EncoderInner, process(input, output, is_eof))
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            super::inflate::dispatch_codec!(&mut self.inner, EncoderInner, sync_flush(output))
        }
        fn is_identity(&self) -> bool {
            matches!(self.inner, EncoderInner::Identity(_))
        }
        fn is_finished(&self) -> bool {
            super::inflate::dispatch_codec!(&self.inner, EncoderInner, is_finished())
        }
        fn reset(&mut self) {
            super::inflate::dispatch_codec!(&mut self.inner, EncoderInner, reset())
        }
    }
}
#[cfg(feature = "alloc")]
pub use deflate::ContentEncodingEncoder;
#[cfg(feature = "deflate")]
pub use deflate::{DeflateEncoder, GzipEncoder, ZlibEncoder};
#[cfg(feature = "alloc")]
macro_rules! impl_ce_encoder_ctors {
    ($ty:ident < $p:ident $(: $bound:path)? >, $err:ty, $m_new:ident, $m_lvl:ident, $m_tok:ident, $m_tok_lvl:ident) => {
        impl<$p $(: $bound)?> $ty<$p, ContentEncodingEncoder> {
            /// Wraps the inner stream in a streaming compression adapter for `encoding` using [`CompressionLevel::Default`].
            #[inline]
            pub fn $m_new(inner: $p, encoding: ContentEncoding) -> Self {
                Self::new(inner, ContentEncodingEncoder::new(encoding))
            }
            /// Wraps the inner stream in a streaming compression adapter for `encoding` with the given [`CompressionLevel`].
            #[inline]
            pub fn $m_lvl(inner: $p, encoding: ContentEncoding, level: CompressionLevel) -> Self {
                Self::new(inner, ContentEncodingEncoder::with_level(encoding, level))
            }
            /// Wraps the inner stream in a streaming compression adapter parsed from a single `Content-Encoding` token.
            #[inline]
            pub fn $m_tok(inner: $p, token: &[u8]) -> Result<Self, $err> {
                Ok(Self::new(inner, ContentEncodingEncoder::from_token(token)?))
            }
            /// Wraps the inner stream in a streaming compression adapter parsed from a single `Content-Encoding` token with the given [`CompressionLevel`].
            #[inline]
            pub fn $m_tok_lvl(inner: $p, token: &[u8], level: CompressionLevel) -> Result<Self, $err> {
                Ok(Self::new(inner, ContentEncodingEncoder::from_token_with_level(token, level)?))
            }
        }
    };
}
#[cfg(feature = "alloc")]
impl_ce_encoder_ctors!(CodecBody<B: crate::body::Body>, CE, encode, encode_with_level, encode_from_token, encode_from_token_with_level);
#[cfg(feature = "std")]
mod std_io {
    use super::{CodecError, CodecProgress, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, StreamCodec};
    use marbhttp_header_secure::bail_if;
    use std::io::{self, ErrorKind, Read, Write};
    const MAX_STALLED_INPUT_BYTES: usize = 64 * 1024;
    fn invalid_data(e: CodecError) -> io::Error {
        io::Error::new(ErrorKind::InvalidData, e)
    }
    macro_rules! impl_codec_accessors {
        () => {
            /// Returns a shared reference to the underlying codec.
            pub const fn codec(&self) -> &C {
                &self.codec
            }
            /// Returns a mutable reference to the underlying codec.
            pub const fn codec_mut(&mut self) -> &mut C {
                &mut self.codec
            }
        };
    }
    /// Streaming [`std::io::Write`] adapter applying any [`StreamCodec`] (such as `GzipEncoder`) to an underlying writer.
    #[derive(Debug)]
    pub struct CodecWriter<W, C, const BUF: usize = 8192> {
        writer: W,
        codec: C,
        out: alloc::vec::Vec<u8>,
        out_pos: usize,
        out_len: usize,
        synced: bool,
    }
    impl<W, C, const BUF: usize> CodecWriter<W, C, BUF> {
        /// Wraps `writer` and `codec` into a streaming [`std::io::Write`] adapter (lazily allocates its output buffer on first write).
        pub const fn new(writer: W, codec: C) -> Self {
            Self { writer, codec, out: alloc::vec::Vec::new(), out_pos: 0, out_len: 0, synced: false }
        }
        impl_codec_accessors!();
        /// Consumes this writer and returns the underlying `W` without finalizing the codec stream.
        pub fn into_inner(self) -> W {
            self.writer
        }
    }
    impl_ce_encoder_ctors!(CodecWriter<W>, CodecError, from_encoding, from_encoding_with_level, from_token, from_token_with_level);
    impl<W: Write, C: StreamCodec, const BUF: usize> CodecWriter<W, C, BUF> {
        fn ensure_out(&mut self) {
            let cap = BUF.max(64);
            if self.out.len() != cap {
                self.out.resize(cap, 0);
            }
        }
        fn flush_pending(&mut self) -> io::Result<()> {
            while self.out_pos < self.out_len {
                match self.writer.write(&self.out[self.out_pos..self.out_len]) {
                    Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "failed to write codec output")),
                    Ok(n) => self.out_pos += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            (self.out_pos, self.out_len) = (0, 0);
            Ok(())
        }
        fn write_all_or_spill(&mut self, data: &[u8]) -> io::Result<()> {
            let mut pos = 0;
            while pos < data.len() {
                match self.writer.write(&data[pos..]) {
                    Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "failed to write codec output")),
                    Ok(n) => pos += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if e.kind() == ErrorKind::WouldBlock {
                            let rem = &data[pos..];
                            self.ensure_out();
                            if self.out.len() < rem.len() {
                                self.out.resize(rem.len(), 0);
                            }
                            self.out[..rem.len()].copy_from_slice(rem);
                            (self.out_pos, self.out_len) = (0, rem.len());
                        }
                        return Err(e);
                    }
                }
            }
            Ok(())
        }
        fn drain_loop(&mut self, stall_kind: ErrorKind, mark_synced: bool, mut step: impl FnMut(&mut C, &mut [u8]) -> Result<CodecProgress, CodecError>) -> io::Result<()> {
            self.flush_pending()?;
            if self.out.is_empty() {
                let mut stack = [0u8; 512];
                let p = step(&mut self.codec, &mut stack).map_err(invalid_data)?;
                if p.finished && mark_synced {
                    self.synced = true;
                }
                if p.produced > 0 {
                    self.write_all_or_spill(&stack[..p.produced])?;
                }
                if p.finished {
                    return Ok(());
                }
                bail_if!(p.produced == 0, io::Error::new(stall_kind, CodecError::UnexpectedEof));
            }
            self.ensure_out();
            loop {
                let p = step(&mut self.codec, &mut self.out).map_err(invalid_data)?;
                if p.finished && mark_synced {
                    self.synced = true;
                }
                if p.produced > 0 {
                    (self.out_pos, self.out_len) = (0, p.produced);
                    self.flush_pending()?;
                }
                if p.finished {
                    return Ok(());
                }
                bail_if!(p.produced == 0, io::Error::new(stall_kind, CodecError::UnexpectedEof));
            }
        }
        /// Finalizes the codec stream (flushing all pending compressed/decoded bytes and trailers), flushes the underlying writer, and returns `W`.
        pub fn finish(mut self) -> io::Result<W> {
            self.drain_loop(ErrorKind::UnexpectedEof, false, |c, out| c.process(&[], out, true))?;
            self.writer.flush()?;
            Ok(self.writer)
        }
    }
    impl<W: Write, C: StreamCodec, const BUF: usize> Write for CodecWriter<W, C, BUF> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.out_pos == self.out_len && self.codec.is_identity() && !self.codec.is_finished() {
                let n = self.writer.write(buf)?;
                if n > 0 {
                    self.synced = false;
                }
                return Ok(n);
            }
            self.flush_pending()?;
            if self.out.is_empty() && buf.len() <= 512 {
                let mut stack = [0u8; 512];
                let p = self.codec.process(buf, &mut stack, false).map_err(invalid_data)?;
                if p.consumed > 0 {
                    self.synced = false;
                }
                if p.produced > 0
                    && let Err(e) = self.write_all_or_spill(&stack[..p.produced])
                {
                    if p.consumed > 0 && e.kind() == ErrorKind::WouldBlock {
                        return Ok(p.consumed);
                    }
                    return Err(e);
                }
                if p.consumed > 0 {
                    return Ok(p.consumed);
                }
                bail_if!(p.produced == 0, io::Error::new(ErrorKind::WriteZero, CodecError::AlreadyFinished));
            }
            self.ensure_out();
            loop {
                let p = self.codec.process(buf, &mut self.out, false).map_err(invalid_data)?;
                if p.consumed > 0 {
                    self.synced = false;
                }
                if p.produced > 0 {
                    (self.out_pos, self.out_len) = (0, p.produced);
                    if let Err(e) = self.flush_pending() {
                        if p.consumed > 0 && e.kind() == ErrorKind::WouldBlock {
                            return Ok(p.consumed);
                        }
                        return Err(e);
                    }
                }
                if p.consumed > 0 {
                    return Ok(p.consumed);
                }
                bail_if!(p.produced == 0, io::Error::new(ErrorKind::WriteZero, CodecError::AlreadyFinished));
            }
        }
        fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
            let mut total_in = 0usize;
            let mut non_empty = 0usize;
            for b in bufs {
                if !b.is_empty() {
                    total_in = total_in.saturating_add(b.len());
                    non_empty += 1;
                }
            }
            if non_empty == 0 {
                return Ok(0);
            }
            if self.out_pos == self.out_len && self.codec.is_identity() && !self.codec.is_finished() {
                if non_empty == 1 {
                    let slice = bufs.iter().find(|b| !b.is_empty()).map_or(&[][..], |b| &**b);
                    let n = self.writer.write(slice)?;
                    if n > 0 {
                        self.synced = false;
                    }
                    return Ok(n);
                }
                if self.out.is_empty() && total_in <= 512 {
                    let mut stack = [0u8; 512];
                    let mut pos = 0;
                    for b in bufs {
                        stack[pos..pos + b.len()].copy_from_slice(b);
                        pos += b.len();
                    }
                    self.synced = false;
                    if let Err(e) = self.write_all_or_spill(&stack[..pos]) {
                        return if e.kind() == ErrorKind::WouldBlock { Ok(pos) } else { Err(e) };
                    }
                    return Ok(pos);
                }
            }
            self.flush_pending()?;
            self.ensure_out();
            let (mut total, mut out_pos) = (0usize, 0usize);
            for b in bufs {
                let mut slice: &[u8] = b;
                while !slice.is_empty() {
                    match self.codec.process(slice, &mut self.out[out_pos..], false) {
                        Ok(p) => {
                            out_pos += p.produced;
                            total += p.consumed;
                            if p.consumed > 0 {
                                self.synced = false;
                            }
                            slice = &slice[p.consumed..];
                            if out_pos == self.out.len() || (p.consumed == 0 && (p.produced > 0 || out_pos > 0)) {
                                (self.out_pos, self.out_len) = (0, out_pos);
                                out_pos = 0;
                                if let Err(e) = self.flush_pending() {
                                    return if total > 0 && e.kind() == ErrorKind::WouldBlock { Ok(total) } else { Err(e) };
                                }
                            } else if p.consumed == 0 && p.produced == 0 {
                                if out_pos > 0 {
                                    (self.out_pos, self.out_len) = (0, out_pos);
                                    if let Err(e) = self.flush_pending() {
                                        return if total > 0 && e.kind() == ErrorKind::WouldBlock { Ok(total) } else { Err(e) };
                                    }
                                }
                                return if total > 0 { Ok(total) } else { Err(io::Error::new(ErrorKind::WriteZero, CodecError::AlreadyFinished)) };
                            }
                        }
                        Err(e) => {
                            if out_pos > 0 {
                                (self.out_pos, self.out_len) = (0, out_pos);
                                if let Err(we) = self.flush_pending() {
                                    return if total > 0 && we.kind() == ErrorKind::WouldBlock { Ok(total) } else { Err(we) };
                                }
                            }
                            return if total > 0 { Ok(total) } else { Err(invalid_data(e)) };
                        }
                    }
                }
            }
            if out_pos > 0 {
                (self.out_pos, self.out_len) = (0, out_pos);
                if let Err(e) = self.flush_pending() {
                    return if total > 0 && e.kind() == ErrorKind::WouldBlock { Ok(total) } else { Err(e) };
                }
            }
            Ok(total)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flush_pending()?;
            if !self.synced && !self.codec.is_finished() {
                self.drain_loop(ErrorKind::WriteZero, true, |c, out| c.sync_flush(out))?;
            }
            self.writer.flush()
        }
    }
    /// Streaming [`std::io::Read`] adapter applying any [`StreamCodec`] (such as `BoundedDecoder<GzipDecoder>`) to an underlying reader.
    #[derive(Debug)]
    pub struct CodecReader<R, C, const BUF: usize = 8192> {
        io: crate::io::BufferedReaderCore<R, BUF>,
        codec: C,
        trailing_checked: bool,
        latched_err: Option<CodecError>,
        pending_io_err: Option<io::Error>,
    }
    impl<R, C, const BUF: usize> CodecReader<R, C, BUF> {
        /// Wraps `reader` and `codec` into a streaming [`std::io::Read`] adapter (lazily allocates its read buffer on first read).
        pub const fn new(reader: R, codec: C) -> Self {
            Self { io: crate::io::BufferedReaderCore::new(reader), codec, trailing_checked: false, latched_err: None, pending_io_err: None }
        }
        impl_codec_accessors!();
        /// Consumes this reader and returns the underlying `R`.
        pub fn into_inner(self) -> R {
            self.io.into_inner()
        }
    }
    super::inflate::impl_ce_decoder_ctors!(CodecReader<R>, CodecError);
    impl_ce_encoder_ctors!(CodecReader<R>, CodecError, encode, encode_with_level, encode_from_token, encode_from_token_with_level);
    impl<R: Read, C: StreamCodec, const BUF: usize> CodecReader<R, C, BUF> {
        #[cold]
        #[inline(never)]
        fn latched_io_error(e: CodecError) -> io::Error {
            if e == CodecError::UnexpectedEof {
                io::Error::new(ErrorKind::UnexpectedEof, e)
            } else {
                invalid_data(e)
            }
        }
        #[cold]
        #[inline(never)]
        fn latch_codec_err(&mut self, e: CodecError) -> io::Error {
            self.latched_err = Some(e);
            Self::latched_io_error(e)
        }
        fn refill(&mut self) -> io::Result<bool> {
            let cap = BUF.max(64).max(MAX_STALLED_INPUT_BYTES);
            let mut stalled = false;
            let res = self.io.refill(
                cap,
                |e| e,
                || {
                    stalled = true;
                    invalid_data(CodecError::InvalidData)
                },
            );
            if stalled {
                self.latched_err = Some(CodecError::InvalidData);
            }
            res
        }
        fn check_latched(&self) -> io::Result<()> {
            match self.latched_err {
                Some(e) => Err(Self::latched_io_error(e)),
                None => Ok(()),
            }
        }
        fn check_trailing_eof(&mut self) -> io::Result<()> {
            self.check_latched()?;
            if self.trailing_checked {
                return Ok(());
            }
            bail_if!(!self.io.is_empty(), self.latch_codec_err(CodecError::InvalidData));
            if !self.io.eof {
                let mut probe = [0u8; 1];
                bail_if!(crate::io::read_no_intr(&mut self.io.reader, &mut probe)? > 0, self.latch_codec_err(CodecError::InvalidData));
                self.io.eof = true;
            }
            self.trailing_checked = true;
            Ok(())
        }
        fn step_read(&mut self, out: &mut [u8]) -> io::Result<(usize, bool)> {
            loop {
                self.io.maybe_reset();
                if self.io.is_empty() && !self.io.eof {
                    let _ = self.refill()?;
                }
                let p = match self.codec.process(self.io.buffered(), out, self.io.eof) {
                    Ok(p) => p,
                    Err(e) => return Err(self.latch_codec_err(e)),
                };
                self.io.advance(p.consumed, true);
                if p.produced > 0 || p.finished {
                    return Ok((p.produced, p.finished));
                }
                if p.consumed == 0 {
                    bail_if!(self.io.eof, self.latch_codec_err(CodecError::UnexpectedEof));
                    let _ = self.refill()?;
                }
            }
        }
        fn prepare_read(&mut self) -> io::Result<bool> {
            self.check_latched()?;
            if let Some(err) = self.pending_io_err.take() {
                return Err(err);
            }
            if self.codec.is_finished() {
                self.check_trailing_eof()?;
                return Ok(true);
            }
            Ok(false)
        }
    }
    impl<R: Read, C: StreamCodec, const BUF: usize> Read for CodecReader<R, C, BUF> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                self.check_latched()?;
                return Ok(0);
            }
            if self.prepare_read()? {
                return Ok(0);
            }
            let (produced, finished) = self.step_read(out)?;
            if produced == 0 && finished {
                self.check_trailing_eof()?;
            }
            Ok(produced)
        }
        fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
            if bufs.iter().all(|b| b.is_empty()) {
                self.check_latched()?;
                return Ok(0);
            }
            if self.prepare_read()? {
                return Ok(0);
            }
            let mut total = 0usize;
            for buf in bufs {
                let dst = buf.as_mut();
                if dst.is_empty() {
                    continue;
                }
                if total > 0 && self.io.is_empty() {
                    break;
                }
                let (produced, finished) = match self.step_read(dst) {
                    Ok(res) => res,
                    Err(e) => {
                        if total > 0 {
                            if self.latched_err.is_none() {
                                self.pending_io_err = Some(e);
                            }
                            return Ok(total);
                        }
                        return Err(e);
                    }
                };
                total += produced;
                if finished {
                    if total == 0 {
                        self.check_trailing_eof()?;
                    }
                    break;
                }
                if produced == 0 {
                    break;
                }
            }
            Ok(total)
        }
        fn read_to_end(&mut self, out: &mut alloc::vec::Vec<u8>) -> io::Result<usize> {
            if self.prepare_read()? {
                return Ok(0);
            }
            const MIN_CHUNK: usize = 8192;
            const MAX_CHUNK: usize = 65536;
            let start = out.len();
            let mut written = start;
            loop {
                if written == out.len() {
                    let cap = out.capacity();
                    if cap > written {
                        out.resize(cap, 0);
                    } else if written > start {
                        let mut probe = [0u8; 256];
                        match self.step_read(&mut probe) {
                            Ok((produced, finished)) => {
                                if produced > 0 {
                                    let extra = (written - start) / 2;
                                    let grow = extra.clamp(MIN_CHUNK, MAX_CHUNK).max(produced);
                                    out.reserve(grow);
                                    out.extend_from_slice(&probe[..produced]);
                                    written += produced;
                                }
                                if finished {
                                    self.check_trailing_eof()?;
                                    return Ok(written - start);
                                }
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        out.resize(written.saturating_add(MIN_CHUNK), 0);
                    }
                }
                match self.step_read(&mut out[written..]) {
                    Ok((produced, finished)) => {
                        written += produced;
                        if finished {
                            out.truncate(written);
                            self.check_trailing_eof()?;
                            return Ok(written - start);
                        }
                    }
                    Err(e) => {
                        out.truncate(written);
                        return Err(e);
                    }
                }
            }
        }
    }
}
#[cfg(feature = "std")]
pub use std_io::{CodecReader, CodecWriter};
/// RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`) 4-byte magic prefix (`0xFF, b'D', b'C', b'B'`).
pub const DCB_MAGIC: [u8; 4] = [0xFF, b'D', b'C', b'B'];
/// RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`) 8-byte header prefix (Zstd skippable frame magic `0x184D2A5E` + 32-byte payload length).
pub const DCZ_MAGIC: [u8; 8] = [0x5E, 0x2A, 0x4D, 0x18, 32, 0, 0, 0];
fn parse_dict_header<const M: usize>(input: &[u8], magic: &[u8; M]) -> Option<[u8; 32]> {
    if input.len() < M + 32 || &input[..M] != magic {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&input[M..M + 32]);
    Some(hash)
}
/// Parses the 36-byte RFC 9842 `dcb` header (`DCB_MAGIC` + 32-byte SHA-256 dictionary hash), returning the dictionary SHA-256 hash.
pub fn parse_dcb_header(input: &[u8]) -> Option<[u8; 32]> {
    parse_dict_header(input, &DCB_MAGIC)
}
/// Parses the 40-byte RFC 9842 `dcz` header (`DCZ_MAGIC` + 32-byte SHA-256 dictionary hash), returning the dictionary SHA-256 hash.
pub fn parse_dcz_header(input: &[u8]) -> Option<[u8; 32]> {
    parse_dict_header(input, &DCZ_MAGIC)
}
#[doc(hidden)]
#[macro_export]
macro_rules! impl_delegate_stream_codec {
    ($ty:ty $(, $sf:ident)?) => {
        impl $crate::codec::StreamCodec for $ty {
            fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<$crate::codec::CodecProgress, $crate::codec::CodecError> {
                self.inner.process(input, output, is_eof)
            }
            $(
                fn $sf(&mut self, output: &mut [u8]) -> Result<$crate::codec::CodecProgress, $crate::codec::CodecError> {
                    self.inner.$sf(output)
                }
            )?
            fn is_identity(&self) -> bool {
                self.inner.is_identity()
            }
            fn is_finished(&self) -> bool {
                self.inner.is_finished()
            }
            fn reset(&mut self) {
                self.inner.reset();
            }
        }
    };
}
#[cfg(any(feature = "brotli", feature = "zstd"))]
mod rfc9842 {
    #[cfg(feature = "brotli")]
    use super::{BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, DCB_MAGIC};
    use super::{CodecError as CE, CodecProgress, CompressionLevel, StreamCodec};
    #[cfg(feature = "zstd")]
    use super::{ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary, ZstdSharedDictionary, DCZ_MAGIC};
    use marbhttp_header_secure::bail_if;
    fn write_prefix<const N: usize>(hdr: &[u8; N], pos: &mut u8, output: &mut [u8]) -> usize {
        let p = usize::from(*pos);
        if p >= N || output.is_empty() {
            return 0;
        }
        let take = (N - p).min(output.len());
        output[..take].copy_from_slice(&hdr[p..p + take]);
        *pos = (p + take) as u8;
        take
    }
    fn verify_prefix<const N: usize>(expected: &[u8; N], pos: &mut u8, input: &[u8], is_eof: bool) -> Result<(usize, bool), CE> {
        let p = usize::from(*pos);
        if p >= N {
            return Ok((0, true));
        }
        let take = (N - p).min(input.len());
        bail_if!(input[..take] != expected[p..p + take], CE::InvalidData);
        *pos = (p + take) as u8;
        if usize::from(*pos) < N {
            bail_if!(is_eof, CE::UnexpectedEof);
            return Ok((take, false));
        }
        Ok((take, true))
    }
    #[derive(Clone, Debug)]
    struct PrefixedEncoder<C, const N: usize> {
        hdr: [u8; N],
        hdr_pos: u8,
        inner: C,
    }
    impl<C: StreamCodec, const N: usize> PrefixedEncoder<C, N> {
        fn new(hdr: [u8; N], inner: C) -> Self {
            Self { hdr, hdr_pos: 0, inner }
        }
        fn drive_after_prefix(&mut self, output: &mut [u8], step: impl FnOnce(&mut C, &mut [u8]) -> Result<CodecProgress, CE>) -> Result<CodecProgress, CE> {
            let written = write_prefix(&self.hdr, &mut self.hdr_pos, output);
            if usize::from(self.hdr_pos) < N {
                return Ok(CodecProgress { consumed: 0, produced: written, finished: false });
            }
            let p = step(&mut self.inner, &mut output[written..])?;
            Ok(CodecProgress { consumed: p.consumed, produced: written + p.produced, finished: p.finished })
        }
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            self.drive_after_prefix(output, |inner, out| inner.process(input, out, is_eof))
        }
        fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
            self.drive_after_prefix(output, |inner, out| inner.sync_flush(out))
        }
        fn is_identity(&self) -> bool {
            false
        }
        fn is_finished(&self) -> bool {
            usize::from(self.hdr_pos) == N && self.inner.is_finished()
        }
        fn reset(&mut self) {
            self.hdr_pos = 0;
            self.inner.reset();
        }
    }
    #[derive(Clone, Debug)]
    struct PrefixedDecoder<C, const N: usize> {
        expected_hdr: [u8; N],
        hdr_pos: u8,
        latched: Option<CE>,
        inner: C,
    }
    impl<C: StreamCodec, const N: usize> PrefixedDecoder<C, N> {
        fn new(expected_hdr: [u8; N], inner: C) -> Self {
            Self { expected_hdr, hdr_pos: 0, latched: None, inner }
        }
        fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
            if let Some(e) = self.latched {
                return Err(e);
            }
            let (hdr_in, ready) = verify_prefix(&self.expected_hdr, &mut self.hdr_pos, input, is_eof).inspect_err(|&e| self.latched = Some(e))?;
            if !ready {
                return Ok(CodecProgress { consumed: hdr_in, produced: 0, finished: false });
            }
            let p = self.inner.process(&input[hdr_in..], output, is_eof).inspect_err(|&e| self.latched = Some(e))?;
            Ok(CodecProgress { consumed: hdr_in + p.consumed, produced: p.produced, finished: p.finished })
        }
        fn is_identity(&self) -> bool {
            false
        }
        fn is_finished(&self) -> bool {
            usize::from(self.hdr_pos) == N && self.inner.is_finished()
        }
        fn reset(&mut self) {
            self.hdr_pos = 0;
            self.latched = None;
            self.inner.reset();
        }
    }
    fn build_prefixed_hdr<const M: usize, const N: usize>(magic: &[u8; M], sha: [u8; 32]) -> [u8; N] {
        let mut hdr = [0u8; N];
        hdr[..M].copy_from_slice(magic);
        hdr[M..M + 32].copy_from_slice(&sha);
        hdr
    }
    fn extract_sha256<const N: usize>(hdr: &[u8; N], off: usize) -> [u8; 32] {
        let mut h = [0u8; 32];
        h.copy_from_slice(&hdr[off..off + 32]);
        h
    }
    #[cfg(feature = "brotli")]
    mod dcb {
        use super::{build_prefixed_hdr, extract_sha256, BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, CompressionLevel, PrefixedDecoder, PrefixedEncoder, DCB_MAGIC};
        /// Streaming RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`) encoder emitting the 36-byte `\xffDCB` + SHA-256 dictionary hash header followed by a shared-dictionary Brotli stream.
        #[derive(Clone, Debug)]
        pub struct DcbEncoder {
            inner: PrefixedEncoder<BrotliEncoder, 36>,
        }
        impl DcbEncoder {
            /// Creates a new RFC 9842 `dcb` encoder using `dict` and [`CompressionLevel::Default`].
            pub fn new(dict: BrotliSharedDictionary) -> Self {
                Self::with_level(dict, CompressionLevel::Default)
            }
            /// Creates a new RFC 9842 `dcb` encoder using `dict` and `level`.
            pub fn with_level(dict: BrotliSharedDictionary, level: CompressionLevel) -> Self {
                let hdr = build_prefixed_hdr::<4, 36>(&DCB_MAGIC, dict.sha256());
                Self { inner: PrefixedEncoder::new(hdr, BrotliEncoder::with_level(level).with_dictionary(dict)) }
            }
            /// Returns the expected 32-byte SHA-256 hash of the attached dictionary.
            pub fn dict_sha256(&self) -> [u8; 32] {
                extract_sha256(&self.inner.hdr, 4)
            }
        }
        impl_delegate_stream_codec!(DcbEncoder, sync_flush);
        /// Streaming RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`) decoder validating the 36-byte `\xffDCB` + SHA-256 dictionary hash header before decoding the shared-dictionary Brotli stream.
        #[derive(Clone, Debug)]
        pub struct DcbDecoder {
            inner: PrefixedDecoder<BrotliDecoder, 36>,
        }
        impl DcbDecoder {
            /// Creates a new RFC 9842 `dcb` decoder bound to `dict`.
            pub fn new(dict: BrotliSharedDictionary) -> Self {
                Self::with_decoder(dict, BrotliDecoder::new())
            }
            /// Creates a new RFC 9842 `dcb` decoder bound to `dict` with a custom [`BrotliDecoder`].
            pub fn with_decoder(dict: BrotliSharedDictionary, decoder: BrotliDecoder) -> Self {
                let expected_hdr = build_prefixed_hdr::<4, 36>(&DCB_MAGIC, dict.sha256());
                Self { inner: PrefixedDecoder::new(expected_hdr, decoder.with_dictionary(dict)) }
            }
        }
        impl_delegate_stream_codec!(DcbDecoder);
    }
    #[cfg(feature = "brotli")]
    pub use dcb::{DcbDecoder, DcbEncoder};
    #[cfg(feature = "zstd")]
    mod dcz {
        use super::{build_prefixed_hdr, extract_sha256, CompressionLevel, PrefixedDecoder, PrefixedEncoder, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary, ZstdSharedDictionary, CE, DCZ_MAGIC};
        /// Streaming RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`) encoder emitting the 40-byte skippable-frame magic + SHA-256 dictionary hash header followed by a dictionary-compressed Zstd frame.
        #[derive(Clone, Debug)]
        pub struct DczEncoder {
            inner: PrefixedEncoder<ZstdEncoder, 40>,
        }
        impl DczEncoder {
            /// Creates a new RFC 9842 `dcz` encoder from raw or formatted `dict_bytes` and [`CompressionLevel::Default`].
            pub fn new(dict_bytes: &[u8]) -> Result<Self, CE> {
                Self::with_level(dict_bytes, CompressionLevel::Default)
            }
            /// Creates a new RFC 9842 `dcz` encoder from `dict_bytes` and `level`.
            pub fn with_level(dict_bytes: &[u8], level: CompressionLevel) -> Result<Self, CE> {
                let dict = ZstdEncoderDictionary::new(dict_bytes)?;
                let sha = crate::digest::Sha256::digest(dict_bytes);
                Ok(Self::from_dictionary_and_sha256(dict, sha, level))
            }
            /// Creates a new RFC 9842 `dcz` encoder from a reusable [`ZstdSharedDictionary`] and `level` without rehashing or rebuilding dictionary tables per request.
            pub fn from_shared_dictionary(dict: ZstdSharedDictionary, level: CompressionLevel) -> Self {
                Self::from_dictionary_and_sha256(dict.encoder_dictionary(), dict.sha256(), level)
            }
            /// Creates a new RFC 9842 `dcz` encoder from a prebuilt [`ZstdEncoderDictionary`] and its SHA-256 hash.
            pub fn from_dictionary_and_sha256(dict: ZstdEncoderDictionary, dict_sha256: [u8; 32], level: CompressionLevel) -> Self {
                let hdr = build_prefixed_hdr::<8, 40>(&DCZ_MAGIC, dict_sha256);
                Self { inner: PrefixedEncoder::new(hdr, ZstdEncoder::with_level(level).with_dictionary(dict)) }
            }
            /// Returns the 32-byte SHA-256 hash emitted in the RFC 9842 `dcz` header.
            pub fn dict_sha256(&self) -> [u8; 32] {
                extract_sha256(&self.inner.hdr, 8)
            }
        }
        impl_delegate_stream_codec!(DczEncoder, sync_flush);
        /// Streaming RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`) decoder validating the 40-byte skippable-frame magic + SHA-256 dictionary hash header before decoding the Zstd frame.
        #[derive(Clone, Debug)]
        pub struct DczDecoder {
            inner: PrefixedDecoder<ZstdDecoder, 40>,
        }
        impl DczDecoder {
            /// Creates a new RFC 9842 `dcz` decoder from raw or formatted `dict_bytes`.
            pub fn new(dict_bytes: &[u8]) -> Result<Self, CE> {
                let dict = ZstdDecoderDictionary::new(dict_bytes)?;
                let sha = crate::digest::Sha256::digest(dict_bytes);
                Ok(Self::from_dictionary_and_sha256(dict, sha, super::super::DEFAULT_MAX_ZSTD_WINDOW_BYTES))
            }
            /// Creates a new RFC 9842 `dcz` decoder from a reusable [`ZstdSharedDictionary`] without rehashing or reparsing dictionary tables per request.
            pub fn from_shared_dictionary(dict: ZstdSharedDictionary) -> Self {
                Self::from_shared_dictionary_with_max_window(dict, super::super::DEFAULT_MAX_ZSTD_WINDOW_BYTES)
            }
            /// Creates a new RFC 9842 `dcz` decoder from a reusable [`ZstdSharedDictionary`] and explicit `max_window_bytes`.
            pub fn from_shared_dictionary_with_max_window(dict: ZstdSharedDictionary, max_window_bytes: usize) -> Self {
                Self::from_dictionary_and_sha256(dict.decoder_dictionary(), dict.sha256(), max_window_bytes)
            }
            /// Creates a new RFC 9842 `dcz` decoder from a prebuilt [`ZstdDecoderDictionary`], its SHA-256 hash, and a maximum window size in bytes.
            pub fn from_dictionary_and_sha256(dict: ZstdDecoderDictionary, dict_sha256: [u8; 32], max_window_bytes: usize) -> Self {
                let expected_hdr = build_prefixed_hdr::<8, 40>(&DCZ_MAGIC, dict_sha256);
                Self { inner: PrefixedDecoder::new(expected_hdr, ZstdDecoder::with_dictionary_and_max_window(dict, max_window_bytes)) }
            }
        }
        impl_delegate_stream_codec!(DczDecoder);
    }
    #[cfg(feature = "zstd")]
    pub use dcz::{DczDecoder, DczEncoder};
}
#[cfg(feature = "brotli")]
pub use rfc9842::{DcbDecoder, DcbEncoder};
#[cfg(feature = "zstd")]
pub use rfc9842::{DczDecoder, DczEncoder};
#[path = "transcode.rs"]
mod transcode;
pub use transcode::{
    is_compressible_content_type, negotiate_transcoding, negotiate_transcoding_request, AcceptEncoding, HeaderUpdates, TranscodeAction, TranscodeDecision, TranscodeGuardReason, TranscodePlan, TranscodePolicy,
    TranscodeRequest, DEFAULT_ENCODING_PREFERENCE, DEFAULT_MIN_COMPRESS_BYTES,
};
#[cfg(feature = "alloc")]
pub use transcode::{negotiate_transcoding_headers, ContentTranscoder, FallibleTranscodeBody, TranscodeBody, TranscodeData, TranscodeLevels};

/// Concrete, zero-dependency, `no_std`/`alloc`-compatible RFC 7692 `permessage-deflate` backend
/// implementing [`marbhttp_header_secure::websocket::WsDeflateCompressor`] and
/// [`marbhttp_header_secure::websocket::WsDeflateDecompressor`] over `marbhttp-body`'s raw DEFLATE codec.
#[cfg(feature = "deflate")]
pub mod ws_deflate {
    use super::{CompressionLevel, DeflateDecoder, DeflateEncoder, StreamCodec};
    use marbhttp_header_secure::{
        websocket::{PerMessageDeflateConfig, WsDeflateCompressor, WsDeflateDecompressor, WsFrameError, WsMessageCompressor, WsMessageDecompressor, WsRole},
        ByteSink,
    };

    const WS_DEFLATE_SCRATCH_LEN: usize = 4096;

    /// Concrete RFC 7692 `permessage-deflate` message compressor backed by [`WsRawDeflateCompressor`].
    pub type WsDeflateMessageCompressor = WsMessageCompressor<WsRawDeflateCompressor>;

    /// Concrete RFC 7692 `permessage-deflate` message decompressor backed by [`WsRawDeflateDecompressor`].
    pub type WsDeflateMessageDecompressor = WsMessageDecompressor<WsRawDeflateDecompressor>;

    /// Pure-Rust, zero-dependency, `no_std`/`alloc` raw DEFLATE backend implementing [`WsDeflateCompressor`].
    #[derive(Clone, Debug)]
    pub struct WsRawDeflateCompressor {
        encoder: DeflateEncoder,
        scratch: alloc::vec::Vec<u8>,
    }

    impl Default for WsRawDeflateCompressor {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl WsRawDeflateCompressor {
        /// Creates a new WebSocket raw DEFLATE compressor with [`CompressionLevel::Default`] and 15-bit window (`32 KiB`).
        #[inline]
        pub fn new() -> Self {
            Self::with_level_and_window_bits(CompressionLevel::Default, 15)
        }

        /// Creates a new WebSocket raw DEFLATE compressor with the given [`CompressionLevel`] and 15-bit window.
        #[inline]
        pub fn with_level(level: CompressionLevel) -> Self {
            Self::with_level_and_window_bits(level, 15)
        }

        /// Creates a new WebSocket raw DEFLATE compressor with [`CompressionLevel::Default`] and `window_bits` (`8..=15`, clamped).
        #[inline]
        pub fn with_window_bits(window_bits: u8) -> Self {
            Self::with_level_and_window_bits(CompressionLevel::Default, window_bits)
        }

        /// Creates a new WebSocket raw DEFLATE compressor with explicit [`CompressionLevel`] and `window_bits` (`8..=15`, clamped).
        #[inline]
        pub fn with_level_and_window_bits(level: CompressionLevel, window_bits: u8) -> Self {
            Self { encoder: DeflateEncoder::with_level_and_window_bits(level, window_bits), scratch: alloc::vec::Vec::new() }
        }

        /// Creates a new WebSocket raw DEFLATE compressor configured from a negotiated [`PerMessageDeflateConfig`] and [`WsRole`].
        #[inline]
        pub fn for_config(config: &PerMessageDeflateConfig, role: WsRole) -> Self {
            Self::with_window_bits(config.effective_sender_window_bits(role))
        }

        /// Creates a new WebSocket raw DEFLATE compressor from a negotiated [`PerMessageDeflateConfig`], [`WsRole`], and [`CompressionLevel`].
        #[inline]
        pub fn for_config_with_level(config: &PerMessageDeflateConfig, role: WsRole, level: CompressionLevel) -> Self {
            Self::with_level_and_window_bits(level, config.effective_sender_window_bits(role))
        }

        /// Returns the configured [`CompressionLevel`].
        #[inline(always)]
        pub const fn level(&self) -> CompressionLevel {
            self.encoder.level()
        }

        /// Returns the configured LZ77 sliding-window bits (`8..=15`).
        #[inline(always)]
        pub const fn window_bits(&self) -> u8 {
            self.encoder.window_bits()
        }
    }

    impl WsDeflateCompressor for WsRawDeflateCompressor {
        fn compress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
            if input.is_empty() {
                return Ok(());
            }
            if self.encoder.can_buffer_without_output(input.len()) {
                let prog = self.encoder.process(input, &mut [], false).map_err(|_| WsFrameError::CompressionFailed)?;
                if prog.consumed == input.len() {
                    return Ok(());
                }
            }
            if self.scratch.len() < WS_DEFLATE_SCRATCH_LEN {
                self.scratch.resize(WS_DEFLATE_SCRATCH_LEN, 0);
            }
            let mut in_pos = 0usize;
            while in_pos < input.len() {
                let prog = self.encoder.process(&input[in_pos..], &mut self.scratch, false).map_err(|_| WsFrameError::CompressionFailed)?;
                if prog.produced > 0 {
                    out.try_extend_from_slice(&self.scratch[..prog.produced])?;
                }
                in_pos += prog.consumed;
                if prog.consumed == 0 && prog.produced == 0 {
                    return Err(WsFrameError::CompressionFailed);
                }
            }
            Ok(())
        }

        fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError> {
            self.encoder.sync_flush_to_sink(out)
        }

        #[inline]
        fn reset(&mut self) {
            self.encoder.reset();
        }
    }

    /// Pure-Rust, zero-dependency, `no_std`/`alloc` raw DEFLATE backend implementing [`WsDeflateDecompressor`].
    #[derive(Clone, Debug)]
    pub struct WsRawDeflateDecompressor {
        decoder: DeflateDecoder,
        scratch: alloc::vec::Vec<u8>,
        drained: bool,
    }

    impl Default for WsRawDeflateDecompressor {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl WsRawDeflateDecompressor {
        /// Creates a new WebSocket raw DEFLATE decompressor with a 15-bit sliding window (`32 KiB`).
        #[inline]
        pub fn new() -> Self {
            Self::with_window_bits(15)
        }

        /// Creates a new WebSocket raw DEFLATE decompressor with an LZ77 sliding window of `2^window_bits` bytes (`8..=15`, clamped).
        #[inline]
        pub fn with_window_bits(window_bits: u8) -> Self {
            Self { decoder: DeflateDecoder::with_window_bits(window_bits), scratch: alloc::vec::Vec::new(), drained: true }
        }

        /// Creates a new WebSocket raw DEFLATE decompressor configured from a negotiated [`PerMessageDeflateConfig`] and [`WsRole`].
        #[inline]
        pub fn for_config(config: &PerMessageDeflateConfig, role: WsRole) -> Self {
            Self::with_window_bits(config.effective_receiver_window_bits(role))
        }

        /// Returns the configured LZ77 sliding-window bits (`8..=15`).
        #[inline(always)]
        pub const fn window_bits(&self) -> u8 {
            self.decoder.window_bits()
        }
    }

    impl WsDeflateDecompressor for WsRawDeflateDecompressor {
        fn decompress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
            if input.is_empty() {
                return Ok(());
            }
            if self.scratch.len() < WS_DEFLATE_SCRATCH_LEN {
                self.scratch.resize(WS_DEFLATE_SCRATCH_LEN, 0);
            }
            self.drained = false;
            let mut in_pos = 0usize;
            loop {
                let prog = self.decoder.process(&input[in_pos..], &mut self.scratch, false).map_err(|_| WsFrameError::DecompressionFailed)?;
                if prog.produced > 0 {
                    out.try_extend_from_slice(&self.scratch[..prog.produced])?;
                }
                in_pos += prog.consumed;
                if in_pos >= input.len() && prog.produced == 0 {
                    self.drained = true;
                    return Ok(());
                }
                if prog.consumed == 0 && prog.produced == 0 {
                    return Err(WsFrameError::DecompressionFailed);
                }
            }
        }

        fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError> {
            if !self.drained {
                if self.scratch.len() < WS_DEFLATE_SCRATCH_LEN {
                    self.scratch.resize(WS_DEFLATE_SCRATCH_LEN, 0);
                }
                loop {
                    let prog = self.decoder.process(&[], &mut self.scratch, false).map_err(|_| WsFrameError::DecompressionFailed)?;
                    if prog.produced > 0 {
                        out.try_extend_from_slice(&self.scratch[..prog.produced])?;
                    }
                    if prog.produced == 0 {
                        break;
                    }
                }
                self.drained = true;
            }
            if self.decoder.is_finished() {
                self.decoder.reset();
                return Ok(());
            }
            if !self.decoder.is_at_block_boundary() {
                return Err(WsFrameError::DecompressionFailed);
            }
            Ok(())
        }

        #[inline]
        fn reset(&mut self) {
            self.decoder.reset();
            self.drained = true;
        }
    }

    /// Constructs a ready-to-use [`WsDeflateMessageCompressor`] from a negotiated [`PerMessageDeflateConfig`] and [`WsRole`].
    #[inline]
    pub fn ws_message_compressor(config: &PerMessageDeflateConfig, role: WsRole) -> WsDeflateMessageCompressor {
        WsMessageCompressor::for_role(WsRawDeflateCompressor::for_config(config, role), config, role)
    }

    /// Constructs a ready-to-use [`WsDeflateMessageDecompressor`] from a negotiated [`PerMessageDeflateConfig`], [`WsRole`], and maximum decompressed payload limit.
    #[inline]
    pub fn ws_message_decompressor(config: &PerMessageDeflateConfig, role: WsRole, max_message_payload: u64) -> WsDeflateMessageDecompressor {
        WsMessageDecompressor::for_role(WsRawDeflateDecompressor::for_config(config, role), config, role, max_message_payload)
    }
}
