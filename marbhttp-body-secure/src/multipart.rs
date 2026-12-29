//! Hardened streaming multipart decoder and encoder delegating to [`marbhttp_body::multipart`].
//!
//! ```rust
//! use marbhttp_body_secure::{SliceSink, multipart::{MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder}};
//! let (cfg, mut buf) = (SecureMultipartConfig::new(), [0u8; 128]);
//! let (mut enc, mut sink) = (SecureMultipartEncoder::new(b"b", cfg).unwrap(), SliceSink::new(&mut buf));
//! enc.start_form_part(b"k", None, None, [], &mut sink).unwrap(); enc.write_body(b"ok", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
//! let mut dec = SecureMultipartDecoder::new(b"b", cfg).unwrap();
//! assert!(matches!(dec.step(sink.as_slice()), Ok(MultipartStep::PartStart { .. })));
//! ```

pub use marbhttp_body::multipart::{
    byteranges_wire_len, decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, validate_boundary, ContentDisposition, ContentRange, FieldRule, FormPartSpec, MultipartConfig,
    MultipartError, MultipartFieldRules, MultipartPolicy, MultipartRuleMatcher, MultipartRuleSession, MultipartStep, MultipartStreamDecoder, MultipartStreamEncoder, MAX_BOUNDARY_LEN,
};
#[cfg(feature = "alloc")]
pub use marbhttp_body::multipart::{collect_multipart_bounded, collect_multipart_bounded_with_rules, CollectedPart, MultipartBody, MultipartConstraints};
use marbhttp_body::multipart::{MultipartDecoder, MultipartEncoder};
#[cfg(feature = "std")]
pub use marbhttp_body::multipart::{MultipartField, MultipartPartWriter, MultipartReadError, MultipartReader, MultipartWriteError, MultipartWriter, RandomBoundaryEncoder};
use marbhttp_header_secure::{bail_if, ByteSink};

#[doc = "Hardened streaming multipart decoding configuration enforcing strict CRLF and conservative DoS caps."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureMultipartConfig {
    #[doc = "Underlying multipart decoder limits (`strict_crlf` is always `true`)."]
    pub inner: MultipartConfig,
    #[doc = "Reject underscores `_` in part header names (default: `true`)."]
    pub strict_no_underscores: bool,
    #[doc = "Maximum byte length of a single part header name (default: `256`)."]
    pub max_header_name: usize,
}
impl SecureMultipartConfig {
    #[doc = "Creates a new hardened configuration with conservative caps and strict CRLF enforcement."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: MultipartConfig::new()
                .with_max_parts(256)
                .with_max_part_headers(32)
                .with_max_part_header_line(4096)
                .with_max_header_bytes_per_part(8192)
                .with_max_total_header_bytes(32 * 1024)
                .with_max_part_body(16 * 1024 * 1024)
                .with_max_total_body(32 * 1024 * 1024)
                .with_max_preamble_bytes(1024)
                .with_max_epilogue_bytes(1024)
                .with_strict_crlf(true),
            strict_no_underscores: true,
            max_header_name: 256,
        }
    }
    #[doc = "Sets the underlying [`MultipartConfig`] limits while keeping `strict_crlf = true`."]
    #[inline(always)]
    pub const fn with_limits(mut self, limits: MultipartConfig) -> Self {
        (self.inner = limits.with_strict_crlf(true), self).1
    }
    #[doc = "Configures whether underscores `_` are rejected in part header names."]
    #[inline(always)]
    pub const fn with_strict_no_underscores(mut self, strict: bool) -> Self {
        (self.strict_no_underscores = strict, self).1
    }
    #[doc = "Configures the maximum byte length of a single part header name."]
    #[inline(always)]
    pub const fn with_max_header_name(mut self, max_header_name: usize) -> Self {
        (self.max_header_name = max_header_name, self).1
    }
    crate::delegate_inner_builders!(
        with_max_parts(usize) : "Configures the maximum number of parts in a multipart stream.";
        with_max_part_headers(usize) : "Configures the maximum number of header lines per part.";
        with_max_part_header_line(usize) : "Configures the maximum byte length of a single part header line excluding line terminator.";
        with_max_header_bytes_per_part(usize) : "Configures the maximum cumulative header bytes per part.";
        with_max_total_header_bytes(usize) : "Configures the maximum cumulative header bytes across all parts.";
        with_max_part_body(u64) : "Configures the maximum payload bytes for a single part.";
        with_max_total_body(u64) : "Configures the maximum cumulative payload bytes across all parts.";
        with_max_preamble_bytes(usize) : "Configures the maximum ignored preamble bytes before the first boundary.";
        with_max_epilogue_bytes(usize) : "Configures the maximum ignored epilogue bytes after the closing boundary.";
        with_max_boundary_len(usize) : "Configures the maximum accepted boundary byte length, clamped to RFC 2046 limit 70.";
    );
}
impl Default for SecureMultipartConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}
#[inline(always)]
fn check_part_policy(name: &[u8], has_us: bool, ctl_ok: bool, strict_us: bool, max_name: usize) -> Result<(), MultipartError> {
    bail_if!(name.len() > max_name || !ctl_ok || (has_us && (strict_us || crate::matches_obfuscated(name, crate::OBF_FRAMING))), MultipartError::ForbiddenHeader);
    Ok(())
}
impl MultipartPolicy for SecureMultipartConfig {
    #[inline(always)]
    fn config(&self) -> MultipartConfig {
        self.inner.with_strict_crlf(true)
    }
    #[inline(always)]
    fn normalize(mut self) -> Self {
        self.inner = self.inner.with_strict_crlf(true);
        self
    }
    #[inline(always)]
    fn max_header_name(&self) -> usize {
        self.max_header_name
    }
    #[inline(always)]
    fn check_header(&self, name: &[u8], _value: &[u8], has_us: bool) -> Result<(), MultipartError> {
        check_part_policy(name, has_us, true, self.strict_no_underscores, self.max_header_name)
    }
}
#[doc = "Policy-enforcing streaming multipart decoder backed by [`MultipartDecoder`]."]
pub type SecureMultipartDecoder = MultipartDecoder<SecureMultipartConfig>;
#[doc = "Policy-enforcing streaming multipart encoder delegating to [`MultipartEncoder`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureMultipartEncoder {
    inner: MultipartEncoder,
    strict_no_underscores: bool,
    boundary_valid: bool,
    max_header_name: usize,
}
impl SecureMultipartEncoder {
    #[doc = "Creates a new hardened multipart encoder for `boundary` and `config`."]
    pub fn new(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        Ok(Self { inner: MultipartEncoder::new_with_max_len(boundary, config.inner.max_boundary_len)?, strict_no_underscores: config.strict_no_underscores, boundary_valid: true, max_header_name: config.max_header_name })
    }
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 caller-supplied CSPRNG bytes."]
    #[inline]
    pub const fn from_random_bytes(bytes: [u8; 30], config: SecureMultipartConfig) -> Self {
        Self { inner: MultipartEncoder::from_random_bytes(bytes), strict_no_underscores: config.strict_no_underscores, boundary_valid: config.inner.max_boundary_len >= 60, max_header_name: config.max_header_name }
    }
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 caller-supplied CSPRNG bytes, eagerly returning `Err(MultipartError::InvalidBoundary)` if `config.inner.max_boundary_len < 60`."]
    #[inline]
    pub const fn try_from_random_bytes(bytes: [u8; 30], config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        bail_if!(config.inner.max_boundary_len < 60, MultipartError::InvalidBoundary);
        Ok(Self::from_random_bytes(bytes, config))
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex boundary derived from `std::collections::hash_map::RandomState` (per-thread OS-seeded 128-bit SipHash entropy). For full 240-bit CSPRNG entropy, use [`Self::from_random_bytes`]."]
    #[inline]
    pub fn with_random_boundary(config: SecureMultipartConfig) -> Self {
        Self { inner: MultipartEncoder::with_random_boundary(), strict_no_underscores: config.strict_no_underscores, boundary_valid: config.inner.max_boundary_len >= 60, max_header_name: config.max_header_name }
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex random boundary, eagerly returning `Err(MultipartError::InvalidBoundary)` if `config.inner.max_boundary_len < 60`."]
    #[inline]
    pub fn try_with_random_boundary(config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        bail_if!(config.inner.max_boundary_len < 60, MultipartError::InvalidBoundary);
        Ok(Self::with_random_boundary(config))
    }
    #[inline(always)]
    fn check_boundary(&self) -> Result<(), MultipartError> {
        if self.boundary_valid {
            Ok(())
        } else {
            Err(MultipartError::InvalidBoundary)
        }
    }
    #[inline(always)]
    fn with_policy_sink<S: ByteSink + ?Sized>(
        &mut self, out: &mut S, f: impl FnOnce(&mut MultipartEncoder, &mut dyn ByteSink, &mut dyn FnMut(&[u8], bool, bool) -> Result<(), MultipartError>) -> Result<usize, MultipartError>,
    ) -> Result<usize, MultipartError> {
        self.check_boundary()?;
        let (u, m) = (self.strict_no_underscores, self.max_header_name);
        let mut sink = marbhttp_header_secure::binary_http::as_dyn_sink(out);
        let mut chk = |n: &[u8], has_us: bool, ok: bool| check_part_policy(n, has_us, ok, u, m);
        f(&mut self.inner, &mut sink, &mut chk)
    }
    crate::delegate_methods!(inner => const boundary(&self) -> &[u8] : "Returns the validated boundary bytes."; const wire_written(&self) -> u64 : "Returns total wire bytes written so far."; const is_finished(&self) -> bool : "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."; const content_type_len(&self) -> usize : "Returns the exact byte length of the formatted `multipart/form-data; boundary=...` header value."; mut reset(&mut self) -> () : "Resets the encoder for reuse with the same boundary and policy.";);
    #[inline(never)]
    fn write_content_type_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, MultipartError> {
        self.check_boundary()?;
        self.inner.write_content_type(out)
    }
    #[doc = "Writes the `multipart/form-data; boundary=...` `Content-Type` header value into `out`."]
    #[inline(always)]
    pub fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, MultipartError> {
        self.write_content_type_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[doc = "Starts a generic multipart part after validating every header against the security policy."]
    #[inline(always)]
    pub fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> {
        self.with_policy_sink(out, |enc, sink, chk| enc.start_part_checked(headers, sink, chk))
    }
    #[doc = "Starts a `multipart/form-data` part after validating any extra headers against the security policy."]
    #[inline(always)]
    pub fn start_form_part<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.with_policy_sink(out, |enc, sink, chk| enc.start_form_part_checked(name, filename, content_type, extra_headers, sink, chk))
    }
    #[doc = "Starts a `multipart/form-data` part, safely escaping `\"` and `\\` in `name` and `filename`, after validating any extra headers against the security policy."]
    #[inline(always)]
    pub fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.with_policy_sink(out, |enc, sink, chk| enc.start_form_part_escaped_checked(name, filename, content_type, extra_headers, sink, chk))
    }
    #[doc = "Starts a `multipart/form-data` part emitting an RFC 8187 `filename*=UTF-8''...` parameter after validating any extra headers against the security policy."]
    #[inline(always)]
    pub fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.with_policy_sink(out, |enc, sink, chk| enc.start_form_part_utf8_checked(name, filename_utf8, content_type, extra_headers, sink, chk))
    }
    #[inline(never)]
    fn start_byterange_part_dyn(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut dyn ByteSink) -> Result<usize, MultipartError> {
        self.check_boundary()?;
        self.inner.start_byterange_part(content_type, start, end, total, out)
    }
    #[doc = "Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range`."]
    #[inline(always)]
    pub fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, MultipartError> {
        self.start_byterange_part_dyn(content_type, start, end, total, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[doc = "Writes part payload bytes directly into `out`."]
    #[inline]
    pub fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, MultipartError> {
        self.inner.write_body(data, out)
    }
    #[inline(never)]
    fn finish_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, MultipartError> {
        self.check_boundary()?;
        self.inner.finish(out)
    }
    #[doc = "Writes the closing `--boundary--\\r\\n` delimiter into `out`."]
    #[inline(always)]
    pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, MultipartError> {
        self.finish_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/form-data` payload."]
    #[inline(always)]
    pub const fn form_data_wire_len(boundary: &[u8], parts: &[FormPartSpec<'_>]) -> Option<u64> {
        MultipartEncoder::form_data_wire_len(boundary, parts)
    }
    #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."]
    #[inline(always)]
    pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> {
        MultipartEncoder::byteranges_wire_len(boundary, content_type, total, ranges)
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps `writer` and this policy-enforcing encoder in a streaming [`SecureMultipartWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> SecureMultipartWriter<W> {
        MultipartWriter::from_encoder(writer, self)
    }
}
impl MultipartStreamEncoder for SecureMultipartEncoder {
    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        self.inner.boundary()
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        self.inner.wire_written()
    }
    #[inline(always)]
    fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }
    #[inline(always)]
    fn content_type_len(&self) -> usize {
        self.inner.content_type_len()
    }
    #[inline]
    fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::write_content_type(self, out)
    }
    #[inline]
    fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::start_part(self, headers, out)
    }
    #[inline]
    fn start_form_part<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::start_form_part(self, name, filename, content_type, extra_headers, out)
    }
    #[inline]
    fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::start_form_part_escaped(self, name, filename, content_type, extra_headers, out)
    }
    #[inline]
    fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::start_form_part_utf8(self, name, filename_utf8, content_type, extra_headers, out)
    }
    #[inline]
    fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::start_byterange_part(self, content_type, start, end, total, out)
    }
    #[inline]
    fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, MultipartError> {
        self.inner.write_body(data, out)
    }
    #[inline]
    fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, MultipartError> {
        SecureMultipartEncoder::finish(self, out)
    }
}
#[cfg(feature = "std")]
impl RandomBoundaryEncoder for SecureMultipartEncoder {
    #[inline]
    fn from_random_bytes_default(bytes: [u8; 30]) -> Self {
        Self::from_random_bytes(bytes, SecureMultipartConfig::new())
    }
}
#[cfg(feature = "std")]
#[doc = "Streaming multipart field reader backed by [`SecureMultipartDecoder`]."]
pub type SecureMultipartReader<R, const BUF: usize = 4096> = MultipartReader<R, SecureMultipartDecoder, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming handle to one multipart part yielded by [`SecureMultipartReader::next_field`]."]
pub type SecureMultipartField<'a, R, const BUF: usize = 4096> = MultipartField<'a, R, SecureMultipartDecoder, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` multipart writer backed by [`SecureMultipartEncoder`]."]
pub type SecureMultipartWriter<W> = MultipartWriter<W, SecureMultipartEncoder>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` handle to an active multipart part yielded by [`SecureMultipartWriter`]."]
pub type SecureMultipartPartWriter<'a, W> = MultipartPartWriter<'a, W, SecureMultipartEncoder>;

#[cfg(feature = "alloc")]
mod secure_body_builder {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt;

    use marbhttp_body::multipart::{validate_boundary, MultipartBody, MultipartBodyBuilder as RawMultipartBodyBuilder, MultipartError as ME, PartHeaderSpec};
    use marbhttp_body::Body;
    use marbhttp_header_secure::bail_if;

    use super::{check_part_policy, SecureMultipartConfig};

    /// Policy-checked pull-based streaming multipart [`Body`] builder enforcing [`SecureMultipartConfig`]
    /// on boundaries, part counts, header names/values, underscore rules, and header-size budgets.
    pub struct SecureMultipartBodyBuilder<E = core::convert::Infallible> {
        inner: RawMultipartBodyBuilder<E>,
        config: SecureMultipartConfig,
        part_count: usize,
        total_header_bytes: usize,
    }

    /// Alias for [`SecureMultipartBodyBuilder`], ensuring `marbhttp_body_secure::MultipartBodyBuilder`
    /// always enforces [`SecureMultipartConfig`] policy rules.
    pub type MultipartBodyBuilder<E = core::convert::Infallible> = SecureMultipartBodyBuilder<E>;

    impl<E> fmt::Debug for SecureMultipartBodyBuilder<E> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SecureMultipartBodyBuilder").field("inner", &self.inner).field("config", &self.config).field("part_count", &self.part_count).field("total_header_bytes", &self.total_header_bytes).finish()
        }
    }

    impl<E> SecureMultipartBodyBuilder<E> {
        #[inline(always)]
        const fn wrap(inner: RawMultipartBodyBuilder<E>, config: SecureMultipartConfig) -> Self {
            Self { inner, config, part_count: 0, total_header_bytes: 0 }
        }

        /// Creates a new `multipart/form-data` body builder with default [`SecureMultipartConfig`].
        #[inline]
        pub fn new(boundary: &[u8]) -> Result<Self, ME> {
            Self::with_config(boundary, SecureMultipartConfig::new())
        }

        /// Creates a new `multipart/form-data` body builder enforcing `config`.
        #[inline]
        pub fn with_config(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, ME> {
            validate_boundary(boundary, config.inner.max_boundary_len)?;
            Ok(Self::wrap(RawMultipartBodyBuilder::new(boundary)?, config))
        }

        /// Creates a new `multipart/form-data` body builder with a 60-character lowercase hex boundary
        /// derived from 30 caller-supplied CSPRNG bytes and default [`SecureMultipartConfig`].
        #[inline]
        pub const fn from_random_bytes(bytes: [u8; 30]) -> Self {
            Self::wrap(RawMultipartBodyBuilder::from_random_bytes(bytes), SecureMultipartConfig::new())
        }

        /// Creates a new `multipart/form-data` body builder with a 60-character lowercase hex boundary
        /// derived from 30 caller-supplied CSPRNG bytes enforcing `config`.
        #[inline]
        pub const fn from_random_bytes_with_config(bytes: [u8; 30], config: SecureMultipartConfig) -> Result<Self, ME> {
            bail_if!(config.inner.max_boundary_len < 60, ME::InvalidBoundary);
            Ok(Self::wrap(RawMultipartBodyBuilder::from_random_bytes(bytes), config))
        }

        /// Creates a new `multipart/form-data` body builder with a random 60-character lowercase hex boundary
        /// and default [`SecureMultipartConfig`].
        #[cfg(feature = "std")]
        #[inline]
        pub fn with_random_boundary() -> Self {
            Self::wrap(RawMultipartBodyBuilder::with_random_boundary(), SecureMultipartConfig::new())
        }

        /// Creates a new `multipart/form-data` body builder with a random 60-character lowercase hex boundary
        /// enforcing `config`.
        #[cfg(feature = "std")]
        #[inline]
        pub fn with_random_boundary_and_config(config: SecureMultipartConfig) -> Result<Self, ME> {
            bail_if!(config.inner.max_boundary_len < 60, ME::InvalidBoundary);
            Ok(Self::wrap(RawMultipartBodyBuilder::with_random_boundary(), config))
        }

        /// Creates a new `multipart/byteranges` body builder with default [`SecureMultipartConfig`].
        #[inline]
        pub fn byteranges(boundary: &[u8]) -> Result<Self, ME> {
            Self::byteranges_with_config(boundary, SecureMultipartConfig::new())
        }

        /// Creates a new `multipart/byteranges` body builder enforcing `config`.
        #[inline]
        pub fn byteranges_with_config(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, ME> {
            validate_boundary(boundary, config.inner.max_boundary_len)?;
            Ok(Self::wrap(RawMultipartBodyBuilder::byteranges(boundary)?, config))
        }

        /// Creates a new `multipart/byteranges` body builder with a 60-character lowercase hex boundary
        /// derived from 30 caller-supplied CSPRNG bytes and default [`SecureMultipartConfig`].
        #[inline]
        pub const fn byteranges_from_random_bytes(bytes: [u8; 30]) -> Self {
            Self::wrap(RawMultipartBodyBuilder::byteranges_from_random_bytes(bytes), SecureMultipartConfig::new())
        }

        /// Creates a new `multipart/byteranges` body builder with a random 60-character lowercase hex boundary
        /// and default [`SecureMultipartConfig`].
        #[cfg(feature = "std")]
        #[inline]
        pub fn byteranges_with_random_boundary() -> Self {
            Self::wrap(RawMultipartBodyBuilder::byteranges_with_random_boundary(), SecureMultipartConfig::new())
        }

        /// Returns the validated boundary bytes.
        #[inline(always)]
        pub fn boundary(&self) -> &[u8] {
            self.inner.boundary()
        }

        /// Returns the formatted `Content-Type` header value.
        #[inline]
        pub fn content_type(&self) -> String {
            self.inner.content_type()
        }

        /// Returns a copy of the active [`SecureMultipartConfig`].
        #[inline(always)]
        pub const fn config(&self) -> SecureMultipartConfig {
            self.config
        }

        #[inline]
        fn check_part_slot(&self) -> Result<(), ME> {
            bail_if!(self.part_count >= self.config.inner.max_parts, ME::TooManyParts);
            Ok(())
        }

        #[inline]
        fn charge_header_budget(cfg: SecureMultipartConfig, budget: &mut [usize; 3], name: &[u8], val_len: usize, tok: Option<bool>, ctl_ok: bool) -> Result<(), ME> {
            budget[0] += 1;
            bail_if!(budget[0] > cfg.inner.max_part_headers, ME::TooManyHeaders);
            let Some(has_us) = tok else { return Err(ME::MalformedHeader) };
            check_part_policy(name, has_us, ctl_ok, cfg.strict_no_underscores, cfg.max_header_name)?;
            let line_len = name.len().saturating_add(2).saturating_add(val_len);
            bail_if!(line_len > cfg.inner.max_part_header_line, ME::HeaderLineTooLong);
            let wire_line = line_len.saturating_add(2);
            budget[1] = budget[1].saturating_add(wire_line);
            bail_if!(budget[1] > cfg.inner.max_header_bytes_per_part, ME::HeaderBytesTooLarge);
            budget[2] = budget[2].saturating_add(wire_line);
            bail_if!(budget[2] > cfg.inner.max_total_header_bytes, ME::HeaderBytesTooLarge);
            Ok(())
        }

        #[inline]
        fn check_header_budget(cfg: SecureMultipartConfig, budget: &mut [usize; 3], name: &[u8], val: &[u8], tok: Option<bool>, ctl_ok: bool) -> Result<(), ME> {
            Self::charge_header_budget(cfg, budget, name, val.len(), tok, ctl_ok)
        }

        #[inline]
        fn push_checked<F>(&mut self, spec: PartHeaderSpec<'_>, f: F) -> Result<(), ME>
        where
            F: FnOnce(&mut RawMultipartBodyBuilder<E>, &mut dyn FnMut(&[u8], &[u8], Option<bool>, bool) -> Result<(), ME>) -> Result<(), ME>,
        {
            self.check_part_slot()?;
            let (cfg, mut budget) = (self.config, [0usize, 0usize, self.total_header_bytes]);
            if !matches!(spec, PartHeaderSpec::Raw) {
                self.inner.check_form_data()?;
            }
            if let Some((cd_len, ct_len)) = spec.synthesized_header_lens()? {
                Self::charge_header_budget(cfg, &mut budget, b"Content-Disposition", cd_len, Some(false), true)?;
                if let Some(ct_len) = ct_len {
                    Self::charge_header_budget(cfg, &mut budget, b"Content-Type", ct_len, Some(false), true)?;
                }
            }
            let mut chk = |n: &[u8], v: &[u8], tok: Option<bool>, ctl: bool| Self::check_header_budget(cfg, &mut budget, n, v, tok, ctl);
            f(&mut self.inner, &mut chk)?;
            (self.part_count, self.total_header_bytes) = (self.part_count + 1, budget[2]);
            Ok(())
        }

        #[inline]
        fn push_bytes<'a, 'b>(mut self, spec: PartHeaderSpec<'a>, headers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, data: Vec<u8>) -> Result<Self, ME> {
            self.push_checked(spec, |inner, chk| inner.push_part_bytes_checked(spec, headers, data, chk))?;
            Ok(self)
        }

        #[inline]
        fn push_stream<'a, 'b, B>(mut self, spec: PartHeaderSpec<'a>, headers: impl IntoIterator<Item = (&'b [u8], &'b [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_checked(spec, |inner, chk| inner.push_part_stream_checked(spec, headers, body, chk))?;
            Ok(self)
        }

        /// Adds a policy-checked in-memory `multipart/form-data` field part.
        pub fn field(self, name: &[u8], value: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.field_with_headers(name, value, core::iter::empty())
        }

        /// Adds a policy-checked in-memory `multipart/form-data` field part with additional per-part headers.
        pub fn field_with_headers<'a>(self, name: &[u8], value: impl Into<Vec<u8>>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<Self, ME> {
            self.push_bytes(PartHeaderSpec::Form { name, filename: None, content_type: None }, extra_headers, value.into())
        }

        /// Adds a policy-checked in-memory `multipart/form-data` file part.
        pub fn file(self, name: &[u8], filename: &[u8], content_type: Option<&[u8]>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.file_with_headers(name, filename, content_type, core::iter::empty(), data)
        }

        /// Adds a policy-checked in-memory `multipart/form-data` file part with additional per-part headers.
        pub fn file_with_headers<'a>(self, name: &[u8], filename: &[u8], content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.push_bytes(PartHeaderSpec::Form { name, filename: Some(filename), content_type }, extra_headers, data.into())
        }

        /// Adds a policy-checked in-memory `multipart/form-data` file part with RFC 8187 UTF-8 `filename*`.
        pub fn file_utf8(self, name: &[u8], filename_utf8: &str, content_type: Option<&[u8]>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.file_utf8_with_headers(name, filename_utf8, content_type, core::iter::empty(), data)
        }

        /// Adds a policy-checked in-memory `multipart/form-data` file part with RFC 8187 UTF-8 `filename*` and additional per-part headers.
        pub fn file_utf8_with_headers<'a>(
            self, name: &[u8], filename_utf8: &str, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>,
        ) -> Result<Self, ME> {
            self.push_bytes(PartHeaderSpec::FormUtf8 { name, filename_utf8: Some(filename_utf8), content_type }, extra_headers, data.into())
        }

        /// Adds a policy-checked pull-based streaming `multipart/form-data` part backed by any `Send` [`Body`].
        pub fn stream_part<B>(self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.stream_part_with_headers(name, filename, content_type, core::iter::empty(), body)
        }

        /// Adds a policy-checked pull-based streaming `multipart/form-data` part with additional per-part headers.
        pub fn stream_part_with_headers<'a, B>(self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_stream(PartHeaderSpec::Form { name, filename, content_type }, extra_headers, body)
        }

        /// Adds a policy-checked pull-based streaming `multipart/form-data` part with RFC 8187 UTF-8 `filename*`.
        pub fn stream_part_utf8<B>(self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.stream_part_utf8_with_headers(name, filename_utf8, content_type, core::iter::empty(), body)
        }

        /// Adds a policy-checked pull-based streaming `multipart/form-data` part with RFC 8187 UTF-8 `filename*` and additional per-part headers.
        pub fn stream_part_utf8_with_headers<'a, B>(self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_stream(PartHeaderSpec::FormUtf8 { name, filename_utf8, content_type }, extra_headers, body)
        }

        /// Adds a policy-checked generic in-memory multipart part with caller-specified `headers`.
        pub fn part_with_headers<'a>(self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            self.push_bytes(PartHeaderSpec::Raw, headers, data.into())
        }

        /// Adds a policy-checked generic pull-based streaming multipart part with caller-specified `headers`.
        pub fn stream_with_headers<'a, B>(self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            self.push_stream(PartHeaderSpec::Raw, headers, body)
        }

        #[inline]
        fn push_byterange(
            mut self, content_type: &[u8], range: (u64, u64, u64), check_len: impl FnOnce(u64) -> Result<(), ME>, f: impl FnOnce(RawMultipartBodyBuilder<E>) -> Result<RawMultipartBodyBuilder<E>, ME>,
        ) -> Result<Self, ME> {
            self.check_part_slot()?;
            let (start, end, total) = range;
            let expected = self.inner.check_byterange_range(start, end, total)?;
            check_len(expected)?;
            bail_if!(content_type.is_empty() || !marbhttp_header_secure::value_control_free(content_type), ME::InvalidField);
            let mut budget = [0usize, 0usize, self.total_header_bytes];
            Self::charge_header_budget(self.config, &mut budget, b"Content-Type", content_type.len(), Some(false), true)?;
            let cr_len = 8usize.saturating_add(marbhttp_body::multipart::_u64_dec_len(start)).saturating_add(marbhttp_body::multipart::_u64_dec_len(end)).saturating_add(marbhttp_body::multipart::_u64_dec_len(total));
            Self::charge_header_budget(self.config, &mut budget, b"Content-Range", cr_len, Some(false), true)?;
            self.inner = f(self.inner)?;
            (self.part_count, self.total_header_bytes) = (self.part_count + 1, budget[2]);
            Ok(self)
        }

        /// Adds a policy-checked in-memory `multipart/byteranges` part.
        pub fn byterange_bytes(self, content_type: &[u8], start: u64, end: u64, total: u64, data: impl Into<Vec<u8>>) -> Result<Self, ME> {
            let data = data.into();
            let data_len = data.len() as u64;
            self.push_byterange(
                content_type,
                (start, end, total),
                |expected| {
                    bail_if!(data_len != expected, ME::InvalidRange);
                    Ok(())
                },
                |inner| inner.byterange_bytes(content_type, start, end, total, data),
            )
        }

        /// Adds a policy-checked pull-based streaming `multipart/byteranges` part.
        pub fn byterange_stream<B>(self, content_type: &[u8], start: u64, end: u64, total: u64, body: B) -> Result<Self, ME>
        where
            B: Body<Error = E> + Send + 'static,
            B::Data: Into<Vec<u8>>,
        {
            let hint = body.size_hint();
            self.push_byterange(
                content_type,
                (start, end, total),
                |expected| {
                    bail_if!(hint.lower() > expected || hint.upper().is_some_and(|u| u < expected), ME::InvalidRange);
                    Ok(())
                },
                |inner| inner.byterange_stream(content_type, start, end, total, body),
            )
        }

        /// Finalizes the builder into a pull-based streaming [`MultipartBody`] implementing [`Body`] and `Send`.
        #[inline]
        pub fn build(self) -> Result<MultipartBody<E>, ME> {
            self.inner.build()
        }
    }
}

#[cfg(feature = "alloc")]
pub use secure_body_builder::{MultipartBodyBuilder, SecureMultipartBodyBuilder};
