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
    MultipartEncodePolicy, MultipartError, MultipartFieldRules, MultipartPolicy, MultipartPolicyConfig, MultipartRuleMatcher, MultipartRuleSession, MultipartStep, MultipartStreamDecoder, MultipartStreamEncoder,
    MAX_BOUNDARY_LEN,
};
#[cfg(feature = "alloc")]
pub use marbhttp_body::multipart::{collect_multipart_bounded, collect_multipart_bounded_with_rules, BodyMultipart, BodyMultipartError, BodyMultipartField, CollectedPart, MultipartBodyError, MultipartConstraints};
use marbhttp_body::multipart::{MultipartDecoder, MultipartEncoder};
#[cfg(feature = "std")]
pub use marbhttp_body::multipart::{MultipartField, MultipartPartWriter, MultipartReadError, MultipartReader, MultipartWriteError, MultipartWriter, RandomBoundaryEncoder};
use marbhttp_header_secure::bail_if;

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
marbhttp_header_secure::impl_default!(SecureMultipartConfig => Self::new());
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

#[doc = "Compile-time multipart encoding policy enforcing [`SecureMultipartConfig`] limits on boundaries, parts, headers, and streaming body budgets."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureMultipartEncodePolicy {
    config: SecureMultipartConfig,
    boundary_valid: bool,
    total_header_bytes: usize,
    cur_part_body: u64,
    total_body_bytes: u64,
}
impl SecureMultipartEncodePolicy {
    #[doc = "Creates a new multipart encoding policy from `config` and `boundary_valid`."]
    #[inline(always)]
    pub const fn new(config: SecureMultipartConfig, boundary_valid: bool) -> Self {
        Self { config, boundary_valid, total_header_bytes: 0, cur_part_body: 0, total_body_bytes: 0 }
    }
}
marbhttp_header_secure::impl_default!(SecureMultipartEncodePolicy => Self::new(SecureMultipartConfig::new(), true));
impl MultipartEncodePolicy for SecureMultipartEncodePolicy {
    const CHARGE_SYNTHETIC_HEADERS: bool = true;
    type PartBudget = [usize; 3];
    type BodyBudget = (u64, u64);
    #[inline(always)]
    fn check_boundary(&self) -> Result<(), MultipartError> {
        if self.boundary_valid {
            Ok(())
        } else {
            Err(MultipartError::InvalidBoundary)
        }
    }
    #[inline(always)]
    fn begin_part(&self, parts_started: u64) -> Result<[usize; 3], MultipartError> {
        bail_if!(parts_started >= self.config.inner.max_parts as u64, MultipartError::TooManyParts);
        Ok([0, 0, self.total_header_bytes])
    }
    #[inline]
    fn check_header(&self, budget: &mut [usize; 3], name: &[u8], val_len: usize, tok: Option<bool>, ctl_ok: bool) -> Result<(), MultipartError> {
        budget[0] += 1;
        bail_if!(budget[0] > self.config.inner.max_part_headers, MultipartError::TooManyHeaders);
        let Some(has_us) = tok else { return Err(MultipartError::MalformedHeader) };
        check_part_policy(name, has_us, ctl_ok, self.config.strict_no_underscores, self.config.max_header_name)?;
        let line_len = name.len().saturating_add(2).saturating_add(val_len);
        bail_if!(line_len > self.config.inner.max_part_header_line, MultipartError::HeaderLineTooLong);
        let wire_line = line_len.saturating_add(2);
        budget[1] = budget[1].saturating_add(wire_line);
        bail_if!(budget[1] > self.config.inner.max_header_bytes_per_part, MultipartError::HeaderBytesTooLarge);
        budget[2] = budget[2].saturating_add(wire_line);
        bail_if!(budget[2] > self.config.inner.max_total_header_bytes, MultipartError::HeaderBytesTooLarge);
        Ok(())
    }
    #[inline(always)]
    fn commit_part(&mut self, budget: [usize; 3]) {
        self.total_header_bytes = budget[2];
        self.cur_part_body = 0;
    }
    #[inline(always)]
    fn check_body(&self, len: u64) -> Result<(u64, u64), MultipartError> {
        let next_part = self.cur_part_body.checked_add(len).ok_or(MultipartError::PartBodyTooLarge)?;
        bail_if!(next_part > self.config.inner.max_part_body, MultipartError::PartBodyTooLarge);
        let next_total = self.total_body_bytes.checked_add(len).ok_or(MultipartError::TotalBodyTooLarge)?;
        bail_if!(next_total > self.config.inner.max_total_body, MultipartError::TotalBodyTooLarge);
        Ok((next_part, next_total))
    }
    #[inline(always)]
    fn commit_body(&mut self, (next_part, next_total): (u64, u64)) {
        (self.cur_part_body, self.total_body_bytes) = (next_part, next_total);
    }
    #[inline]
    fn check_and_commit_stream_chunk(&mut self, prev_part_bytes: u64, reserved_bytes: u64, chunk_len: u64) -> Result<(), MultipartError> {
        let next_part = prev_part_bytes.checked_add(chunk_len).ok_or(MultipartError::PartBodyTooLarge)?;
        bail_if!(next_part > self.config.inner.max_part_body, MultipartError::PartBodyTooLarge);
        let prev_excess = prev_part_bytes.saturating_sub(reserved_bytes);
        let next_excess = next_part.saturating_sub(reserved_bytes);
        let delta_total = next_excess - prev_excess;
        if delta_total > 0 {
            let next_total = self.total_body_bytes.checked_add(delta_total).ok_or(MultipartError::TotalBodyTooLarge)?;
            bail_if!(next_total > self.config.inner.max_total_body, MultipartError::TotalBodyTooLarge);
            self.total_body_bytes = next_total;
        }
        Ok(())
    }
    #[inline(always)]
    fn reset(&mut self) {
        (self.total_header_bytes, self.cur_part_body, self.total_body_bytes) = (0, 0, 0);
    }
}
impl MultipartPolicyConfig for SecureMultipartEncodePolicy {
    type Config = SecureMultipartConfig;
    #[inline(always)]
    fn max_boundary_len(config: SecureMultipartConfig) -> usize {
        config.inner.max_boundary_len
    }
    #[inline(always)]
    fn from_config(config: SecureMultipartConfig, boundary_valid: bool) -> Self {
        Self::new(config, boundary_valid)
    }
    #[inline(always)]
    fn config(&self) -> SecureMultipartConfig {
        self.config
    }
}

#[doc = "Policy-enforcing streaming multipart encoder backed by [`MultipartEncoder`]."]
#[repr(transparent)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureMultipartEncoder(MultipartEncoder<SecureMultipartEncodePolicy>);
impl SecureMultipartEncoder {
    #[doc = "Creates a new hardened multipart encoder after validating `boundary` against `config`."]
    #[inline]
    pub fn new(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        Ok(Self(MultipartEncoder::with_policy(boundary, config.inner.max_boundary_len, SecureMultipartEncodePolicy::new(config, true))?))
    }
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 caller-supplied CSPRNG bytes."]
    #[inline]
    pub const fn from_random_bytes(bytes: [u8; 30], config: SecureMultipartConfig) -> Self {
        Self(MultipartEncoder::from_random_bytes_with_policy(bytes, SecureMultipartEncodePolicy::new(config, config.inner.max_boundary_len >= 60)))
    }
    #[doc = "Creates a new hardened multipart encoder with a 60-character lowercase hex RFC 2046 boundary derived from 30 caller-supplied CSPRNG bytes, eagerly returning `Err(MultipartError::InvalidBoundary)` if `max_boundary_len < 60`."]
    #[inline]
    pub const fn try_from_random_bytes(bytes: [u8; 30], config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        if config.inner.max_boundary_len < 60 {
            return Err(MultipartError::InvalidBoundary);
        }
        Ok(Self::from_random_bytes(bytes, config))
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new hardened multipart encoder with a random 60-character lowercase hex boundary."]
    #[inline]
    pub fn with_random_boundary(config: SecureMultipartConfig) -> Self {
        Self(MultipartEncoder::with_random_boundary_and_policy(SecureMultipartEncodePolicy::new(config, config.inner.max_boundary_len >= 60)))
    }
    #[cfg(feature = "std")]
    #[doc = "Creates a new hardened multipart encoder with a random 60-character lowercase hex boundary, eagerly returning `Err(MultipartError::InvalidBoundary)` if `max_boundary_len < 60`."]
    #[inline]
    pub fn try_with_random_boundary(config: SecureMultipartConfig) -> Result<Self, MultipartError> {
        if config.inner.max_boundary_len < 60 {
            return Err(MultipartError::InvalidBoundary);
        }
        Ok(Self::with_random_boundary(config))
    }
    #[doc = "Returns the validated boundary bytes."]
    #[inline(always)]
    pub const fn boundary(&self) -> &[u8] {
        self.0.boundary()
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
    #[doc = "Consumes this encoder and returns the underlying policy-parameterized [`MultipartEncoder`]."]
    #[inline(always)]
    pub const fn into_inner(self) -> MultipartEncoder<SecureMultipartEncodePolicy> {
        self.0
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`SecureMultipartWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> SecureMultipartWriter<W> {
        MultipartWriter::from_encoder(writer, self)
    }
}
crate::impl_newtype_deref!(SecureMultipartEncoder => MultipartEncoder<SecureMultipartEncodePolicy>);
impl MultipartStreamEncoder for SecureMultipartEncoder {
    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        self.0.boundary()
    }
    #[inline(always)]
    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        self.0.wire_written()
    }
    #[inline(always)]
    fn content_type_len(&self) -> usize {
        self.0.content_type_len()
    }
    #[inline(always)]
    fn write_content_type<S: marbhttp_body::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, MultipartError> {
        self.0.write_content_type(out)
    }
    #[inline(always)]
    fn start_part<'a, S: marbhttp_body::ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> {
        self.0.start_part(headers, out)
    }
    #[inline(always)]
    fn start_form_part<'a, S: marbhttp_body::ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.0.start_form_part(name, filename, content_type, extra_headers, out)
    }
    #[inline(always)]
    fn start_form_part_escaped<'a, S: marbhttp_body::ByteSink + ?Sized>(
        &mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.0.start_form_part_escaped(name, filename, content_type, extra_headers, out)
    }
    #[inline(always)]
    fn start_form_part_utf8<'a, S: marbhttp_body::ByteSink + ?Sized>(
        &mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S,
    ) -> Result<usize, MultipartError> {
        self.0.start_form_part_utf8(name, filename_utf8, content_type, extra_headers, out)
    }
    #[inline(always)]
    fn start_byterange_part<S: marbhttp_body::ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, MultipartError> {
        self.0.start_byterange_part(content_type, start, end, total, out)
    }
    #[inline(always)]
    fn write_body<S: marbhttp_body::ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, MultipartError> {
        self.0.write_body(data, out)
    }
    #[inline(always)]
    fn finish<S: marbhttp_body::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, MultipartError> {
        self.0.finish(out)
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
#[doc = "Policy-checked pull-based streaming multipart `Body` produced by [`SecureMultipartBodyBuilder::build`]."]
pub type MultipartBody<E = core::convert::Infallible> = marbhttp_body::multipart::MultipartBody<E, SecureMultipartEncodePolicy>;
#[cfg(feature = "alloc")]
#[doc = "Policy-checked pull-based streaming multipart `Body` builder enforcing [`SecureMultipartConfig`] on boundaries, part counts, headers, and streaming body budgets."]
pub type SecureMultipartBodyBuilder<E = core::convert::Infallible> = marbhttp_body::multipart::MultipartBodyBuilder<E, SecureMultipartEncodePolicy>;
#[cfg(feature = "alloc")]
#[doc = "Alias for [`SecureMultipartBodyBuilder`], ensuring `marbhttp_body_secure::MultipartBodyBuilder` always enforces [`SecureMultipartConfig`] policy rules."]
pub type MultipartBodyBuilder<E = core::convert::Infallible> = SecureMultipartBodyBuilder<E>;
#[cfg(feature = "alloc")]
#[doc = "Pull-based `no_std + alloc` streaming multipart field reader over any [`marbhttp_body::Body`] backed by [`SecureMultipartDecoder`]."]
pub type SecureBodyMultipart<B, const BUF: usize = 8192> = BodyMultipart<B, SecureMultipartDecoder, BUF>;
#[cfg(feature = "alloc")]
#[doc = "Streaming handle to one multipart part yielded by [`SecureBodyMultipart::next_field`]."]
pub type SecureBodyMultipartField<'a, B, const BUF: usize = 8192> = BodyMultipartField<'a, B, SecureMultipartDecoder, BUF>;
