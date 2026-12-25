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
    byteranges_wire_len, decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, validate_boundary, ContentDisposition, FieldRule, FormPartSpec, MultipartConfig,
    MultipartError, MultipartFieldRules, MultipartStep, MultipartStreamDecoder, MAX_BOUNDARY_LEN,
};
#[cfg(feature = "alloc")]
pub use marbhttp_body::multipart::{collect_multipart_bounded, CollectedPart};
use marbhttp_body::multipart::{MultipartDecoder, MultipartEncoder};
#[cfg(feature = "std")]
pub use marbhttp_body::multipart::{MultipartField, MultipartReadError, MultipartReader};
use marbhttp_header_secure::{bail_if, compact_items, ByteSink};

compact_items! {
    #[doc = "Hardened streaming multipart decoding configuration enforcing strict CRLF and conservative DoS caps."] #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct SecureMultipartConfig { #[doc = "Underlying multipart decoder limits (`strict_crlf` is always `true`)."] pub inner: MultipartConfig, #[doc = "Reject underscores `_` in part header names (default: `true`)."] pub strict_no_underscores: bool, #[doc = "Maximum byte length of a single part header name (default: `256`)."] pub max_header_name: usize }
    impl SecureMultipartConfig {
        #[doc = "Creates a new hardened configuration with conservative caps and strict CRLF enforcement."] #[inline(always)] pub const fn new() -> Self { Self { inner: MultipartConfig::new().with_max_parts(256).with_max_part_headers(32).with_max_part_header_line(4096).with_max_header_bytes_per_part(8192).with_max_total_header_bytes(32 * 1024).with_max_part_body(16 * 1024 * 1024).with_max_total_body(32 * 1024 * 1024).with_max_preamble_bytes(1024).with_max_epilogue_bytes(1024).with_strict_crlf(true), strict_no_underscores: true, max_header_name: 256 } }
        #[doc = "Sets the underlying [`MultipartConfig`] limits while keeping `strict_crlf = true`."] #[inline(always)] pub const fn with_limits(mut self, limits: MultipartConfig) -> Self { (self.inner = limits.with_strict_crlf(true), self).1 } #[doc = "Configures whether underscores `_` are rejected in part header names."] #[inline(always)] pub const fn with_strict_no_underscores(mut self, strict: bool) -> Self { (self.strict_no_underscores = strict, self).1 } #[doc = "Configures the maximum byte length of a single part header name."] #[inline(always)] pub const fn with_max_header_name(mut self, max_header_name: usize) -> Self { (self.max_header_name = max_header_name, self).1 } }
    impl Default for SecureMultipartConfig { #[inline(always)] fn default() -> Self { Self::new() } }
    #[inline(always)] fn check_part_policy(name: &[u8], has_us: bool, ctl_ok: bool, strict_us: bool, max_name: usize) -> Result<(), MultipartError> { bail_if!(name.len() > max_name || !ctl_ok || (has_us && (strict_us || crate::matches_obfuscated(name, crate::OBF_FRAMING))), MultipartError::ForbiddenHeader); Ok(()) }
    #[doc = "Policy-enforcing streaming multipart decoder delegating to [`MultipartDecoder`]."] #[derive(Clone, Debug)] pub struct SecureMultipartDecoder { inner: MultipartDecoder, max_header_name: usize, strict_no_underscores: bool, latched: Option<MultipartError> }
    impl SecureMultipartDecoder {
        #[inline(always)] fn wrap(inner: MultipartDecoder, config: SecureMultipartConfig) -> Self { Self { inner, max_header_name: config.max_header_name, strict_no_underscores: config.strict_no_underscores, latched: None } }
        #[doc = "Creates a new hardened multipart decoder for `boundary` and `config`."] pub fn new(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, MultipartError> { Ok(Self::wrap(MultipartDecoder::new(boundary, config.inner.with_strict_crlf(true))?, config)) }
        #[doc = "Extracts and strictly validates the `boundary` parameter from a `Content-Type: multipart/...` header and constructs a hardened decoder."] pub fn from_content_type(content_type: &[u8], config: SecureMultipartConfig) -> Result<Self, MultipartError> { Ok(Self::wrap(MultipartDecoder::from_content_type(content_type, config.inner.with_strict_crlf(true))?, config)) }
        #[doc = "Resets the decoder for reuse while preserving boundary and policy."] #[inline] pub fn reset(&mut self) { self.inner.reset(); self.latched = None; } #[doc = "Returns a copy of the effective underlying [`MultipartConfig`] limits."] #[inline(always)] pub const fn config(&self) -> MultipartConfig { self.inner.config() } #[doc = "Returns a copy of the full [`SecureMultipartConfig`] policy."] #[inline(always)] pub const fn secure_config(&self) -> SecureMultipartConfig { SecureMultipartConfig { inner: self.inner.config(), strict_no_underscores: self.strict_no_underscores, max_header_name: self.max_header_name } }
        #[doc = "Configures optional per-field size limits and field-name allowlist (zero-cost when unset)."] #[inline(always)] pub const fn with_field_rules(mut self, rules: MultipartFieldRules<'static>) -> Self { (self.inner = self.inner.with_field_rules(rules), self).1 } #[doc = "Replaces or clears optional per-field size limits and field-name allowlist."] #[inline(always)] pub fn set_field_rules(&mut self, rules: Option<MultipartFieldRules<'static>>) { self.inner.set_field_rules(rules); }
        #[inline(always)] fn finish_step<'a>(&mut self, res: Result<MultipartStep<'a>, MultipartError>) -> Result<MultipartStep<'a>, MultipartError> { let step = res?; if let MultipartStep::Header { name, .. } = step && let Err(e) = check_part_policy(name, self.inner.last_header_has_underscore(), true, self.strict_no_underscores, self.max_header_name) { self.latched = Some(e); return Err(e); } Ok(step) }
        #[doc = "Advances decoding on `buf`, enforcing part header control-byte and underscore policies."] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> { if let Some(e) = self.latched { return Err(e); } let r = self.inner.step(buf); self.finish_step(r) }
        #[doc = "Advances decoding on `buf` while enforcing runtime-scoped `rules` and part header security policies."] pub fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MultipartStep<'a>, MultipartError> { if let Some(e) = self.latched { return Err(e); } let r = self.inner.step_with_rules(buf, rules); self.finish_step(r) }
        #[doc = "Verifies that the multipart stream reached its closing `--boundary--` before EOF."] #[inline] pub fn finish_eof(&mut self) -> Result<(), MultipartError> { if let Some(e) = self.latched { Err(e) } else { self.inner.finish_eof() } } #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."] #[inline(always)] pub const fn is_done(&self) -> bool { self.latched.is_none() && self.inner.is_done() }
        crate::delegate_methods!(inner => const boundary(&self) -> &[u8] : "Returns the validated boundary bytes."; const last_header_has_underscore(&self) -> bool : "Returns `true` if the most recently emitted part header name contained an underscore (`_`)."; const part_count(&self) -> usize : "Returns the number of parts started so far."; const total_body_bytes(&self) -> u64 : "Returns cumulative part payload bytes emitted so far.";); }
    #[doc = "Policy-enforcing streaming multipart encoder delegating to [`MultipartEncoder`]."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureMultipartEncoder { inner: MultipartEncoder, strict_no_underscores: bool, max_header_name: usize }
    impl SecureMultipartEncoder {
        #[doc = "Creates a new hardened multipart encoder for `boundary` and `config`."] pub fn new(boundary: &[u8], config: SecureMultipartConfig) -> Result<Self, MultipartError> { validate_boundary(boundary, config.inner.max_boundary_len)?; Ok(Self { inner: MultipartEncoder::new(boundary)?, strict_no_underscores: config.strict_no_underscores, max_header_name: config.max_header_name }) }
        #[inline(always)] fn policy(&self) -> impl FnMut(&[u8], bool, bool) -> Result<(), MultipartError> + use<> { let (u, m) = (self.strict_no_underscores, self.max_header_name); move |n, has_us, ok| check_part_policy(n, has_us, ok, u, m) }
        crate::delegate_methods!(inner => const boundary(&self) -> &[u8] : "Returns the validated boundary bytes."; const wire_written(&self) -> u64 : "Returns total wire bytes written so far."; const is_finished(&self) -> bool : "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."; const content_type_len(&self) -> usize : "Returns the exact byte length of the formatted `multipart/form-data; boundary=...` header value."; mut reset(&mut self) -> () : "Resets the encoder for reuse with the same boundary and policy.";);
        #[doc = "Writes the `multipart/form-data; boundary=...` `Content-Type` header value into `out`."] #[inline] pub fn write_content_type<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, MultipartError> { self.inner.write_content_type(out) }
        #[doc = "Starts a generic multipart part after validating every header against the security policy."] pub fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> { let p = self.policy(); self.inner.start_part_checked(headers, out, p) }
        #[doc = "Starts a `multipart/form-data` part after validating any extra headers against the security policy."] pub fn start_form_part<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> { let p = self.policy(); self.inner.start_form_part_checked(name, filename, content_type, extra_headers, out, p) }
        #[doc = "Starts a `multipart/form-data` part, safely escaping `\"` and `\\` in `name` and `filename`, after validating any extra headers against the security policy."] pub fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> { let p = self.policy(); self.inner.start_form_part_escaped_checked(name, filename, content_type, extra_headers, out, p) }
        #[doc = "Starts a `multipart/form-data` part emitting an RFC 8187 `filename*=UTF-8''...` parameter after validating any extra headers against the security policy."] pub fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> { let p = self.policy(); self.inner.start_form_part_utf8_checked(name, filename_utf8, content_type, extra_headers, out, p) }
        #[doc = "Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range`."] #[inline] pub fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, MultipartError> { self.inner.start_byterange_part(content_type, start, end, total, out) }
        #[doc = "Writes part payload bytes directly into `out`."] #[inline] pub fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, MultipartError> { self.inner.write_body(data, out) } #[doc = "Writes the closing `--boundary--\\r\\n` delimiter into `out`."] #[inline] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, MultipartError> { self.inner.finish(out) }
        #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/form-data` payload."] #[inline(always)] pub const fn form_data_wire_len(boundary: &[u8], parts: &[FormPartSpec<'_>]) -> Option<u64> { MultipartEncoder::form_data_wire_len(boundary, parts) } #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."] #[inline(always)] pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> { MultipartEncoder::byteranges_wire_len(boundary, content_type, total, ranges) } }
}

impl MultipartStreamDecoder for SecureMultipartDecoder {
    #[inline]
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
        SecureMultipartDecoder::step(self, buf)
    }

    #[inline]
    fn step_with_rules<'a>(&mut self, buf: &'a [u8], rules: &MultipartFieldRules<'_>) -> Result<MultipartStep<'a>, MultipartError> {
        SecureMultipartDecoder::step_with_rules(self, buf, rules)
    }

    #[inline]
    fn finish_eof(&mut self) -> Result<(), MultipartError> {
        SecureMultipartDecoder::finish_eof(self)
    }

    #[inline(always)]
    fn is_done(&self) -> bool {
        SecureMultipartDecoder::is_done(self)
    }

    #[inline(always)]
    fn boundary(&self) -> &[u8] {
        SecureMultipartDecoder::boundary(self)
    }

    #[inline(always)]
    fn part_count(&self) -> usize {
        SecureMultipartDecoder::part_count(self)
    }

    #[inline(always)]
    fn total_body_bytes(&self) -> u64 {
        SecureMultipartDecoder::total_body_bytes(self)
    }
}

#[cfg(feature = "alloc")]
impl SecureMultipartDecoder {
    /// Collects all parts from `input` into [`CollectedPart`] entries, enforcing `max_total_bytes`
    /// on cumulative collected payload bytes in addition to all security and decoder limits.
    #[inline]
    pub fn collect_bounded(&mut self, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<CollectedPart>, MultipartError> {
        collect_multipart_bounded(self, input, max_total_bytes)
    }
}

/// Streaming multipart field reader backed by [`SecureMultipartDecoder`].
#[cfg(feature = "std")]
pub type SecureMultipartReader<R, const BUF: usize = 4096> = MultipartReader<R, SecureMultipartDecoder, BUF>;

/// Streaming handle to one multipart part yielded by [`SecureMultipartReader::next_field`].
#[cfg(feature = "std")]
pub type SecureMultipartField<'a, R, const BUF: usize = 4096> = MultipartField<'a, R, SecureMultipartDecoder, BUF>;

#[cfg(feature = "std")]
impl SecureMultipartDecoder {
    /// Wraps this hardened decoder and `reader` into a [`SecureMultipartReader`].
    #[inline]
    pub fn into_reader<R, const BUF: usize>(self, reader: R) -> SecureMultipartReader<R, BUF> {
        MultipartReader::new(reader, self)
    }
}
