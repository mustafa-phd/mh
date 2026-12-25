//! Hardened streaming `application/x-www-form-urlencoded` decoder and encoder delegating to [`marbhttp_body::form`].

pub use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormError, FormIter, FormStep};
use marbhttp_body::form::{FormDecoder, FormEncoder};
use marbhttp_header_secure::{bail_if, compact_items, ByteSink};

compact_items! {
    #[doc = "Hardened `application/x-www-form-urlencoded` configuration enforcing conservative DoS caps, strict `%XX` validation, and default NUL + UTF-8 checks."]
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureFormConfig { #[doc = "Underlying form decoder limits (`strict_percent` is always `true`)."] pub inner: FormConfig }
    impl SecureFormConfig {
        #[doc = "Creates a new hardened configuration with conservative caps (`256` fields, `256` B names, `64` KiB values, `1` MiB total, strict `%XX`, NUL rejection, UTF-8 validation)."]
        #[inline(always)] pub const fn new() -> Self { Self { inner: FormConfig::new().with_max_fields(256).with_max_name_bytes(256).with_max_value_bytes(64 * 1024).with_max_total_bytes(1024 * 1024).with_strict_percent(true).with_reject_nul(true).with_require_utf8(true) } }
        #[doc = "Sets the underlying [`FormConfig`] limits while keeping `strict_percent = true`."] #[inline(always)] pub const fn with_limits(mut self, limits: FormConfig) -> Self { (self.inner = limits.with_strict_percent(true), self).1 }
        crate::delegate_inner_builders!(
            with_max_fields(usize) : "Configures the maximum number of form fields.";
            with_max_name_bytes(usize) : "Configures the maximum decoded byte length of a single field name.";
            with_max_value_bytes(usize) : "Configures the maximum decoded byte length of a single field value.";
            with_max_total_bytes(u64) : "Configures the maximum cumulative wire bytes across the form body.";
            with_reject_nul(bool) : "Configures whether decoded NUL (`0x00`) bytes are rejected.";
            with_require_utf8(bool) : "Configures whether decoded names and values must be valid UTF-8.";
        );
    }
    impl Default for SecureFormConfig { #[inline(always)] fn default() -> Self { Self::new() } }

    #[doc = "Policy-enforcing streaming `application/x-www-form-urlencoded` decoder delegating to [`FormDecoder`]."]
    #[derive(Clone, Debug)] pub struct SecureFormDecoder { inner: FormDecoder, config: SecureFormConfig }
    impl SecureFormDecoder {
        #[doc = "Creates a new hardened form decoder enforcing `config`."] #[inline(always)] pub const fn new(mut config: SecureFormConfig) -> Self { config.inner = config.inner.with_strict_percent(true); Self { inner: FormDecoder::new(config.inner), config } }
        #[doc = "Resets the decoder for reuse while preserving policy."] #[inline] pub fn reset(&mut self) { self.inner.reset(); }
        #[doc = "Returns a copy of the effective underlying [`FormConfig`] limits."] #[inline(always)] pub const fn config(&self) -> FormConfig { self.config.inner }
        #[doc = "Returns a copy of the full [`SecureFormConfig`] policy."] #[inline(always)] pub const fn secure_config(&self) -> SecureFormConfig { self.config }
        #[doc = "Advances form decoding on `buf`, enforcing all security caps."] #[inline] pub fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FormStep<'a>, FormError> { self.inner.step(buf) }
        #[doc = "Signals EOF on the form stream; call until [`FormStep::End`]."] #[inline] pub fn finish(&mut self) -> Result<FormStep<'_>, FormError> { self.inner.finish() }
        #[doc = "Returns `true` once [`Self::finish`] has emitted [`FormStep::End`]."] #[inline(always)] pub const fn is_done(&self) -> bool { self.inner.is_done() }
        #[doc = "Returns the number of non-empty fields started so far."] #[inline(always)] pub const fn field_count(&self) -> usize { self.inner.field_count() }
        #[doc = "Returns cumulative wire bytes consumed so far."] #[inline(always)] pub const fn total_bytes(&self) -> u64 { self.inner.total_bytes() }
    }

    #[doc = "Policy-enforcing `application/x-www-form-urlencoded` encoder delegating to [`FormEncoder`]."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureFormEncoder { inner: FormEncoder, config: SecureFormConfig }
    impl SecureFormEncoder {
        #[doc = "Creates a new hardened form encoder enforcing `config`."] #[inline(always)] pub const fn new(config: SecureFormConfig) -> Self { Self { inner: FormEncoder::new(), config } }
        #[doc = "Resets the encoder for reuse while preserving policy."] #[inline] pub fn reset(&mut self) { self.inner.reset(); }
        #[doc = "Returns the number of fields written so far."] #[inline(always)] pub const fn fields_written(&self) -> usize { self.inner.fields_written() }
        #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.inner.wire_written() }
        #[doc = "Validates `(name, value)` against [`SecureFormConfig`] and encodes the pair atomically into `out`."]
        pub fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FormError> {
            let c = self.config.inner;
            bail_if!(self.inner.fields_written() >= c.max_fields, FormError::TooManyFields);
            bail_if!(name.len() > c.max_name_bytes, FormError::NameTooLong);
            bail_if!(value.len() > c.max_value_bytes, FormError::ValueTooLong);
            bail_if!(c.reject_nul && (name.contains(&0) || value.contains(&0)), FormError::NullByte);
            bail_if!(c.require_utf8 && (core::str::from_utf8(name).is_err() || core::str::from_utf8(value).is_err()), FormError::InvalidUtf8);
            let add = usize::from(self.inner.fields_written() > 0) + FormEncoder::encoded_len(name) + 1 + FormEncoder::encoded_len(value);
            bail_if!(self.inner.wire_written().saturating_add(add as u64) > c.max_total_bytes, FormError::TotalBytesTooLarge);
            self.inner.field(name, value, out)
        }
    }
    impl Default for SecureFormEncoder { #[inline(always)] fn default() -> Self { Self::new(SecureFormConfig::new()) } }
}
