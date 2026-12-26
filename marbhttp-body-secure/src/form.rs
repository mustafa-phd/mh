//! Hardened streaming `application/x-www-form-urlencoded` decoder and encoder delegating to [`marbhttp_body::form`].
//!
//! ```rust
//! use marbhttp_body_secure::{SliceSink, form::{FormStep, SecureFormConfig, SecureFormDecoder, SecureFormEncoder}};
//! let (cfg, mut buf) = (SecureFormConfig::new(), [0u8; 64]);
//! let (mut enc, mut sink) = (SecureFormEncoder::new(cfg), SliceSink::new(&mut buf));
//! enc.field(b"a", b"1", &mut sink).unwrap();
//! let mut dec = SecureFormDecoder::new(cfg);
//! assert_eq!(dec.step(sink.as_slice()), Ok(FormStep::Name { data: b"a", consumed: 1 }));
//! ```

#[cfg(feature = "alloc")]
pub use marbhttp_body::form::collect_form_bounded;
pub use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormError, FormIter, FormStep, FormStreamDecoder, FormStreamEncoder};
use marbhttp_body::form::{FormDecoder, FormEncoder};
#[cfg(feature = "std")]
pub use marbhttp_body::form::{FormReadError, FormReader, FormWriteError, FormWriter};
use marbhttp_header_secure::ByteSink;

#[doc = "Hardened `application/x-www-form-urlencoded` configuration enforcing conservative DoS caps, strict `%XX` validation, and default NUL + UTF-8 checks."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureFormConfig {
    #[doc = "Underlying form decoder limits (`strict_percent` is always `true`)."]
    pub inner: FormConfig,
}
impl SecureFormConfig {
    #[doc = "Creates a new hardened configuration with conservative caps (`256` fields, `256` B names, `64` KiB values, `1` MiB total, strict `%XX`, NUL rejection, UTF-8 validation)."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            inner: FormConfig::new()
                .with_max_fields(256)
                .with_max_name_bytes(256)
                .with_max_value_bytes(64 * 1024)
                .with_max_total_bytes(1024 * 1024)
                .with_strict_percent(true)
                .with_reject_nul(true)
                .with_require_utf8(true),
        }
    }
    #[doc = "Sets the underlying [`FormConfig`] limits while keeping `strict_percent = true`."]
    #[inline(always)]
    pub const fn with_limits(mut self, limits: FormConfig) -> Self {
        self.inner = limits.with_strict_percent(true);
        self
    }
    crate::delegate_inner_builders!(
        with_max_fields(usize) : "Configures the maximum number of form fields.";
        with_max_name_bytes(usize) : "Configures the maximum decoded byte length of a single field name.";
        with_max_value_bytes(usize) : "Configures the maximum decoded byte length of a single field value.";
        with_max_total_bytes(u64) : "Configures the maximum cumulative wire bytes across the form body.";
        with_reject_nul(bool) : "Configures whether decoded NUL (`0x00`) bytes are rejected.";
        with_require_utf8(bool) : "Configures whether decoded names and values must be valid UTF-8.";
    );
}
impl Default for SecureFormConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}
crate::define_secure_decoder!(
    #[doc = "Policy-enforcing streaming `application/x-www-form-urlencoded` decoder delegating to [`FormDecoder`]."]
    SecureFormDecoder(FormDecoder, FormConfig, SecureFormConfig) {
        #[doc = "Creates a new hardened form decoder enforcing `config`."]
        #[inline(always)]
        pub const fn new(config: SecureFormConfig) -> Self {
            Self { inner: FormDecoder::new(config.inner.with_strict_percent(true)) }
        }
        #[doc = "Advances form decoding on `buf`, enforcing all security caps."]
        #[inline]
        pub fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FormStep<'a>, FormError> {
            self.inner.step(buf)
        }
        #[doc = "Signals EOF on the form stream; call until [`FormStep::End`]."]
        #[inline]
        pub fn finish(&mut self) -> Result<FormStep<'_>, FormError> {
            self.inner.finish()
        }
        crate::delegate_methods!(
            inner =>
            const is_done(&self) -> bool : "Returns `true` once [`Self::finish`] has emitted [`FormStep::End`].";
            const field_count(&self) -> usize : "Returns the number of non-empty fields started so far.";
            const total_bytes(&self) -> u64 : "Returns cumulative wire bytes consumed so far.";
            mut reset(&mut self) -> () : "Resets the decoder for reuse while preserving policy.";
        );
    }
);
#[doc = "Policy-enforcing `application/x-www-form-urlencoded` encoder delegating to [`FormEncoder`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureFormEncoder {
    inner: FormEncoder,
    config: SecureFormConfig,
}
impl SecureFormEncoder {
    #[doc = "Creates a new hardened form encoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: SecureFormConfig) -> Self {
        Self { inner: FormEncoder::new(), config }
    }
    crate::delegate_methods!(
        inner =>
        const fields_written(&self) -> usize : "Returns the number of fields written so far.";
        const wire_written(&self) -> u64 : "Returns total wire bytes written so far.";
        mut reset(&mut self) -> () : "Resets the encoder for reuse while preserving policy.";
    );
    #[doc = "Validates `(name, value)` against [`SecureFormConfig`] and encodes the pair atomically into `out`."]
    #[inline]
    pub fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FormError> {
        self.inner.field_checked(name, value, &self.config.inner, out)
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`SecureFormWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> SecureFormWriter<W> {
        FormWriter::new(writer, self)
    }
}
impl Default for SecureFormEncoder {
    #[inline(always)]
    fn default() -> Self {
        Self::new(SecureFormConfig::new())
    }
}
impl FormStreamDecoder for SecureFormDecoder {
    #[inline]
    fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FormStep<'a>, FormError> {
        self.inner.step(buf)
    }
    #[inline]
    fn finish(&mut self) -> Result<FormStep<'_>, FormError> {
        self.inner.finish()
    }
    #[inline(always)]
    fn config(&self) -> FormConfig {
        self.inner.config()
    }
    #[inline(always)]
    fn is_done(&self) -> bool {
        self.inner.is_done()
    }
}
impl FormStreamEncoder for SecureFormEncoder {
    #[inline]
    fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FormError> {
        SecureFormEncoder::field(self, name, value, out)
    }
    #[inline(always)]
    fn fields_written(&self) -> usize {
        self.inner.fields_written()
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        self.inner.wire_written()
    }
    #[inline(always)]
    fn reset(&mut self) {
        self.inner.reset()
    }
}
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Read` form field reader backed by [`SecureFormDecoder`]."]
pub type SecureFormReader<R, const BUF: usize = 4096> = FormReader<R, SecureFormDecoder, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` form field writer backed by [`SecureFormEncoder`]."]
pub type SecureFormWriter<W> = FormWriter<W, SecureFormEncoder>;
