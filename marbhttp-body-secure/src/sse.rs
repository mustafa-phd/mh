//! Hardened streaming Server-Sent Events (`text/event-stream`) decoder and encoder delegating to [`marbhttp_body::sse`].
//!
//! ```rust
//! use marbhttp_body_secure::{SliceSink, sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseStep}};
//! let (cfg, mut buf) = (SecureSseConfig::new(), [0u8; 64]);
//! let (mut enc, mut sink) = (SecureSseEncoder::new(cfg), SliceSink::new(&mut buf));
//! enc.data(b"ok", &mut sink).unwrap(); enc.end_event(&mut sink).unwrap();
//! let mut dec = SecureSseDecoder::new(cfg);
//! assert_eq!(dec.step(sink.as_slice()), Ok(SseStep::Data { data: b"ok", consumed: 9 }));
//! ```

#[cfg(feature = "alloc")]
pub use marbhttp_body::sse::{OwnedSseEvent, SseEventDecoder, SseEventStep, SseStreamDecoder};
pub use marbhttp_body::sse::{SseConfig, SseError, SseEvent, SseStep, SseStreamEncoder};
use marbhttp_body::sse::{SseDecoder, SseEncoder};
#[cfg(feature = "std")]
pub use marbhttp_body::sse::{SseReadError, SseReader, SseWriteError, SseWriter};
use marbhttp_header_secure::{bail_if, ByteSink};

#[doc = "Hardened Server-Sent Events (`text/event-stream`) configuration enforcing conservative DoS caps."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecureSseConfig {
    #[doc = "Underlying SSE decoder and encoder limits."]
    pub inner: SseConfig,
}
impl SecureSseConfig {
    #[doc = "Creates a new hardened configuration with conservative caps (`8` KiB line, `64` fields/event, `64` KiB event, `4` KiB comments, `16` MiB stream)."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { inner: SseConfig::new().with_max_line_bytes(8192).with_max_fields_per_event(64).with_max_event_bytes(64 * 1024).with_max_comment_bytes(4096).with_max_stream_bytes(16 * 1024 * 1024) }
    }
    #[doc = "Sets the underlying [`SseConfig`] limits."]
    #[inline(always)]
    pub const fn with_limits(mut self, limits: SseConfig) -> Self {
        (self.inner = limits, self).1
    }
    crate::delegate_inner_builders!(with_max_line_bytes(usize) : "Configures the maximum byte length of a single SSE line."; with_max_fields_per_event(usize) : "Configures the maximum number of field lines per SSE event."; with_max_event_bytes(usize) : "Configures the maximum cumulative field bytes per SSE event."; with_max_comment_bytes(usize) : "Configures the maximum cumulative comment bytes between dispatches."; with_max_stream_bytes(u64) : "Configures the maximum cumulative wire bytes across the entire SSE stream.";);
}
impl Default for SecureSseConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}
crate::define_secure_decoder!(#[doc = "Policy-enforcing streaming Server-Sent Events decoder delegating to [`SseDecoder`]."] SecureSseDecoder(SseDecoder, SseConfig, SecureSseConfig) {
    #[doc = "Creates a new hardened SSE decoder enforcing `config`."] #[inline(always)] pub const fn new(config: SecureSseConfig) -> Self { Self { inner: SseDecoder::new(config.inner) } }
    #[doc = "Advances SSE decoding on `buf`, enforcing all DoS caps."] #[inline] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SseStep<'a>, SseError> { self.inner.step(buf) }
    #[cfg(feature = "alloc")] #[doc = "Wraps this hardened pull decoder in a WHATWG §9.2 [`SecureSseEventDecoder`] that assembles multi-line events and tracks `Last-Event-ID`."] #[inline] pub fn into_event_decoder(self) -> SecureSseEventDecoder { SecureSseEventDecoder { inner: self.inner.into_event_decoder() } }
    crate::delegate_methods!(inner => const total_bytes(&self) -> u64 : "Returns cumulative wire bytes consumed so far."; const event_fields(&self) -> usize : "Returns field count accumulated in the current pending event."; const event_bytes(&self) -> usize : "Returns field byte count accumulated in the current pending event."; mut reset(&mut self) -> () : "Resets the decoder for reuse while preserving policy."; mut finish_eof(&mut self) -> Result<(), SseError> : "Checks end-of-stream state on EOF.";);
});
crate::define_secure_decoder!(#[cfg(feature = "alloc")] #[doc = "Policy-enforcing WHATWG §9.2 SSE event assembler and `Last-Event-ID` tracker delegating to [`SseEventDecoder`]."] SecureSseEventDecoder(SseEventDecoder, SseConfig, SecureSseConfig) {
    #[doc = "Creates a new hardened WHATWG §9.2 SSE event assembler enforcing `config`."] #[inline] pub fn new(config: SecureSseConfig) -> Self { Self { inner: SseEventDecoder::new(config.inner) } }
    #[doc = "Seeds the initial persistent `Last-Event-ID` (rejecting CR, LF, and NUL)."] #[inline] pub fn with_last_event_id(mut self, id: &[u8]) -> Result<Self, SseError> { self.inner = self.inner.with_last_event_id(id)?; Ok(self) }
    #[doc = "Returns the current persistent `Last-Event-ID` bytes."] #[inline(always)] pub fn last_event_id(&self) -> &[u8] { self.inner.last_event_id() }
    #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."] #[inline(always)] pub const fn retry(&self) -> Option<u64> { self.inner.retry() }
    #[doc = "Advances SSE event assembly on `buf`, enforcing all DoS caps."] #[inline] pub fn step(&mut self, buf: &[u8]) -> Result<SseEventStep, SseError> { self.inner.step(buf) }
    #[doc = "Advances SSE event assembly on `buf`, writing any dispatched event into `out` while reusing its buffers and returning `(dispatched, consumed)`."] #[inline] pub fn step_into(&mut self, buf: &[u8], out: &mut OwnedSseEvent) -> Result<(bool, usize), SseError> { self.inner.step_into(buf, out) }
    crate::delegate_methods!(inner => const total_bytes(&self) -> u64 : "Returns cumulative wire bytes consumed so far."; mut reset(&mut self) -> () : "Resets the assembler for reuse while preserving policy."; mut finish_eof(&mut self) -> Result<(), SseError> : "Checks end-of-stream state on EOF.";);
});
#[doc = "Policy-enforcing, injection-safe Server-Sent Events encoder delegating to [`SseEncoder`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureSseEncoder {
    inner: SseEncoder,
    config: SecureSseConfig,
    event_fields: usize,
    event_bytes: usize,
    comment_bytes: usize,
}
impl SecureSseEncoder {
    #[doc = "Creates a new hardened SSE encoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: SecureSseConfig) -> Self {
        Self { inner: SseEncoder::new(), config, event_fields: 0, event_bytes: 0, comment_bytes: 0 }
    }
    #[doc = "Resets the encoder for reuse while preserving policy."]
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset();
        (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.inner.wire_written()
    }
    #[inline(always)]
    fn check_stream(&self, add: u64) -> Result<(), SseError> {
        bail_if!(self.inner.wire_written().saturating_add(add) > self.config.inner.max_stream_bytes, SseError::StreamTooLarge);
        Ok(())
    }
    #[inline]
    fn write_checked_field(&mut self, line_len: usize, f: impl FnOnce(&mut SseEncoder) -> Result<usize, SseError>) -> Result<usize, SseError> {
        let c = self.config.inner;
        bail_if!(line_len > c.max_line_bytes, SseError::LineTooLong);
        bail_if!(self.event_fields >= c.max_fields_per_event, SseError::TooManyFields);
        bail_if!(self.event_bytes.saturating_add(line_len) > c.max_event_bytes, SseError::EventTooLarge);
        self.check_stream(line_len.saturating_add(1) as u64)?;
        let n = f(&mut self.inner)?;
        (self.event_fields, self.event_bytes) = (self.event_fields + 1, self.event_bytes + line_len);
        Ok(n)
    }
    #[inline(never)]
    fn data_dyn(&mut self, data: &[u8], out: &mut dyn ByteSink) -> Result<usize, SseError> {
        self.inner.data_checked(data, &self.config.inner, &mut self.event_fields, &mut self.event_bytes, out)
    }
    #[doc = "Writes a `data:` payload, splitting multi-line input and enforcing line, event, and stream limits."]
    #[inline(always)]
    pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.data_dyn(data, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn event_dyn(&mut self, event_type: &[u8], out: &mut dyn ByteSink) -> Result<usize, SseError> {
        self.write_checked_field(7usize.saturating_add(event_type.len()), |e| e.event(event_type, out))
    }
    #[doc = "Writes an `event: <type>\\n` line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.event_dyn(event_type, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn id_dyn(&mut self, id: &[u8], out: &mut dyn ByteSink) -> Result<usize, SseError> {
        self.write_checked_field(4usize.saturating_add(id.len()), |e| e.id(id, out))
    }
    #[doc = "Writes an `id: <id>\\n` line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.id_dyn(id, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn retry_dyn(&mut self, millis: u64, out: &mut dyn ByteSink) -> Result<usize, SseError> {
        let n = marbhttp_header_secure::_swar::u64_dec_len(millis) as usize;
        self.write_checked_field(7 + n, |e| e.retry_with_len(millis, n, out))
    }
    #[doc = "Writes a `retry: <millis>\\n` line after validating limits."]
    #[inline(always)]
    pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SseError> {
        self.retry_dyn(millis, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn comment_dyn(&mut self, text: &[u8], out: &mut dyn ByteSink) -> Result<usize, SseError> {
        let (c, line_len, comment_len) = (self.config.inner, if text.is_empty() { 1 } else { 2usize.saturating_add(text.len()) }, if text.is_empty() { 0 } else { 1usize.saturating_add(text.len()) });
        let next_c = self.comment_bytes.saturating_add(comment_len);
        bail_if!(line_len > c.max_line_bytes, SseError::LineTooLong);
        bail_if!(next_c > c.max_comment_bytes, SseError::CommentTooLarge);
        self.check_stream((line_len + 1) as u64)?;
        let n = self.inner.comment(text, out)?;
        self.comment_bytes = next_c;
        Ok(n)
    }
    #[doc = "Writes a `: <text>\\n` comment line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.comment_dyn(text, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn keep_alive_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, SseError> {
        bail_if!(1 > self.config.inner.max_line_bytes, SseError::LineTooLong);
        self.check_stream(2)?;
        self.inner.keep_alive(out)
    }
    #[doc = "Writes a keep-alive ping comment (`:\\n`) enforcing line and stream limits."]
    #[inline(always)]
    pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.keep_alive_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn end_event_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, SseError> {
        self.check_stream(1)?;
        let n = self.inner.end_event(out)?;
        (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
        Ok(n)
    }
    #[doc = "Writes the blank event-dispatch line (`\\n`) and resets per-event counters."]
    #[inline(always)]
    pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.end_event_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_event_dyn(&mut self, ev: &SseEvent<'_>, out: &mut dyn ByteSink) -> Result<usize, SseError> {
        let n = self.inner.encode_event_checked(ev, &self.config.inner, self.event_fields, self.event_bytes, self.comment_bytes, out)?;
        (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
        Ok(n)
    }
    #[doc = "Atomically encodes a complete structured [`SseEvent`] enforcing all [`SecureSseConfig`] line, field, event, comment, and stream limits."]
    #[inline(always)]
    pub fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SseError> {
        self.encode_event_dyn(ev, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`SecureSseWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> SecureSseWriter<W> {
        SseWriter::new(writer, self)
    }
}
impl Default for SecureSseEncoder {
    #[inline(always)]
    fn default() -> Self {
        Self::new(SecureSseConfig::new())
    }
}
#[cfg(feature = "alloc")]
impl SseStreamDecoder for SecureSseEventDecoder {
    #[inline]
    fn step(&mut self, buf: &[u8]) -> Result<SseEventStep, SseError> {
        self.inner.step(buf)
    }
    #[inline]
    fn step_into(&mut self, buf: &[u8], out: &mut OwnedSseEvent) -> Result<(bool, usize), SseError> {
        self.inner.step_into(buf, out)
    }
    #[inline]
    fn finish_eof(&mut self) -> Result<(), SseError> {
        self.inner.finish_eof()
    }
    #[inline(always)]
    fn last_event_id(&self) -> &[u8] {
        self.inner.last_event_id()
    }
    #[inline(always)]
    fn retry(&self) -> Option<u64> {
        self.inner.retry()
    }
    #[inline(always)]
    fn config(&self) -> SseConfig {
        self.inner.config()
    }
}
impl SseStreamEncoder for SecureSseEncoder {
    #[inline]
    fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::data(self, data, out)
    }
    #[inline]
    fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::event(self, event_type, out)
    }
    #[inline]
    fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::id(self, id, out)
    }
    #[inline]
    fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::retry(self, millis, out)
    }
    #[inline]
    fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::comment(self, text, out)
    }
    #[inline]
    fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::keep_alive(self, out)
    }
    #[inline]
    fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::end_event(self, out)
    }
    #[inline]
    fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SseError> {
        SecureSseEncoder::encode_event(self, ev, out)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        self.inner.wire_written()
    }
    #[inline]
    fn reset(&mut self) {
        SecureSseEncoder::reset(self)
    }
}
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Read` SSE reader backed by [`SecureSseEventDecoder`]."]
pub type SecureSseReader<R, const BUF: usize = 4096> = SseReader<R, SecureSseEventDecoder, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` SSE writer backed by [`SecureSseEncoder`]."]
pub type SecureSseWriter<W> = SseWriter<W, SecureSseEncoder>;
