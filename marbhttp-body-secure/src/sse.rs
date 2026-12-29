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
use marbhttp_header_secure::ByteSink;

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
impl marbhttp_body::sse::SsePolicy for SecureSseConfig {
    #[inline(always)]
    fn config(&self) -> SseConfig {
        self.inner
    }
}
#[doc = "Policy-enforcing streaming Server-Sent Events decoder backed by [`SseDecoder`]."]
pub type SecureSseDecoder = SseDecoder<SecureSseConfig>;
#[cfg(feature = "alloc")]
#[doc = "Policy-enforcing WHATWG §9.2 SSE event assembler and `Last-Event-ID` tracker backed by [`SseEventDecoder`]."]
pub type SecureSseEventDecoder = SseEventDecoder<SecureSseConfig>;
#[doc = "Stateful outbound SSE encoding policy enforcing [`SecureSseConfig`] limits."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureSseEncodePolicy {
    config: SecureSseConfig,
    event_fields: usize,
    event_bytes: usize,
    comment_bytes: usize,
}
impl SecureSseEncodePolicy {
    #[doc = "Creates a new stateful outbound SSE policy enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: SecureSseConfig) -> Self {
        Self { config, event_fields: 0, event_bytes: 0, comment_bytes: 0 }
    }
}
impl marbhttp_body::sse::SseEncodePolicy for SecureSseEncodePolicy {
    #[inline(always)]
    fn limits(&self) -> Option<SseConfig> {
        Some(self.config.inner)
    }
    #[inline(always)]
    fn counters_mut(&mut self) -> Option<(&mut usize, &mut usize, &mut usize)> {
        Some((&mut self.event_fields, &mut self.event_bytes, &mut self.comment_bytes))
    }
    #[inline(always)]
    fn reset(&mut self) {
        (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
    }
}
#[doc = "Policy-enforcing, injection-safe Server-Sent Events encoder backed by [`SseEncoder`]."]
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureSseEncoder(SseEncoder<SecureSseEncodePolicy>);
impl SecureSseEncoder {
    #[doc = "Creates a new hardened SSE encoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: SecureSseConfig) -> Self {
        Self(SseEncoder::with_policy(SecureSseEncodePolicy::new(config)))
    }
    crate::delegate_methods!(0 => const wire_written(&self) -> u64 : "Returns total wire bytes written so far."; mut reset(&mut self) -> () : "Resets the encoder for reuse while preserving policy.";);
    #[doc = "Writes a `data:` payload, splitting multi-line input and enforcing line, event, and stream limits."]
    #[inline(always)]
    pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.data(data, out)
    }
    #[doc = "Writes an `event: <type>\\n` line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.event(event_type, out)
    }
    #[doc = "Writes an `id: <id>\\n` line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.id(id, out)
    }
    #[doc = "Writes a `retry: <millis>\\n` line after validating limits."]
    #[inline(always)]
    pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SseError> {
        self.0.retry(millis, out)
    }
    #[doc = "Writes a `: <text>\\n` comment line after validating limits and rejecting CR/LF/NUL."]
    #[inline(always)]
    pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.comment(text, out)
    }
    #[doc = "Writes a keep-alive ping comment (`:\\n`) enforcing line and stream limits."]
    #[inline(always)]
    pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.0.keep_alive(out)
    }
    #[doc = "Writes the blank event-dispatch line (`\\n`) and resets per-event counters."]
    #[inline(always)]
    pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.0.end_event(out)
    }
    #[doc = "Atomically encodes a complete structured [`SseEvent`] enforcing all [`SecureSseConfig`] line, field, event, comment, and stream limits."]
    #[inline(always)]
    pub fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SseError> {
        self.0.encode_event(ev, out)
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
impl SseStreamEncoder for SecureSseEncoder {
    #[inline]
    fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.data(data, out)
    }
    #[inline]
    fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.event(event_type, out)
    }
    #[inline]
    fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.id(id, out)
    }
    #[inline]
    fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SseError> {
        self.0.retry(millis, out)
    }
    #[inline]
    fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SseError> {
        self.0.comment(text, out)
    }
    #[inline]
    fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.0.keep_alive(out)
    }
    #[inline]
    fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
        self.0.end_event(out)
    }
    #[inline]
    fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SseError> {
        self.0.encode_event(ev, out)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        self.0.wire_written()
    }
    #[inline]
    fn reset(&mut self) {
        self.0.reset()
    }
}
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Read` SSE reader backed by [`SecureSseEventDecoder`]."]
pub type SecureSseReader<R, const BUF: usize = 4096> = SseReader<R, SecureSseEventDecoder, BUF>;
#[cfg(feature = "std")]
#[doc = "Streaming `std::io::Write` SSE writer backed by [`SecureSseEncoder`]."]
pub type SecureSseWriter<W> = SseWriter<W, SecureSseEncoder>;
