//! Hardened streaming Server-Sent Events (`text/event-stream`) decoder and encoder delegating to [`marbhttp_body::sse`].

pub use marbhttp_body::sse::{SseConfig, SseError, SseStep};
use marbhttp_body::sse::{SseDecoder, SseEncoder};
use marbhttp_header_secure::{bail_if, compact_items, ByteSink};

compact_items! {
    #[doc = "Hardened Server-Sent Events (`text/event-stream`) configuration enforcing conservative DoS caps."]
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureSseConfig {
        #[doc = "Underlying SSE decoder and encoder limits."] pub inner: SseConfig,
    }
    impl SecureSseConfig {
        #[doc = "Creates a new hardened configuration with conservative caps (`8` KiB line, `64` fields/event, `64` KiB event, `4` KiB comments, `16` MiB stream)."]
        #[inline(always)] pub const fn new() -> Self {
            Self { inner: SseConfig::new().with_max_line_bytes(8192).with_max_fields_per_event(64).with_max_event_bytes(64 * 1024).with_max_comment_bytes(4096).with_max_stream_bytes(16 * 1024 * 1024) }
        }
        #[doc = "Sets the underlying [`SseConfig`] limits."] #[inline(always)] pub const fn with_limits(mut self, limits: SseConfig) -> Self { (self.inner = limits, self).1 }
        #[doc = "Configures the maximum byte length of a single SSE line."] #[inline(always)] pub const fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Self { (self.inner = self.inner.with_max_line_bytes(max_line_bytes), self).1 }
        #[doc = "Configures the maximum number of field lines per SSE event."] #[inline(always)] pub const fn with_max_fields_per_event(mut self, max_fields_per_event: usize) -> Self { (self.inner = self.inner.with_max_fields_per_event(max_fields_per_event), self).1 }
        #[doc = "Configures the maximum cumulative field bytes per SSE event."] #[inline(always)] pub const fn with_max_event_bytes(mut self, max_event_bytes: usize) -> Self { (self.inner = self.inner.with_max_event_bytes(max_event_bytes), self).1 }
        #[doc = "Configures the maximum cumulative comment bytes between dispatches."] #[inline(always)] pub const fn with_max_comment_bytes(mut self, max_comment_bytes: usize) -> Self { (self.inner = self.inner.with_max_comment_bytes(max_comment_bytes), self).1 }
        #[doc = "Configures the maximum cumulative wire bytes across the entire SSE stream."] #[inline(always)] pub const fn with_max_stream_bytes(mut self, max_stream_bytes: u64) -> Self { (self.inner = self.inner.with_max_stream_bytes(max_stream_bytes), self).1 }
    }
    impl Default for SecureSseConfig { #[inline(always)] fn default() -> Self { Self::new() } }

    #[doc = "Policy-enforcing streaming Server-Sent Events decoder delegating to [`SseDecoder`]."]
    #[derive(Clone, Debug)] pub struct SecureSseDecoder { inner: SseDecoder, config: SecureSseConfig }
    impl SecureSseDecoder {
        #[doc = "Creates a new hardened SSE decoder enforcing `config`."] #[inline(always)] pub const fn new(config: SecureSseConfig) -> Self { Self { inner: SseDecoder::new(config.inner), config } }
        #[doc = "Resets the decoder for reuse while preserving policy."] #[inline] pub fn reset(&mut self) { self.inner.reset(); }
        #[doc = "Returns a copy of the effective underlying [`SseConfig`] limits."] #[inline(always)] pub const fn config(&self) -> SseConfig { self.config.inner }
        #[doc = "Returns a copy of the full [`SecureSseConfig`] policy."] #[inline(always)] pub const fn secure_config(&self) -> SecureSseConfig { self.config }
        #[doc = "Advances SSE decoding on `buf`, enforcing all DoS caps."] #[inline] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SseStep<'a>, SseError> { self.inner.step(buf) }
        #[doc = "Checks end-of-stream state on EOF."] #[inline] pub fn finish_eof(&mut self) -> Result<(), SseError> { self.inner.finish_eof() }
        #[doc = "Returns cumulative wire bytes consumed so far."] #[inline(always)] pub const fn total_bytes(&self) -> u64 { self.inner.total_bytes() }
        #[doc = "Returns field count accumulated in the current pending event."] #[inline(always)] pub const fn event_fields(&self) -> usize { self.inner.event_fields() }
        #[doc = "Returns field byte count accumulated in the current pending event."] #[inline(always)] pub const fn event_bytes(&self) -> usize { self.inner.event_bytes() }
    }

    #[doc = "Policy-enforcing, injection-safe Server-Sent Events encoder delegating to [`SseEncoder`]."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureSseEncoder { inner: SseEncoder, config: SecureSseConfig, event_fields: usize, event_bytes: usize, comment_bytes: usize }
    impl SecureSseEncoder {
        #[doc = "Creates a new hardened SSE encoder enforcing `config`."] #[inline(always)] pub const fn new(config: SecureSseConfig) -> Self { Self { inner: SseEncoder::new(), config, event_fields: 0, event_bytes: 0, comment_bytes: 0 } }
        #[doc = "Resets the encoder for reuse while preserving policy."] #[inline] pub fn reset(&mut self) { self.inner.reset(); (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0); }
        #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.inner.wire_written() }
        #[inline] fn check_field(&self, line_len: usize, wire_add: usize) -> Result<(), SseError> {
            let c = self.config.inner;
            bail_if!(line_len > c.max_line_bytes, SseError::LineTooLong);
            bail_if!(self.event_fields >= c.max_fields_per_event, SseError::TooManyFields);
            bail_if!(self.event_bytes.saturating_add(line_len) > c.max_event_bytes, SseError::EventTooLarge);
            bail_if!(self.inner.wire_written().saturating_add(wire_add as u64) > c.max_stream_bytes, SseError::StreamTooLarge);
            Ok(())
        }
        #[doc = "Writes a `data:` payload, splitting multi-line input and enforcing line, event, and stream limits."]
        pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SseError> {
            let c = self.config.inner;
            let (mut rem, mut fields, mut ev_bytes, mut wire) = (data, self.event_fields, self.event_bytes, 0usize);
            loop {
                let eol = rem.iter().position(|&b| b == b'\r' || b == b'\n');
                let seg = match eol { Some(i) => &rem[..i], None => rem };
                let line_len = if seg.is_empty() { 5 } else { 6 + seg.len() };
                bail_if!(line_len > c.max_line_bytes, SseError::LineTooLong);
                bail_if!(fields >= c.max_fields_per_event, SseError::TooManyFields);
                ev_bytes = ev_bytes.saturating_add(line_len);
                bail_if!(ev_bytes > c.max_event_bytes, SseError::EventTooLarge);
                wire = wire.saturating_add(line_len + 1);
                bail_if!(self.inner.wire_written().saturating_add(wire as u64) > c.max_stream_bytes, SseError::StreamTooLarge);
                fields += 1;
                let Some(i) = eol else { break };
                let skip = if rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                rem = &rem[i + skip..];
            }
            let n = self.inner.data(data, out)?;
            (self.event_fields, self.event_bytes) = (fields, ev_bytes);
            Ok(n)
        }
        #[doc = "Writes an `event: <type>\\n` line after validating limits and rejecting CR/LF/NUL."]
        pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SseError> {
            let line_len = 7usize.saturating_add(event_type.len());
            self.check_field(line_len, line_len.saturating_add(1))?;
            let n = self.inner.event(event_type, out)?;
            (self.event_fields, self.event_bytes) = (self.event_fields + 1, self.event_bytes + line_len);
            Ok(n)
        }
        #[doc = "Writes an `id: <id>\\n` line after validating limits and rejecting CR/LF/NUL."]
        pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SseError> {
            let line_len = 4usize.saturating_add(id.len());
            self.check_field(line_len, line_len.saturating_add(1))?;
            let n = self.inner.id(id, out)?;
            (self.event_fields, self.event_bytes) = (self.event_fields + 1, self.event_bytes + line_len);
            Ok(n)
        }
        #[doc = "Writes a `retry: <millis>\\n` line after validating limits."]
        pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SseError> {
            let (mut d, mut v) = (1usize, millis);
            while v >= 10 { v /= 10; d += 1; }
            let line_len = 7 + d;
            self.check_field(line_len, line_len + 1)?;
            let n = self.inner.retry(millis, out)?;
            (self.event_fields, self.event_bytes) = (self.event_fields + 1, self.event_bytes + line_len);
            Ok(n)
        }
        #[doc = "Writes a `: <text>\\n` comment line after validating limits and rejecting CR/LF/NUL."]
        pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SseError> {
            let c = self.config.inner;
            let line_len = if text.is_empty() { 1 } else { 2usize.saturating_add(text.len()) };
            bail_if!(line_len > c.max_line_bytes, SseError::LineTooLong);
            let next_c = self.comment_bytes.saturating_add(text.len());
            bail_if!(next_c > c.max_comment_bytes, SseError::CommentTooLarge);
            bail_if!(self.inner.wire_written().saturating_add((line_len + 1) as u64) > c.max_stream_bytes, SseError::StreamTooLarge);
            let n = self.inner.comment(text, out)?;
            self.comment_bytes = next_c;
            Ok(n)
        }
        #[doc = "Writes a keep-alive ping comment (`:\\n`) enforcing stream limits."]
        pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
            bail_if!(self.inner.wire_written().saturating_add(2) > self.config.inner.max_stream_bytes, SseError::StreamTooLarge);
            self.inner.keep_alive(out)
        }
        #[doc = "Writes the blank event-dispatch line (`\\n`) and resets per-event counters."]
        pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SseError> {
            bail_if!(self.inner.wire_written().saturating_add(1) > self.config.inner.max_stream_bytes, SseError::StreamTooLarge);
            let n = self.inner.end_event(out)?;
            (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
            Ok(n)
        }
    }
    impl Default for SecureSseEncoder { #[inline(always)] fn default() -> Self { Self::new(SecureSseConfig::new()) } }
}
