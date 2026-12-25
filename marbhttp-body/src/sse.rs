//! Zero-copy, stack-allocated, `no_std` streaming pull Server-Sent Events (`text/event-stream`) codec (WHATWG HTML Living Standard §9.2).

use marbhttp_header_secure::{bail_if, binary_http::write_atomic, compact_items, doc_struct_enum, ByteSink, SinkOverflow};

use crate::{find_byte_simd, find_eol_simd};

define_body_error!(
    /// Errors returned by Server-Sent Events (`text/event-stream`) decoders and encoders.
    SseError {
        LineTooLong => "SSE line exceeds maximum byte length",
        TooManyFields => "SSE event exceeds maximum field count",
        EventTooLarge => "SSE event exceeds maximum byte budget",
        CommentTooLarge => "SSE comment exceeds maximum byte budget",
        StreamTooLarge => "SSE stream exceeds maximum total byte budget",
        InvalidField => "invalid character in SSE field",
        SinkOverflow => "destination byte sink overflow",
    }
);

define_config_builders!(
    /// Limits for streaming Server-Sent Events (`text/event-stream`) decoding.
    SseConfig {
        max_line_bytes: usize = 64 * 1024 => with_max_line_bytes : "Maximum byte length of a single SSE line excluding line terminator (default: 64 KiB).",
        max_fields_per_event: usize = 256 => with_max_fields_per_event : "Maximum number of field lines per SSE event (default: 256).",
        max_event_bytes: usize = 256 * 1024 => with_max_event_bytes : "Maximum cumulative field bytes per SSE event (default: 256 KiB).",
        max_comment_bytes: usize = 64 * 1024 => with_max_comment_bytes : "Maximum cumulative comment bytes between dispatches (default: 64 KiB).",
        max_stream_bytes: u64 = u64::MAX => with_max_stream_bytes : "Maximum cumulative wire bytes across the entire SSE stream (default: unlimited).",
    }
);

doc_struct_enum!(
    /// One explicit-advance pull step from [`SseDecoder::step`].
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SseStep<'a> {
        Data => "One `data` field line." { data: &'a [u8] => "Field value bytes (at most one leading ASCII space stripped after `:`).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        EventType => "One `event` field line." { event: &'a [u8] => "Event type value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Id => "One validated `id` field line (NUL-free)." { id: &'a [u8] => "Event ID value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Retry => "One valid ASCII decimal `retry` field line." { millis: u64 => "Reconnection time in milliseconds.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Comment => "One `:...` comment line." { comment: &'a [u8] => "Comment bytes following the leading `:`.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Dispatch => "Blank line terminating the current event and requesting dispatch." { consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
    }
);

compact_items! {
    type SE = SseError; type SS<'a> = SseStep<'a>;
    impl From<SinkOverflow> for SE { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }

    #[inline(always)] fn parse_ascii_u64(s: &[u8]) -> Option<u64> {
        if s.is_empty() { return None; }
        let mut acc = 0u64;
        for &b in s {
            if !b.is_ascii_digit() { return None; }
            acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        }
        Some(acc)
    }

    #[inline(always)] fn has_cr_lf_or_nul(s: &[u8]) -> bool { find_eol_simd(s).is_some() || find_byte_simd(s, 0).is_some() }

    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum SseState { Start, Line, Errored }

    #[doc = "Stack-allocated, zero-copy streaming pull decoder for Server-Sent Events (`text/event-stream`) per WHATWG HTML Living Standard §9.2."]
    #[derive(Clone, Debug)] pub struct SseDecoder {
        config: SseConfig, state: SseState, latched_err: u8, skip_lf: bool,
        event_fields: usize, event_bytes: usize, comment_bytes: usize, total_bytes: u64,
    }
    impl SseDecoder {
        #[doc = "Creates a new streaming SSE decoder enforcing `config`."] #[inline(always)] pub const fn new(config: SseConfig) -> Self {
            Self { config, state: SseState::Start, latched_err: 0, skip_lf: false, event_fields: 0, event_bytes: 0, comment_bytes: 0, total_bytes: 0 }
        }
        #[doc = "Resets the decoder for reuse while preserving configuration."] #[inline] pub fn reset(&mut self) { *self = Self::new(self.config); }
        #[doc = "Returns a copy of the decoder's configuration."] #[inline(always)] pub const fn config(&self) -> SseConfig { self.config }
        #[doc = "Returns cumulative wire bytes consumed so far."] #[inline(always)] pub const fn total_bytes(&self) -> u64 { self.total_bytes }
        #[doc = "Returns field count accumulated in the current pending event."] #[inline(always)] pub const fn event_fields(&self) -> usize { self.event_fields }
        #[doc = "Returns field byte count accumulated in the current pending event."] #[inline(always)] pub const fn event_bytes(&self) -> usize { self.event_bytes }

        #[cold] #[inline(never)] fn fail(&mut self, err: SE) -> SE { self.state = SseState::Errored; self.latched_err = err._to_u8(); err }
        #[cold] #[inline(never)] fn latched(&self) -> SE { SE::_from_u8(self.latched_err).unwrap_or(SE::InvalidField) }
        #[inline(always)] fn charge_stream(&mut self, n: usize) -> Result<(), SE> {
            let next = self.total_bytes.saturating_add(n as u64);
            if next > self.config.max_stream_bytes { return Err(self.fail(SE::StreamTooLarge)); }
            self.total_bytes = next; Ok(())
        }

        #[doc = "Advances SSE decoding on `buf`, yielding the next [`SseStep`] and exact wire bytes consumed."]
        pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SS<'a>, SE> {
            if matches!(self.state, SseState::Errored) { return Err(self.latched()); }
            let mut pos = 0usize;
            if matches!(self.state, SseState::Start) {
                if buf.is_empty() { return Ok(SS::Incomplete { consumed: 0 }); }
                if buf[0] == 0xEF {
                    if buf.len() < 3 { return Ok(if buf.len() == 2 && buf[1] != 0xBB { self.state = SseState::Line; self.step_lines(buf, 0)? } else { SS::Incomplete { consumed: 0 } }); }
                    if buf[1] == 0xBB && buf[2] == 0xBF { self.charge_stream(3)?; pos = 3; }
                }
                self.state = SseState::Line;
            }
            self.step_lines(buf, pos)
        }

        #[inline] fn step_lines<'a>(&mut self, buf: &'a [u8], mut pos: usize) -> Result<SS<'a>, SE> {
            loop {
                if self.skip_lf {
                    if pos >= buf.len() { return Ok(SS::Incomplete { consumed: pos }); }
                    self.skip_lf = false;
                    if buf[pos] == b'\n' { self.charge_stream(1)?; pos += 1; }
                }
                if pos >= buf.len() { return Ok(SS::Incomplete { consumed: pos }); }
                let rem = &buf[pos..];
                let Some(eol) = find_eol_simd(rem) else {
                    if rem.len() > self.config.max_line_bytes { return Err(self.fail(SE::LineTooLong)); }
                    return Ok(SS::Incomplete { consumed: pos });
                };
                if eol > self.config.max_line_bytes { return Err(self.fail(SE::LineTooLong)); }
                let line = &rem[..eol];
                let term_len = if rem[eol] == b'\r' {
                    if eol + 1 < rem.len() { if rem[eol + 1] == b'\n' { 2 } else { 1 } }
                    else { self.skip_lf = true; 1 }
                } else { 1 };
                let step_wire = eol + term_len;
                self.charge_stream(step_wire)?;
                pos += step_wire;
                if line.is_empty() {
                    (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
                    return Ok(SS::Dispatch { consumed: pos });
                }
                if line[0] == b':' {
                    let comment = &line[1..];
                    let next_c = self.comment_bytes.saturating_add(comment.len());
                    if next_c > self.config.max_comment_bytes { return Err(self.fail(SE::CommentTooLarge)); }
                    self.comment_bytes = next_c;
                    return Ok(SS::Comment { comment, consumed: pos });
                }
                if self.event_fields >= self.config.max_fields_per_event { return Err(self.fail(SE::TooManyFields)); }
                let next_ev = self.event_bytes.saturating_add(line.len());
                if next_ev > self.config.max_event_bytes { return Err(self.fail(SE::EventTooLarge)); }
                (self.event_fields, self.event_bytes) = (self.event_fields + 1, next_ev);
                let (field, val) = match find_byte_simd(line, b':') {
                    Some(c) => { let raw = &line[c + 1..]; (&line[..c], raw.strip_prefix(b" ").unwrap_or(raw)) }
                    None => (line, b"".as_slice()),
                };
                match field {
                    b"data" => return Ok(SS::Data { data: val, consumed: pos }),
                    b"event" => return Ok(SS::EventType { event: val, consumed: pos }),
                    b"id" => {
                        if find_byte_simd(val, 0).is_some() { return Err(self.fail(SE::InvalidField)); }
                        return Ok(SS::Id { id: val, consumed: pos });
                    }
                    b"retry" => {
                        if let Some(millis) = parse_ascii_u64(val) { return Ok(SS::Retry { millis, consumed: pos }); }
                    }
                    _ => {}
                }
            }
        }

        #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete trailing line without a newline is discarded)."]
        #[inline] pub fn finish_eof(&mut self) -> Result<(), SE> { if matches!(self.state, SseState::Errored) { Err(self.latched()) } else { Ok(()) } }
    }

    #[doc = "Stack-allocated, injection-safe Server-Sent Events (`text/event-stream`) encoder targeting any [`ByteSink`]."]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SseEncoder { wire_written: u64 }
    impl SseEncoder {
        #[doc = "Creates a new SSE encoder."] #[inline(always)] pub const fn new() -> Self { Self { wire_written: 0 } }
        #[doc = "Resets the encoder for a new stream."] #[inline(always)] pub fn reset(&mut self) { self.wire_written = 0; }
        #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
        #[inline] fn write_single<S: ByteSink + ?Sized>(&mut self, prefix: &[u8], val: &[u8], out: &mut S) -> Result<usize, SE> {
            bail_if!(has_cr_lf_or_nul(val), SE::InvalidField);
            let n = write_atomic(out, |out| { out.try_extend_from_slice(prefix)?; out.try_extend_from_slice(val)?; out.try_push(b'\n')?; Ok::<(), SE>(()) })?;
            self.wire_written = self.wire_written.saturating_add(n as u64);
            Ok(n)
        }
        #[doc = "Writes a `data:` payload, safely splitting multi-line input on `\\r\\n`, `\\n`, and `\\r` across separate `data:` lines."]
        pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SE> {
            let n = write_atomic(out, |out| {
                let mut rem = data;
                loop {
                    let Some(eol) = find_eol_simd(rem) else {
                        if rem.is_empty() { out.try_extend_from_slice(b"data:\n")?; }
                        else { out.try_extend_from_slice(b"data: ")?; out.try_extend_from_slice(rem)?; out.try_push(b'\n')?; }
                        return Ok::<(), SE>(());
                    };
                    let seg = &rem[..eol];
                    if seg.is_empty() { out.try_extend_from_slice(b"data:\n")?; }
                    else { out.try_extend_from_slice(b"data: ")?; out.try_extend_from_slice(seg)?; out.try_push(b'\n')?; }
                    let skip = if rem[eol] == b'\r' && rem.get(eol + 1) == Some(&b'\n') { 2 } else { 1 };
                    rem = &rem[eol + skip..];
                }
            })?;
            self.wire_written = self.wire_written.saturating_add(n as u64);
            Ok(n)
        }
        #[doc = "Writes an `event: <type>\\n` line, rejecting CR, LF, and NUL injection."] #[inline] pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SE> { self.write_single(b"event: ", event_type, out) }
        #[doc = "Writes an `id: <id>\\n` line, rejecting CR, LF, and NUL injection."] #[inline] pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SE> { self.write_single(b"id: ", id, out) }
        #[doc = "Writes a `retry: <millis>\\n` line."] #[inline] pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SE> {
            let (mut tmp, mut p, mut v) = ([0u8; 20], 20usize, millis);
            loop { p -= 1; tmp[p] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
            let n = write_atomic(out, |out| { out.try_extend_from_slice(b"retry: ")?; out.try_extend_from_slice(&tmp[p..])?; out.try_push(b'\n')?; Ok::<(), SE>(()) })?;
            self.wire_written = self.wire_written.saturating_add(n as u64);
            Ok(n)
        }
        #[doc = "Writes a `: <text>\\n` comment line, rejecting CR, LF, and NUL injection."] #[inline] pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SE> {
            if text.is_empty() { return self.keep_alive(out); }
            self.write_single(b": ", text, out)
        }
        #[doc = "Writes a keep-alive ping comment (`:\\n`)."] #[inline] pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
            out.try_extend_from_slice(b":\n")?; self.wire_written = self.wire_written.saturating_add(2); Ok(2)
        }
        #[doc = "Writes the blank event-dispatch line (`\\n`)."] #[inline] pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
            out.try_push(b'\n')?; self.wire_written = self.wire_written.saturating_add(1); Ok(1)
        }
    }
}
