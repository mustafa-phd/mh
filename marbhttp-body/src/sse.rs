//! Zero-copy, stack-allocated, `no_std` streaming pull Server-Sent Events (`text/event-stream`) codec (WHATWG HTML Living Standard §9.2).
//!
//! ```rust
//! use marbhttp_body::{SliceSink, sse::{SseConfig, SseDecoder, SseEncoder, SseStep}};
//! let (mut buf, mut enc) = ([0u8; 64], SseEncoder::new());
//! let mut sink = SliceSink::new(&mut buf);
//! enc.data(b"hi", &mut sink).unwrap(); enc.end_event(&mut sink).unwrap();
//! let mut dec = SseDecoder::new(SseConfig::new());
//! assert_eq!(dec.step(sink.as_slice()), Ok(SseStep::Data { data: b"hi", consumed: 9 }));
//! ```

use marbhttp_header_secure::{
    _swar::{word_has_mask, write_u64_sink},
    bail_if,
    binary_http::write_atomic,
    compact_items, doc_struct_enum, parse_content_length, ByteSink, SinkOverflow, SliceSink,
};

use crate::{find_byte_simd, find_eol_simd, find_simd_swar};

compact_items! {
    define_body_error!(#[doc = "Errors returned by Server-Sent Events (`text/event-stream`) decoders and encoders."] SseError { LineTooLong => "SSE line exceeds maximum byte length", TooManyFields => "SSE event exceeds maximum field count", EventTooLarge => "SSE event exceeds maximum byte budget", CommentTooLarge => "SSE comment exceeds maximum byte budget", StreamTooLarge => "SSE stream exceeds maximum total byte budget", InvalidField => "invalid character in SSE field", SinkOverflow => "destination byte sink overflow" });
    define_config_builders!(#[doc = "Limits for streaming Server-Sent Events (`text/event-stream`) decoding."] SseConfig {
        max_line_bytes: usize = 64 * 1024 => with_max_line_bytes : "Maximum byte length of a single SSE line excluding line terminator (default: 64 KiB).",
        max_fields_per_event: usize = 256 => with_max_fields_per_event : "Maximum number of field lines per SSE event (default: 256).",
        max_event_bytes: usize = 256 * 1024 => with_max_event_bytes : "Maximum cumulative field bytes per SSE event (default: 256 KiB).",
        max_comment_bytes: usize = 64 * 1024 => with_max_comment_bytes : "Maximum cumulative comment bytes between dispatches (default: 64 KiB).",
        max_stream_bytes: u64 = u64::MAX => with_max_stream_bytes : "Maximum cumulative wire bytes across the entire SSE stream (default: unlimited).",
    });
    doc_struct_enum!(#[doc = "One explicit-advance pull step from [`SseDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SseStep<'a> {
        Data => "One `data` field line." { data: &'a [u8] => "Field value bytes (at most one leading ASCII space stripped after `:`).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        EventType => "One `event` field line." { event: &'a [u8] => "Event type value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Id => "One validated `id` field line (NUL-free)." { id: &'a [u8] => "Event ID value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Retry => "One valid ASCII decimal `retry` field line." { millis: u64 => "Reconnection time in milliseconds.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Comment => "One `:...` comment line." { comment: &'a [u8] => "Comment bytes following the leading `:`.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Dispatch => "Blank line terminating the current event and requesting dispatch." { consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
    });
    type SE = SseError; type SS<'a> = SseStep<'a>;
    impl From<SinkOverflow> for SE { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }
    #[inline(always)] fn has_cr_lf_or_nul(s: &[u8]) -> bool { let mut i = find_simd_swar(s, |b| (b == 0) | (b == b'\r') | (b == b'\n'), |w| word_has_mask(w, 0) | word_has_mask(w, b'\r') | word_has_mask(w, b'\n')); while i < s.len() { let b = s[i]; if b == 0 || b == b'\r' || b == b'\n' { return true; } i += 1; } false }
    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum SseState { Start, Line, Errored }
    #[doc = "Stack-allocated, zero-copy streaming pull decoder for Server-Sent Events (`text/event-stream`) per WHATWG HTML Living Standard §9.2."] #[derive(Clone, Debug)] pub struct SseDecoder { state: SseState, latched_err: u8, skip_lf: bool, line_scanned: usize, event_fields: usize, event_bytes: usize, comment_bytes: usize, total_bytes: u64, config: SseConfig }
    impl SseDecoder {
        #[doc = "Creates a new streaming SSE decoder enforcing `config`."] #[inline(always)] pub const fn new(config: SseConfig) -> Self { Self { config, state: SseState::Start, latched_err: 0, skip_lf: false, line_scanned: 0, event_fields: 0, event_bytes: 0, comment_bytes: 0, total_bytes: 0 } } #[doc = "Resets the decoder for reuse while preserving configuration."] #[inline] pub fn reset(&mut self) { *self = Self::new(self.config); }
        #[doc = "Returns a copy of the decoder's configuration."] #[inline(always)] pub const fn config(&self) -> SseConfig { self.config } #[doc = "Returns cumulative wire bytes consumed so far."] #[inline(always)] pub const fn total_bytes(&self) -> u64 { self.total_bytes }
        #[doc = "Returns field count accumulated in the current pending event."] #[inline(always)] pub const fn event_fields(&self) -> usize { self.event_fields } #[doc = "Returns field byte count accumulated in the current pending event."] #[inline(always)] pub const fn event_bytes(&self) -> usize { self.event_bytes }
        #[cold] #[inline(never)] fn fail(&mut self, err: SE) -> SE { (self.state, self.latched_err, self.line_scanned) = (SseState::Errored, err._to_u8(), 0); err }
        #[cold] #[inline(never)] fn latched(&self) -> SE { SE::_from_u8(self.latched_err).unwrap_or(SE::InvalidField) }
        #[inline(always)] fn charge_stream(&mut self, n: usize) -> Result<(), SE> { let next = self.total_bytes.saturating_add(n as u64); if next > self.config.max_stream_bytes { return Err(self.fail(SE::StreamTooLarge)); } self.total_bytes = next; Ok(()) }
        #[doc = "Advances SSE decoding on `buf`, yielding the next [`SseStep`] and exact wire bytes consumed."] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SS<'a>, SE> {
            if matches!(self.state, SseState::Errored) { return Err(self.latched()); } let mut pos = 0usize;
            if matches!(self.state, SseState::Start) { if buf.is_empty() { return Ok(SS::Incomplete { consumed: 0 }); } else if buf[0] == 0xEF { if buf.len() < 3 { return Ok(if buf.len() == 2 && buf[1] != 0xBB { self.state = SseState::Line; self.step_lines(buf, 0)? } else { SS::Incomplete { consumed: 0 } }); } else if buf[1] == 0xBB && buf[2] == 0xBF { self.charge_stream(3)?; pos = 3; } } self.state = SseState::Line; } self.step_lines(buf, pos) }
        #[inline] fn step_lines<'a>(&mut self, buf: &'a [u8], mut pos: usize) -> Result<SS<'a>, SE> { loop {
            if self.skip_lf { if pos >= buf.len() { return Ok(SS::Incomplete { consumed: pos }); } self.skip_lf = false; if buf[pos] == b'\n' { self.charge_stream(1)?; pos += 1; } }
            if pos >= buf.len() { return Ok(SS::Incomplete { consumed: pos }); } let rem = &buf[pos..]; if self.line_scanned > rem.len() { self.line_scanned = 0; }
            let scan_lim = rem.len().min(self.config.max_line_bytes.saturating_add(1));
            let eol = match find_eol_simd(&rem[self.line_scanned..scan_lim]) {
                Some(rel) => { let e = self.line_scanned + rel; self.line_scanned = 0; e }
                None => {
                    if rem.len() > self.config.max_line_bytes { return Err(self.fail(SE::LineTooLong)); }
                    if self.total_bytes.saturating_add(rem.len() as u64) > self.config.max_stream_bytes { return Err(self.fail(SE::StreamTooLarge)); }
                    if rem[0] == b':' { if self.comment_bytes.saturating_add(rem.len() - 1) > self.config.max_comment_bytes { return Err(self.fail(SE::CommentTooLarge)); } }
                    else if self.event_bytes.saturating_add(rem.len()) > self.config.max_event_bytes { return Err(self.fail(SE::EventTooLarge)); }
                    self.line_scanned = rem.len(); return Ok(SS::Incomplete { consumed: pos });
                }
            };
            if eol > self.config.max_line_bytes { return Err(self.fail(SE::LineTooLong)); }
            let (line, term) = (&rem[..eol], if rem[eol] == b'\r' { if eol + 1 < rem.len() { 1 + usize::from(rem[eol + 1] == b'\n') } else { self.skip_lf = true; 1 } } else { 1 });
            self.charge_stream(eol + term)?; pos += eol + term;
            if line.is_empty() { (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0); return Ok(SS::Dispatch { consumed: pos }); }
            if line[0] == b':' { let c = &line[1..]; let nc = self.comment_bytes.saturating_add(c.len()); if nc > self.config.max_comment_bytes { return Err(self.fail(SE::CommentTooLarge)); } self.comment_bytes = nc; return Ok(SS::Comment { comment: c, consumed: pos }); }
            if self.event_fields >= self.config.max_fields_per_event { return Err(self.fail(SE::TooManyFields)); }
            let nev = self.event_bytes.saturating_add(line.len()); if nev > self.config.max_event_bytes { return Err(self.fail(SE::EventTooLarge)); } (self.event_fields, self.event_bytes) = (self.event_fields + 1, nev);
            if line.first_chunk::<5>() == Some(b"data:") { let v = &line[5..]; return Ok(SS::Data { data: v.strip_prefix(b" ").unwrap_or(v), consumed: pos }); } let (field, val) = match line[..line.len().min(6)].iter().position(|&b| b == b':') { Some(c) => (&line[..c], line[c + 1..].strip_prefix(b" ").unwrap_or(&line[c + 1..])), None => (line, b"".as_slice()) };
            match field { b"data" => return Ok(SS::Data { data: val, consumed: pos }), b"event" => return Ok(SS::EventType { event: val, consumed: pos }), b"id" => return if find_byte_simd(val, 0).is_some() { Err(self.fail(SE::InvalidField)) } else { Ok(SS::Id { id: val, consumed: pos }) }, b"retry" => if let Some(millis) = parse_content_length(val) { return Ok(SS::Retry { millis, consumed: pos }); } _ => {} } } }
        #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete trailing line without a newline is discarded)."] #[inline] pub fn finish_eof(&mut self) -> Result<(), SE> { if matches!(self.state, SseState::Errored) { Err(self.latched()) } else { Ok(()) } } }
    #[inline(always)] fn write_prefixed_line<S: ByteSink + ?Sized>(prefix: &[u8], val: &[u8], out: &mut S) -> Result<(), SE> { let total = prefix.len().checked_add(val.len()).and_then(|n| n.checked_add(1)).ok_or(SE::SinkOverflow)?; if let Some(dst) = out.try_claim_slice(total) { dst[..prefix.len()].copy_from_slice(prefix); dst[prefix.len()..total - 1].copy_from_slice(val); dst[total - 1] = b'\n'; return Ok(()); } out.reserve(total); out.try_extend_from_slice(prefix)?; out.try_extend_from_slice(val)?; out.try_push(b'\n')?; Ok(()) }
    #[doc = "Stack-allocated, injection-safe Server-Sent Events (`text/event-stream`) encoder targeting any [`ByteSink`]."] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct SseEncoder { wire_written: u64 }
    impl SseEncoder {
        #[doc = "Creates a new SSE encoder."] #[inline(always)] pub const fn new() -> Self { Self { wire_written: 0 } } #[doc = "Resets the encoder for a new stream."] #[inline(always)] pub fn reset(&mut self) { self.wire_written = 0; } #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
        #[inline] fn record(&mut self, n: usize) -> usize { self.wire_written = self.wire_written.saturating_add(n as u64); n } #[inline] fn write_single<S: ByteSink + ?Sized>(&mut self, prefix: &[u8], val: &[u8], out: &mut S) -> Result<usize, SE> { bail_if!(has_cr_lf_or_nul(val), SE::InvalidField); let n = write_atomic(out, |out| write_prefixed_line(prefix, val, out))?; Ok(self.record(n)) }
        #[inline(always)] fn data_inner<const CHECK: bool, S: ByteSink + ?Sized>(&mut self, data: &[u8], cfg: Option<&SseConfig>, event_fields: &mut usize, event_bytes: &mut usize, out: &mut S) -> Result<usize, SE> {
            let (mut fields, mut ev_bytes, mut wire) = (*event_fields, *event_bytes, 0usize);
            let n = write_atomic(out, |out| -> Result<(), SE> { let (mut rem, mut eol) = (data, find_eol_simd(data)); if eol.is_some() { out.reserve(data.len().saturating_add(16)); } loop { let seg = eol.map_or(rem, |i| &rem[..i]); if CHECK && let Some(cfg) = cfg { let line_len = if seg.is_empty() { 5 } else { 6usize.saturating_add(seg.len()) }; bail_if!(line_len > cfg.max_line_bytes, SE::LineTooLong); bail_if!(fields >= cfg.max_fields_per_event, SE::TooManyFields); ev_bytes = ev_bytes.saturating_add(line_len); bail_if!(ev_bytes > cfg.max_event_bytes, SE::EventTooLarge); wire = wire.saturating_add(line_len + 1); bail_if!(self.wire_written.saturating_add(wire as u64) > cfg.max_stream_bytes, SE::StreamTooLarge); fields += 1; }
                if seg.is_empty() { out.try_extend_from_slice(b"data:\n")?; } else { write_prefixed_line(b"data: ", seg, out)?; } let Some(i) = eol else { return Ok(()) }; rem = &rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..]; eol = find_eol_simd(rem); } })?;
            if CHECK { (*event_fields, *event_bytes) = (fields, ev_bytes); } Ok(self.record(n)) }
        #[doc(hidden)] #[inline] pub fn data_checked<S: ByteSink + ?Sized>(&mut self, data: &[u8], cfg: &SseConfig, event_fields: &mut usize, event_bytes: &mut usize, out: &mut S) -> Result<usize, SE> { self.data_inner::<true, _>(data, Some(cfg), event_fields, event_bytes, out) } #[doc = "Writes a `data:` payload, safely splitting multi-line input on `\\r\\n`, `\\n`, and `\\r` across separate `data:` lines."] pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SE> { let (mut f, mut b) = (0, 0); self.data_inner::<false, _>(data, None, &mut f, &mut b, out) }
        #[doc = "Writes an `event: <type>\\n` line, rejecting CR, LF, and NUL injection."] #[inline] pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SE> { self.write_single(b"event: ", event_type, out) } #[doc = "Writes an `id: <id>\\n` line, rejecting CR, LF, and NUL injection."] #[inline] pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SE> { self.write_single(b"id: ", id, out) }
        #[doc = "Writes a `retry: <millis>\\n` line."] #[inline] pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SE> { let mut tmp = [0u8; 20]; let mut s = SliceSink::new(&mut tmp); let _ = write_u64_sink(millis, &mut s); self.write_single(b"retry: ", s.as_slice(), out) } #[doc = "Writes a `: <text>\\n` comment line, rejecting CR, LF, and NUL injection."] #[inline] pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SE> { if text.is_empty() { self.keep_alive(out) } else { self.write_single(b": ", text, out) } }
        #[doc = "Writes a keep-alive ping comment (`:\\n`)."] #[inline] pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> { out.try_extend_from_slice(b":\n")?; Ok(self.record(2)) } #[doc = "Writes the blank event-dispatch line (`\\n`)."] #[inline] pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> { out.try_push(b'\n')?; Ok(self.record(1)) } }
}
