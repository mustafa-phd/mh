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
    _swar::{u64_dec_len, word_has_mask},
    bail_if,
    binary_http::write_atomic,
    doc_struct_enum, parse_content_length, ByteSink, SinkOverflow,
};

use crate::{find_byte_simd, find_eol_simd, find_simd_swar};

define_body_error!(#[doc = "Errors returned by Server-Sent Events (`text/event-stream`) decoders and encoders."] SseError { LineTooLong => "SSE line exceeds maximum byte length", TooManyFields => "SSE event exceeds maximum field count", EventTooLarge => "SSE event exceeds maximum byte budget", CommentTooLarge => "SSE comment exceeds maximum byte budget", StreamTooLarge => "SSE stream exceeds maximum total byte budget", InvalidField => "invalid character in SSE field", SinkOverflow => "destination byte sink overflow" });
define_config_builders!(#[doc = "Limits for streaming Server-Sent Events (`text/event-stream`) decoding."] SseConfig {
    max_line_bytes: usize = 64 * 1024 => with_max_line_bytes : "Maximum byte length of a single SSE line excluding line terminator (default: 64 KiB).",
    max_fields_per_event: usize = 256 => with_max_fields_per_event : "Maximum number of field lines per SSE event (default: 256).",
    max_event_bytes: usize = 256 * 1024 => with_max_event_bytes : "Maximum cumulative field bytes per SSE event (default: 256 KiB).",
    max_comment_bytes: usize = 64 * 1024 => with_max_comment_bytes : "Maximum cumulative comment bytes between dispatches (default: 64 KiB).",
    max_stream_bytes: u64 = u64::MAX => with_max_stream_bytes : "Maximum cumulative wire bytes across the entire SSE stream (default: unlimited).",
});
doc_struct_enum!(#[doc = "One explicit-advance pull step from [`SseDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum SseStep<'a> {
    Data => "One `data` field line." { data: &'a [u8] => "Field value bytes (at most one leading ASCII space stripped after `:`).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    EventType => "One `event` field line." { event: &'a [u8] => "Event type value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Id => "One validated `id` field line (NUL-free)." { id: &'a [u8] => "Event ID value bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Retry => "One valid ASCII decimal `retry` field line." { millis: u64 => "Reconnection time in milliseconds.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Comment => "One `:...` comment line." { comment: &'a [u8] => "Comment bytes following the leading `:`.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Dispatch => "Blank line terminating the current event and requesting dispatch." { consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
});
type SE = SseError;
type SS<'a> = SseStep<'a>;
impl From<SinkOverflow> for SE {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}
#[inline(always)]
fn has_cr_lf_or_nul(s: &[u8]) -> bool {
    let mut i = find_simd_swar(s, |b| (b == 0) | (b == b'\r') | (b == b'\n'), |w| word_has_mask(w, 0) | word_has_mask(w, b'\r') | word_has_mask(w, b'\n'));
    while i < s.len() {
        if matches!(s[i], 0 | b'\r' | b'\n') {
            return true;
        }
        i += 1;
    }
    false
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SseState {
    Start,
    Line,
    Errored,
}
#[doc = "Stack-allocated, zero-copy streaming pull decoder for Server-Sent Events (`text/event-stream`) per WHATWG HTML Living Standard §9.2."]
#[derive(Clone, Debug)]
pub struct SseDecoder {
    state: SseState,
    latched_err: u8,
    skip_lf: bool,
    line_scanned: usize,
    event_fields: usize,
    event_bytes: usize,
    comment_bytes: usize,
    total_bytes: u64,
    config: SseConfig,
}
impl SseDecoder {
    #[doc = "Creates a new streaming SSE decoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: SseConfig) -> Self {
        Self { config, state: SseState::Start, latched_err: 0, skip_lf: false, line_scanned: 0, event_fields: 0, event_bytes: 0, comment_bytes: 0, total_bytes: 0 }
    }
    #[doc = "Resets the decoder for reuse while preserving configuration."]
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::new(self.config);
    }
    #[doc = "Returns a copy of the decoder's configuration."]
    #[inline(always)]
    pub const fn config(&self) -> SseConfig {
        self.config
    }
    #[doc = "Returns cumulative wire bytes consumed so far."]
    #[inline(always)]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    #[doc = "Returns field count accumulated in the current pending event."]
    #[inline(always)]
    pub const fn event_fields(&self) -> usize {
        self.event_fields
    }
    #[doc = "Returns field byte count accumulated in the current pending event."]
    #[inline(always)]
    pub const fn event_bytes(&self) -> usize {
        self.event_bytes
    }
    #[cold]
    #[inline(never)]
    fn fail(&mut self, err: SE) -> SE {
        (self.state, self.latched_err, self.line_scanned) = (SseState::Errored, err._to_u8(), 0);
        err
    }
    #[cold]
    #[inline(never)]
    fn latched(&self) -> SE {
        SE::_from_u8(self.latched_err).unwrap_or(SE::InvalidField)
    }
    #[inline(always)]
    fn charge_stream(&mut self, n: usize) -> Result<(), SE> {
        let next = self.total_bytes.saturating_add(n as u64);
        if next > self.config.max_stream_bytes {
            return Err(self.fail(SE::StreamTooLarge));
        }
        self.total_bytes = next;
        Ok(())
    }
    #[inline]
    fn prepare_start(&mut self, buf: &[u8]) -> Result<Option<usize>, SE> {
        if matches!(self.state, SseState::Errored) {
            return Err(self.latched());
        }
        let mut pos = 0usize;
        if matches!(self.state, SseState::Start) {
            match crate::check_utf8_bom(buf) {
                crate::BomCheck::Incomplete => return Ok(None),
                crate::BomCheck::Strip => {
                    self.charge_stream(3)?;
                    pos = 3;
                }
                crate::BomCheck::None => {}
            }
            self.state = SseState::Line;
        }
        Ok(Some(pos))
    }
    #[doc = "Advances SSE decoding on `buf`, yielding the next [`SseStep`] and exact wire bytes consumed."]
    #[inline]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SS<'a>, SE> {
        let Some(pos) = self.prepare_start(buf)? else {
            return Ok(SS::Incomplete { consumed: 0 });
        };
        self.step_lines(buf, pos)
    }
    #[inline]
    fn step_lines<'a>(&mut self, buf: &'a [u8], mut pos: usize) -> Result<SS<'a>, SE> {
        loop {
            if self.skip_lf {
                if pos >= buf.len() {
                    return Ok(SS::Incomplete { consumed: pos });
                }
                self.skip_lf = false;
                if buf[pos] == b'\n' {
                    self.charge_stream(1)?;
                    pos += 1;
                }
            }
            if pos >= buf.len() {
                return Ok(SS::Incomplete { consumed: pos });
            }
            let rem = &buf[pos..];
            if self.line_scanned > rem.len() {
                self.line_scanned = 0;
            }
            if self.line_scanned == 0 {
                let b0 = rem[0];
                if b0 == b'\n' || b0 == b'\r' {
                    let term = if b0 == b'\n' {
                        1
                    } else if rem.len() >= 2 {
                        1 + usize::from(rem[1] == b'\n')
                    } else {
                        self.skip_lf = true;
                        1
                    };
                    self.charge_stream(term)?;
                    pos += term;
                    (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
                    return Ok(SS::Dispatch { consumed: pos });
                }
            }
            let eol = match find_eol_simd(&rem[self.line_scanned..rem.len().min(self.config.max_line_bytes.saturating_add(1))]) {
                Some(rel) => {
                    let e = self.line_scanned + rel;
                    self.line_scanned = 0;
                    e
                }
                None => {
                    if rem.len() > self.config.max_line_bytes {
                        return Err(self.fail(SE::LineTooLong));
                    } else if self.total_bytes.saturating_add(rem.len() as u64) > self.config.max_stream_bytes {
                        return Err(self.fail(SE::StreamTooLarge));
                    } else if rem[0] == b':' {
                        if self.comment_bytes.saturating_add(rem.len() - 1) > self.config.max_comment_bytes {
                            return Err(self.fail(SE::CommentTooLarge));
                        }
                    } else if self.event_bytes.saturating_add(rem.len()) > self.config.max_event_bytes {
                        return Err(self.fail(SE::EventTooLarge));
                    }
                    self.line_scanned = rem.len();
                    return Ok(SS::Incomplete { consumed: pos });
                }
            };
            if eol > self.config.max_line_bytes {
                return Err(self.fail(SE::LineTooLong));
            }
            let (line, term) = (
                &rem[..eol],
                if rem[eol] == b'\r' {
                    if eol + 1 < rem.len() {
                        1 + usize::from(rem[eol + 1] == b'\n')
                    } else {
                        self.skip_lf = true;
                        1
                    }
                } else {
                    1
                },
            );
            self.charge_stream(eol + term)?;
            pos += eol + term;
            if line[0] == b':' {
                let c = &line[1..];
                let nc = self.comment_bytes.saturating_add(c.len());
                if nc > self.config.max_comment_bytes {
                    return Err(self.fail(SE::CommentTooLarge));
                }
                self.comment_bytes = nc;
                return Ok(SS::Comment { comment: c, consumed: pos });
            }
            if self.event_fields >= self.config.max_fields_per_event {
                return Err(self.fail(SE::TooManyFields));
            }
            let nev = self.event_bytes.saturating_add(line.len());
            if nev > self.config.max_event_bytes {
                return Err(self.fail(SE::EventTooLarge));
            }
            (self.event_fields, self.event_bytes) = (self.event_fields + 1, nev);
            match line[0] {
                b'd' if line.starts_with(b"data") => {
                    if line.len() == 4 {
                        return Ok(SS::Data { data: b"", consumed: pos });
                    } else if line[4] == b':' {
                        let v = &line[5..];
                        return Ok(SS::Data { data: v.strip_prefix(b" ").unwrap_or(v), consumed: pos });
                    }
                }
                b'e' if line.starts_with(b"event") => {
                    if line.len() == 5 {
                        return Ok(SS::EventType { event: b"", consumed: pos });
                    } else if line[5] == b':' {
                        let v = &line[6..];
                        return Ok(SS::EventType { event: v.strip_prefix(b" ").unwrap_or(v), consumed: pos });
                    }
                }
                b'i' if line.starts_with(b"id") => {
                    if line.len() == 2 {
                        return Ok(SS::Id { id: b"", consumed: pos });
                    } else if line[2] == b':' {
                        let v = &line[3..];
                        let val = v.strip_prefix(b" ").unwrap_or(v);
                        let has_nul = if val.len() < 16 { val.contains(&0) } else { find_byte_simd(val, 0).is_some() };
                        return if has_nul { Err(self.fail(SE::InvalidField)) } else { Ok(SS::Id { id: val, consumed: pos }) };
                    }
                }
                b'r' if line.starts_with(b"retry:") => {
                    let v = &line[6..];
                    if let Some(millis) = parse_content_length(v.strip_prefix(b" ").unwrap_or(v)) {
                        return Ok(SS::Retry { millis, consumed: pos });
                    }
                }
                _ => {}
            }
        }
    }
    #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete trailing line without a newline is discarded)."]
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), SE> {
        if matches!(self.state, SseState::Errored) {
            Err(self.latched())
        } else {
            Ok(())
        }
    }
    #[cfg(feature = "alloc")]
    #[doc = "Wraps this low-level pull decoder in a WHATWG §9.2 [`SseEventDecoder`] that assembles multi-line events and tracks `Last-Event-ID`."]
    #[inline]
    pub fn into_event_decoder(self) -> SseEventDecoder {
        SseEventDecoder::from_decoder(self)
    }
}
#[doc = "Zero-allocation structured Server-Sent Event builder for [`SseEncoder::encode_event`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SseEvent<'a> {
    #[doc = "Optional `event:` type bytes (defaults to `message` on the wire when `None`)."]
    pub event: Option<&'a [u8]>,
    #[doc = "Event `data:` payload bytes (multi-line payloads are automatically split across `data:` lines)."]
    pub data: &'a [u8],
    #[doc = "Optional `id:` bytes (must not contain CR, LF, or NUL)."]
    pub id: Option<&'a [u8]>,
    #[doc = "Optional `retry:` reconnection delay in milliseconds."]
    pub retry: Option<u64>,
    #[doc = "Optional leading `: <comment>` line."]
    pub comment: Option<&'a [u8]>,
}
impl<'a> SseEvent<'a> {
    #[doc = "Creates a new structured SSE event carrying `data`."]
    #[inline(always)]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { event: None, data, id: None, retry: None, comment: None }
    }
    #[doc = "Sets the `event:` type field."]
    #[inline(always)]
    pub const fn with_event(mut self, event: &'a [u8]) -> Self {
        (self.event = Some(event), self).1
    }
    #[doc = "Sets the `id:` field."]
    #[inline(always)]
    pub const fn with_id(mut self, id: &'a [u8]) -> Self {
        (self.id = Some(id), self).1
    }
    #[doc = "Sets the `retry:` reconnection time in milliseconds."]
    #[inline(always)]
    pub const fn with_retry(mut self, millis: u64) -> Self {
        (self.retry = Some(millis), self).1
    }
    #[doc = "Attaches a leading comment line."]
    #[inline(always)]
    pub const fn with_comment(mut self, comment: &'a [u8]) -> Self {
        (self.comment = Some(comment), self).1
    }
}
#[cold]
#[inline(never)]
fn write_retry_line_fallback<S: ByteSink + ?Sized>(millis: u64, n: usize, out: &mut S) -> Result<(), SE> {
    let mut tmp = [0u8; 28];
    tmp[..7].copy_from_slice(b"retry: ");
    let _ = marbhttp_header_secure::_swar::write_u64_slice(millis, &mut tmp[7..7 + n]);
    tmp[7 + n] = b'\n';
    out.try_extend_from_slice(&tmp[..8 + n])?;
    Ok(())
}
#[inline(always)]
fn write_prefixed_line<S: ByteSink + ?Sized>(prefix: &[u8], val: &[u8], out: &mut S) -> Result<(), SE> {
    let total = prefix.len().checked_add(val.len()).and_then(|n| n.checked_add(1)).ok_or(SE::SinkOverflow)?;
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        dst[..prefix.len()].copy_from_slice(prefix);
        dst[prefix.len()..total - 1].copy_from_slice(val);
        dst[total - 1] = b'\n';
        return Ok(());
    }
    out.reserve(total);
    out.try_extend_from_slice(prefix)?;
    out.try_extend_from_slice(val)?;
    out.try_push(b'\n')?;
    Ok(())
}
#[doc = "Stack-allocated, injection-safe Server-Sent Events (`text/event-stream`) encoder targeting any [`ByteSink`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SseEncoder {
    wire_written: u64,
}
impl SseEncoder {
    #[doc = "Creates a new SSE encoder."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { wire_written: 0 }
    }
    #[doc = "Resets the encoder for a new stream."]
    #[inline(always)]
    pub fn reset(&mut self) {
        self.wire_written = 0;
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }
    #[inline]
    fn record(&mut self, n: usize) -> usize {
        self.wire_written = self.wire_written.saturating_add(n as u64);
        n
    }
    #[inline]
    fn write_single<S: ByteSink + ?Sized>(&mut self, prefix: &[u8], val: &[u8], out: &mut S) -> Result<usize, SE> {
        bail_if!(has_cr_lf_or_nul(val), SE::InvalidField);
        let n = write_atomic(out, |out| write_prefixed_line(prefix, val, out))?;
        Ok(self.record(n))
    }
    #[inline]
    fn write_data_raw<const CHECK: bool, S: ByteSink + ?Sized>(
        wire_written: u64, data: &[u8], mut eol: Option<usize>, cfg: Option<&SseConfig>, counters: (&mut usize, &mut usize, &mut usize), out: &mut S,
    ) -> Result<(), SE> {
        let ((fields, ev_bytes, wire), mut rem) = (counters, data);
        if eol.is_some() {
            out.reserve(data.len().saturating_add(16));
        }
        loop {
            let seg = eol.map_or(rem, |i| &rem[..i]);
            if CHECK && let Some(cfg) = cfg {
                let ll = if seg.is_empty() { 5 } else { 6usize.saturating_add(seg.len()) };
                bail_if!(ll > cfg.max_line_bytes, SE::LineTooLong);
                bail_if!(*fields >= cfg.max_fields_per_event, SE::TooManyFields);
                *ev_bytes = ev_bytes.saturating_add(ll);
                bail_if!(*ev_bytes > cfg.max_event_bytes, SE::EventTooLarge);
                *wire = wire.saturating_add(ll + 1);
                bail_if!(wire_written.saturating_add(*wire as u64) > cfg.max_stream_bytes, SE::StreamTooLarge);
                *fields += 1;
            }
            if seg.is_empty() {
                out.try_extend_from_slice(b"data:\n")?;
            } else {
                write_prefixed_line(b"data: ", seg, out)?;
            }
            let Some(i) = eol else { return Ok(()) };
            rem = &rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..];
            eol = find_eol_simd(rem);
        }
    }
    #[inline(always)]
    fn data_inner<const CHECK: bool, S: ByteSink + ?Sized>(&mut self, data: &[u8], cfg: Option<&SseConfig>, event_fields: &mut usize, event_bytes: &mut usize, out: &mut S) -> Result<usize, SE> {
        let (mut f, mut b, mut w) = (*event_fields, *event_bytes, 0usize);
        let n = write_atomic(out, |out| Self::write_data_raw::<CHECK, _>(self.wire_written, data, find_eol_simd(data), cfg, (&mut f, &mut b, &mut w), out))?;
        if CHECK {
            (*event_fields, *event_bytes) = (f, b);
        }
        Ok(self.record(n))
    }
    #[inline(always)]
    fn write_event_headers<S: ByteSink + ?Sized>(ev: &SseEvent<'_>, retry_len: usize, out: &mut S) -> Result<(), SE> {
        if let Some(t) = ev.comment {
            if t.is_empty() {
                out.try_extend_from_slice(b":\n")?;
            } else {
                write_prefixed_line(b": ", t, out)?;
            }
        }
        if let Some(t) = ev.event {
            write_prefixed_line(b"event: ", t, out)?;
        }
        if let Some(id) = ev.id {
            write_prefixed_line(b"id: ", id, out)?;
        }
        if let Some(ms) = ev.retry {
            write_retry_line_fallback(ms, retry_len, out)?;
        }
        Ok(())
    }
    #[inline]
    fn encode_event_inner<const CHECK: bool, S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, cfg: Option<&SseConfig>, mut fields: usize, mut ev_bytes: usize, mut c_bytes: usize, out: &mut S) -> Result<usize, SE> {
        let (base_wire, mut wire, mut base_len) = (self.wire_written, 0usize, 0usize);
        macro_rules! check_field {
            ($ll:expr) => {
                if CHECK && let Some(c) = cfg {
                    let ll: usize = $ll;
                    bail_if!(ll > c.max_line_bytes, SE::LineTooLong);
                    bail_if!(fields >= c.max_fields_per_event, SE::TooManyFields);
                    ev_bytes = ev_bytes.saturating_add(ll);
                    bail_if!(ev_bytes > c.max_event_bytes, SE::EventTooLarge);
                    wire = wire.saturating_add(ll + 1);
                    bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
                    fields += 1;
                }
            };
        }
        if let Some(text) = ev.comment {
            if text.is_empty() {
                if CHECK && let Some(c) = cfg {
                    bail_if!(1 > c.max_line_bytes, SE::LineTooLong);
                    wire = wire.saturating_add(2);
                    bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
                }
                base_len = base_len.checked_add(2).ok_or(SE::SinkOverflow)?;
            } else {
                if CHECK && let Some(c) = cfg {
                    let (ll, cl) = (2usize.saturating_add(text.len()), 1usize.saturating_add(text.len()));
                    c_bytes = c_bytes.saturating_add(cl);
                    bail_if!(ll > c.max_line_bytes, SE::LineTooLong);
                    bail_if!(c_bytes > c.max_comment_bytes, SE::CommentTooLarge);
                    wire = wire.saturating_add(ll + 1);
                    bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
                }
                bail_if!(has_cr_lf_or_nul(text), SE::InvalidField);
                base_len = base_len.checked_add(3).and_then(|n| n.checked_add(text.len())).ok_or(SE::SinkOverflow)?;
            }
        }
        if let Some(t) = ev.event {
            check_field!(7usize.saturating_add(t.len()));
            bail_if!(has_cr_lf_or_nul(t), SE::InvalidField);
            base_len = base_len.checked_add(8).and_then(|n| n.checked_add(t.len())).ok_or(SE::SinkOverflow)?;
        }
        if let Some(id) = ev.id {
            check_field!(4usize.saturating_add(id.len()));
            bail_if!(has_cr_lf_or_nul(id), SE::InvalidField);
            base_len = base_len.checked_add(5).and_then(|n| n.checked_add(id.len())).ok_or(SE::SinkOverflow)?;
        }
        let rn = if let Some(ms) = ev.retry {
            let r = u64_dec_len(ms) as usize;
            check_field!(7usize + r);
            base_len = base_len.checked_add(8 + r).ok_or(SE::SinkOverflow)?;
            r
        } else {
            0
        };
        let first_eol = find_eol_simd(ev.data);
        if first_eol.is_none() {
            let dline = if ev.data.is_empty() { 5 } else { 6usize.checked_add(ev.data.len()).ok_or(SE::SinkOverflow)? };
            if CHECK && let Some(c) = cfg {
                bail_if!(dline > c.max_line_bytes, SE::LineTooLong);
                bail_if!(fields >= c.max_fields_per_event, SE::TooManyFields);
                bail_if!(ev_bytes.saturating_add(dline) > c.max_event_bytes, SE::EventTooLarge);
                wire = wire.saturating_add(dline + 2);
                bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
            }
            let total = base_len.checked_add(dline + 2).ok_or(SE::SinkOverflow)?;
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                let mut p = 0usize;
                macro_rules! put_line {
                    ($pre:expr, $val:expr) => {{
                        let pl = $pre.len();
                        dst[p..p + pl].copy_from_slice($pre);
                        p += pl;
                        dst[p..p + $val.len()].copy_from_slice($val);
                        p += $val.len();
                        dst[p] = b'\n';
                        p += 1;
                    }};
                }
                if let Some(t) = ev.comment {
                    if t.is_empty() {
                        dst[p..p + 2].copy_from_slice(b":\n");
                        p += 2;
                    } else {
                        put_line!(b": ", t);
                    }
                }
                if let Some(t) = ev.event {
                    put_line!(b"event: ", t);
                }
                if let Some(id) = ev.id {
                    put_line!(b"id: ", id);
                }
                if let Some(ms) = ev.retry {
                    dst[p..p + 7].copy_from_slice(b"retry: ");
                    p += 7;
                    let _ = marbhttp_header_secure::_swar::write_u64_slice(ms, &mut dst[p..p + rn]);
                    p += rn;
                    dst[p] = b'\n';
                    p += 1;
                }
                if ev.data.is_empty() {
                    dst[p..p + 6].copy_from_slice(b"data:\n");
                    p += 6;
                } else {
                    put_line!(b"data: ", ev.data);
                }
                dst[p] = b'\n';
                return Ok(self.record(total));
            }
            let n = write_atomic(out, |out| -> Result<(), SE> {
                out.reserve(total);
                Self::write_event_headers(ev, rn, out)?;
                if ev.data.is_empty() {
                    out.try_extend_from_slice(b"data:\n\n")?;
                } else {
                    out.try_extend_from_slice(b"data: ")?;
                    out.try_extend_from_slice(ev.data)?;
                    out.try_extend_from_slice(b"\n\n")?;
                }
                Ok(())
            })?;
            return Ok(self.record(n));
        }
        let n = write_atomic(out, |out| -> Result<(), SE> {
            out.reserve(base_len.saturating_add(ev.data.len()).saturating_add(24));
            Self::write_event_headers(ev, rn, out)?;
            Self::write_data_raw::<CHECK, _>(base_wire, ev.data, first_eol, cfg, (&mut fields, &mut ev_bytes, &mut wire), out)?;
            if CHECK && let Some(c) = cfg {
                wire = wire.saturating_add(1);
                bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
            }
            out.try_push(b'\n')?;
            Ok(())
        })?;
        Ok(self.record(n))
    }
    #[doc(hidden)]
    #[inline]
    pub fn data_checked<S: ByteSink + ?Sized>(&mut self, data: &[u8], cfg: &SseConfig, event_fields: &mut usize, event_bytes: &mut usize, out: &mut S) -> Result<usize, SE> {
        self.data_inner::<true, _>(data, Some(cfg), event_fields, event_bytes, out)
    }
    #[doc(hidden)]
    #[inline]
    pub fn encode_event_checked<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, cfg: &SseConfig, event_fields: usize, event_bytes: usize, comment_bytes: usize, out: &mut S) -> Result<usize, SE> {
        self.encode_event_inner::<true, _>(ev, Some(cfg), event_fields, event_bytes, comment_bytes, out)
    }
    #[doc = "Writes a `data:` payload, safely splitting multi-line input on `\\r\\n`, `\\n`, and `\\r` across separate `data:` lines."]
    pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SE> {
        let (mut f, mut b) = (0, 0);
        self.data_inner::<false, _>(data, None, &mut f, &mut b, out)
    }
    #[doc = "Writes an `event: <type>\\n` line, rejecting CR, LF, and NUL injection."]
    #[inline]
    pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SE> {
        self.write_single(b"event: ", event_type, out)
    }
    #[doc = "Writes an `id: <id>\\n` line, rejecting CR, LF, and NUL injection."]
    #[inline]
    pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SE> {
        self.write_single(b"id: ", id, out)
    }
    #[doc(hidden)]
    #[inline]
    pub fn retry_with_len<S: ByteSink + ?Sized>(&mut self, millis: u64, n: usize, out: &mut S) -> Result<usize, SE> {
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(8 + n)
        {
            dst[..7].copy_from_slice(b"retry: ");
            let _ = marbhttp_header_secure::_swar::write_u64_slice(millis, &mut dst[7..7 + n]);
            dst[7 + n] = b'\n';
            return Ok(self.record(8 + n));
        }
        write_retry_line_fallback(millis, n, out)?;
        Ok(self.record(8 + n))
    }
    #[doc = "Writes a `retry: <millis>\\n` line."]
    #[inline]
    pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SE> {
        self.retry_with_len(millis, u64_dec_len(millis) as usize, out)
    }
    #[doc = "Writes a `: <text>\\n` comment line, rejecting CR, LF, and NUL injection."]
    #[inline]
    pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SE> {
        if text.is_empty() {
            self.keep_alive(out)
        } else {
            self.write_single(b": ", text, out)
        }
    }
    #[doc = "Writes a keep-alive ping comment (`:\\n`)."]
    #[inline]
    pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
        out.try_extend_from_slice(b":\n")?;
        Ok(self.record(2))
    }
    #[doc = "Writes the blank event-dispatch line (`\\n`)."]
    #[inline]
    pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
        out.try_push(b'\n')?;
        Ok(self.record(1))
    }
    #[doc = "Atomically encodes a complete structured [`SseEvent`] (optional comment, event, id, retry, multi-line data, and terminating blank line) into `out`."]
    #[inline]
    pub fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SE> {
        self.encode_event_inner::<false, _>(ev, None, 0, 0, 0, out)
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`SseWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> SseWriter<W, Self> {
        SseWriter::new(writer, self)
    }
}
#[doc = "Streaming Server-Sent Events encoder interface shared by [`SseEncoder`] and hardened wrappers (such as `SecureSseEncoder`)."]
pub trait SseStreamEncoder {
    #[doc = "Writes a `data:` payload, splitting multi-line input across separate `data:` lines."]
    fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes an `event: <type>\\n` line."]
    fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes an `id: <id>\\n` line."]
    fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes a `retry: <millis>\\n` line."]
    fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes a `: <text>\\n` comment line."]
    fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes a keep-alive ping comment (`:\\n`)."]
    fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE>;
    #[doc = "Writes the blank event-dispatch line (`\\n`)."]
    fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE>;
    #[doc = "Atomically encodes a complete structured [`SseEvent`] into `out`."]
    fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SE>;
    #[doc = "Returns total wire bytes written so far."]
    fn wire_written(&self) -> u64;
    #[doc = "Resets the encoder for a new stream."]
    fn reset(&mut self);
}
impl SseStreamEncoder for SseEncoder {
    #[inline]
    fn data<S: ByteSink + ?Sized>(&mut self, d: &[u8], o: &mut S) -> Result<usize, SE> {
        SseEncoder::data(self, d, o)
    }
    #[inline]
    fn event<S: ByteSink + ?Sized>(&mut self, t: &[u8], o: &mut S) -> Result<usize, SE> {
        SseEncoder::event(self, t, o)
    }
    #[inline]
    fn id<S: ByteSink + ?Sized>(&mut self, i: &[u8], o: &mut S) -> Result<usize, SE> {
        SseEncoder::id(self, i, o)
    }
    #[inline]
    fn retry<S: ByteSink + ?Sized>(&mut self, m: u64, o: &mut S) -> Result<usize, SE> {
        SseEncoder::retry(self, m, o)
    }
    #[inline]
    fn comment<S: ByteSink + ?Sized>(&mut self, t: &[u8], o: &mut S) -> Result<usize, SE> {
        SseEncoder::comment(self, t, o)
    }
    #[inline]
    fn keep_alive<S: ByteSink + ?Sized>(&mut self, o: &mut S) -> Result<usize, SE> {
        SseEncoder::keep_alive(self, o)
    }
    #[inline]
    fn end_event<S: ByteSink + ?Sized>(&mut self, o: &mut S) -> Result<usize, SE> {
        SseEncoder::end_event(self, o)
    }
    #[inline]
    fn encode_event<S: ByteSink + ?Sized>(&mut self, e: &SseEvent<'_>, o: &mut S) -> Result<usize, SE> {
        SseEncoder::encode_event(self, e, o)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        SseEncoder::wire_written(self)
    }
    #[inline(always)]
    fn reset(&mut self) {
        SseEncoder::reset(self)
    }
}
#[cfg(feature = "alloc")]
#[doc = "Owned WHATWG §9.2 Server-Sent Event assembled by [`SseEventDecoder`]."]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OwnedSseEvent {
    #[doc = "Event type bytes (defaults to `b\"message\"` per WHATWG §9.2)."]
    pub event: alloc::vec::Vec<u8>,
    #[doc = "Joined `data:` payload bytes (multi-line `data:` fields joined with `\\n`)."]
    pub data: alloc::vec::Vec<u8>,
    #[doc = "Persistent `Last-Event-ID` value active at dispatch time."]
    pub last_event_id: alloc::vec::Vec<u8>,
    #[doc = "Optional `retry:` reconnection delay (milliseconds) observed on this event."]
    pub retry: Option<u64>,
}
#[cfg(feature = "alloc")]
impl OwnedSseEvent {
    #[doc = "Returns the event type as UTF-8."]
    #[inline]
    pub fn event_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.event)
    }
    #[doc = "Returns the joined event data payload as UTF-8."]
    #[inline]
    pub fn data_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.data)
    }
    #[doc = "Returns the persistent `Last-Event-ID` as UTF-8."]
    #[inline]
    pub fn last_event_id_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.last_event_id)
    }
    #[doc = "Borrows this owned event as an [`SseEvent`] for re-encoding."]
    #[inline]
    pub fn as_event(&self) -> SseEvent<'_> {
        let mut ev = SseEvent::new(&self.data);
        if self.event != b"message" {
            ev.event = Some(&self.event);
        }
        if !self.last_event_id.is_empty() {
            ev.id = Some(&self.last_event_id);
        }
        ev.retry = self.retry;
        ev
    }
}
#[cfg(feature = "alloc")]
doc_struct_enum!(#[doc = "One pull step from [`SseEventDecoder::step`]."] #[must_use] #[derive(Clone, Debug, PartialEq, Eq, Hash)] pub enum SseEventStep {
    Event => "A complete WHATWG §9.2 event was dispatched." { event: OwnedSseEvent => "Assembled event with joined data, event type, and persistent `Last-Event-ID`.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
});
#[cfg(feature = "alloc")]
#[doc = "WHATWG §9.2 compliant SSE event assembler and `Last-Event-ID` tracker built on [`SseDecoder`]."]
#[derive(Clone, Debug)]
pub struct SseEventDecoder {
    decoder: SseDecoder,
    event_type: alloc::vec::Vec<u8>,
    data: alloc::vec::Vec<u8>,
    last_event_id: alloc::vec::Vec<u8>,
    pending_id: alloc::vec::Vec<u8>,
    retry: Option<u64>,
    event_retry: Option<u64>,
    has_data: bool,
    has_pending_id: bool,
}
#[cfg(feature = "alloc")]
impl SseEventDecoder {
    #[doc = "Creates a new WHATWG §9.2 SSE event assembler enforcing `config`."]
    #[inline]
    pub fn new(config: SseConfig) -> Self {
        Self::from_decoder(SseDecoder::new(config))
    }
    #[doc = "Wraps an existing [`SseDecoder`] in an event assembler."]
    #[inline]
    pub fn from_decoder(decoder: SseDecoder) -> Self {
        Self {
            decoder,
            event_type: alloc::vec::Vec::new(),
            data: alloc::vec::Vec::new(),
            last_event_id: alloc::vec::Vec::new(),
            pending_id: alloc::vec::Vec::new(),
            retry: None,
            event_retry: None,
            has_data: false,
            has_pending_id: false,
        }
    }
    #[doc = "Seeds the initial persistent `Last-Event-ID` (rejecting CR, LF, and NUL)."]
    #[inline]
    pub fn with_last_event_id(mut self, id: &[u8]) -> Result<Self, SE> {
        bail_if!(has_cr_lf_or_nul(id), SE::InvalidField);
        self.last_event_id.clear();
        self.last_event_id.extend_from_slice(id);
        Ok(self)
    }
    #[doc = "Resets the underlying decoder and all pending/persistent event state."]
    #[inline]
    pub fn reset(&mut self) {
        self.decoder.reset();
        self.event_type.clear();
        self.data.clear();
        self.last_event_id.clear();
        self.pending_id.clear();
        (self.retry, self.event_retry, self.has_data, self.has_pending_id) = (None, None, false, false);
    }
    #[doc = "Returns a copy of the underlying [`SseConfig`]."]
    #[inline(always)]
    pub const fn config(&self) -> SseConfig {
        self.decoder.config()
    }
    #[doc = "Returns cumulative wire bytes consumed so far."]
    #[inline(always)]
    pub const fn total_bytes(&self) -> u64 {
        self.decoder.total_bytes()
    }
    #[doc = "Returns the current persistent `Last-Event-ID` bytes."]
    #[inline(always)]
    pub fn last_event_id(&self) -> &[u8] {
        &self.last_event_id
    }
    #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."]
    #[inline(always)]
    pub const fn retry(&self) -> Option<u64> {
        self.retry
    }
    #[doc = "Returns a shared reference to the underlying [`SseDecoder`]."]
    #[inline(always)]
    pub const fn decoder(&self) -> &SseDecoder {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying [`SseDecoder`]."]
    #[inline(always)]
    pub const fn decoder_mut(&mut self) -> &mut SseDecoder {
        &mut self.decoder
    }
    #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete pending event without a blank line is discarded)."]
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), SE> {
        self.event_type.clear();
        self.data.clear();
        self.pending_id.clear();
        (self.event_retry, self.has_data, self.has_pending_id) = (None, false, false);
        self.decoder.finish_eof()
    }
    #[inline]
    fn step_until_dispatch(&mut self, buf: &[u8]) -> Result<(bool, usize), SE> {
        let Some(mut pos) = self.decoder.prepare_start(buf)? else {
            return Ok((false, 0));
        };
        loop {
            match self.decoder.step_lines(buf, pos)? {
                SS::Data { data, consumed } => {
                    if self.has_data {
                        self.data.reserve(1 + data.len());
                        self.data.push(b'\n');
                    }
                    self.data.extend_from_slice(data);
                    self.has_data = true;
                    pos = consumed;
                }
                SS::EventType { event, consumed } => {
                    self.event_type.clear();
                    self.event_type.extend_from_slice(event);
                    pos = consumed;
                }
                SS::Id { id, consumed } => {
                    self.pending_id.clear();
                    self.pending_id.extend_from_slice(id);
                    self.has_pending_id = true;
                    pos = consumed;
                }
                SS::Retry { millis, consumed } => {
                    (self.retry, self.event_retry) = (Some(millis), Some(millis));
                    pos = consumed;
                }
                SS::Comment { consumed, .. } => pos = consumed,
                SS::Dispatch { consumed } => {
                    pos = consumed;
                    if self.has_pending_id {
                        core::mem::swap(&mut self.last_event_id, &mut self.pending_id);
                        self.pending_id.clear();
                        self.has_pending_id = false;
                    }
                    if !self.has_data {
                        self.event_type.clear();
                        self.event_retry = None;
                        continue;
                    }
                    self.has_data = false;
                    return Ok((true, pos));
                }
                SS::Incomplete { consumed } => return Ok((false, consumed)),
            }
        }
    }
    #[doc = "Advances decoding on `buf`, reusing `out`'s existing buffers on dispatch (avoiding allocations for default `message` types and unchanged `Last-Event-ID`). Returns `Ok((true, consumed))` when an event was written into `out`, or `Ok((false, consumed))` when more input is needed."]
    pub fn step_into(&mut self, buf: &[u8], out: &mut OwnedSseEvent) -> Result<(bool, usize), SE> {
        let (dispatched, consumed) = self.step_until_dispatch(buf)?;
        if !dispatched {
            return Ok((false, consumed));
        }
        if self.event_type.is_empty() {
            if out.event.as_slice() != b"message" {
                out.event.clear();
                out.event.extend_from_slice(b"message");
            }
        } else {
            core::mem::swap(&mut out.event, &mut self.event_type);
            self.event_type.clear();
        }
        core::mem::swap(&mut out.data, &mut self.data);
        self.data.clear();
        if out.last_event_id != self.last_event_id {
            out.last_event_id.clear();
            out.last_event_id.extend_from_slice(&self.last_event_id);
        }
        out.retry = self.event_retry.take();
        Ok((true, consumed))
    }
    #[doc = "Advances decoding on `buf`, suppressing keep-alive/comment-only blank lines and returning the next complete [`OwnedSseEvent`] or [`SseEventStep::Incomplete`]."]
    pub fn step(&mut self, buf: &[u8]) -> Result<SseEventStep, SE> {
        let (dispatched, consumed) = self.step_until_dispatch(buf)?;
        if !dispatched {
            return Ok(SseEventStep::Incomplete { consumed });
        }
        Ok(SseEventStep::Event {
            event: OwnedSseEvent {
                event: if self.event_type.is_empty() { b"message".to_vec() } else { core::mem::take(&mut self.event_type) },
                data: core::mem::take(&mut self.data),
                last_event_id: if self.last_event_id.is_empty() { alloc::vec::Vec::new() } else { self.last_event_id.clone() },
                retry: self.event_retry.take(),
            },
            consumed,
        })
    }
}
#[cfg(feature = "alloc")]
#[doc = "Streaming SSE event decoder interface shared by [`SseEventDecoder`] and hardened wrappers (such as `SecureSseEventDecoder`)."]
pub trait SseStreamDecoder {
    #[doc = "Advances SSE event assembly on `buf`, returning the next complete event or [`SseEventStep::Incomplete`]."]
    fn step(&mut self, buf: &[u8]) -> Result<SseEventStep, SE>;
    #[doc = "Advances SSE event assembly on `buf`, writing any dispatched event into `out` while reusing its buffers."]
    fn step_into(&mut self, buf: &[u8], out: &mut OwnedSseEvent) -> Result<(bool, usize), SE>;
    #[doc = "Checks end-of-stream state on EOF per WHATWG §9.2."]
    fn finish_eof(&mut self) -> Result<(), SE>;
    #[doc = "Returns the current persistent `Last-Event-ID` bytes."]
    fn last_event_id(&self) -> &[u8];
    #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."]
    fn retry(&self) -> Option<u64>;
    #[doc = "Returns the effective [`SseConfig`] limits."]
    fn config(&self) -> SseConfig;
}
#[cfg(feature = "alloc")]
impl SseStreamDecoder for SseEventDecoder {
    #[inline]
    fn step(&mut self, b: &[u8]) -> Result<SseEventStep, SE> {
        SseEventDecoder::step(self, b)
    }
    #[inline]
    fn step_into(&mut self, b: &[u8], o: &mut OwnedSseEvent) -> Result<(bool, usize), SE> {
        SseEventDecoder::step_into(self, b, o)
    }
    #[inline]
    fn finish_eof(&mut self) -> Result<(), SE> {
        SseEventDecoder::finish_eof(self)
    }
    #[inline(always)]
    fn last_event_id(&self) -> &[u8] {
        SseEventDecoder::last_event_id(self)
    }
    #[inline(always)]
    fn retry(&self) -> Option<u64> {
        SseEventDecoder::retry(self)
    }
    #[inline(always)]
    fn config(&self) -> SseConfig {
        SseEventDecoder::config(self)
    }
}
define_io_codec_error!(#[doc = "Error returned by [`SseReader`]."] SseReadError, Sse(SE) => "SSE framing or DoS-limit error from the decoder.");
define_io_codec_error!(#[doc = "Error returned by [`SseWriter`]."] SseWriteError, Sse(SE) => "SSE encoding or policy error from the encoder.");
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming Server-Sent Events writer over any [`std::io::Write`] and [`SseStreamEncoder`]."]
#[derive(Debug)]
pub struct SseWriter<W, E = SseEncoder> {
    writer: W,
    encoder: E,
    scratch: std::vec::Vec<u8>,
}
#[cfg(feature = "std")]
impl<W, E> SseWriter<W, E> {
    #[doc = "Wraps `writer` and `encoder` into a streaming SSE writer."]
    #[inline(always)]
    pub const fn new(writer: W, encoder: E) -> Self {
        Self { writer, encoder, scratch: std::vec::Vec::new() }
    }
    #[doc = "Returns a shared reference to the underlying SSE encoder."]
    #[inline(always)]
    pub const fn encoder(&self) -> &E {
        &self.encoder
    }
    #[doc = "Returns a mutable reference to the underlying SSE encoder."]
    #[inline(always)]
    pub const fn encoder_mut(&mut self) -> &mut E {
        &mut self.encoder
    }
    #[doc = "Consumes this writer and returns the underlying `W`."]
    #[inline]
    pub fn into_inner(self) -> W {
        self.writer
    }
}
#[cfg(feature = "std")]
impl<W: std::io::Write, E: SseStreamEncoder> SseWriter<W, E> {
    #[doc = "Writes a `data:` payload (splitting multi-line input) to the underlying writer."]
    #[inline]
    pub fn data(&mut self, data: &[u8]) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.data(data, s))
    }
    #[doc = "Writes an `event: <type>\\n` line to the underlying writer."]
    #[inline]
    pub fn event(&mut self, event_type: &[u8]) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.event(event_type, s))
    }
    #[doc = "Writes an `id: <id>\\n` line to the underlying writer."]
    #[inline]
    pub fn id(&mut self, id: &[u8]) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.id(id, s))
    }
    #[doc = "Writes a `retry: <millis>\\n` line to the underlying writer."]
    #[inline]
    pub fn retry(&mut self, millis: u64) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.retry(millis, s))
    }
    #[doc = "Writes a `: <text>\\n` comment line to the underlying writer."]
    #[inline]
    pub fn comment(&mut self, text: &[u8]) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.comment(text, s))
    }
    #[doc = "Writes a keep-alive ping comment (`:\\n`) to the underlying writer."]
    #[inline]
    pub fn keep_alive(&mut self) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.keep_alive(s))
    }
    #[doc = "Writes the blank event-dispatch line (`\\n`) to the underlying writer."]
    #[inline]
    pub fn end_event(&mut self) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.end_event(s))
    }
    #[doc = "Atomically encodes and writes a complete structured [`SseEvent`] to the underlying writer."]
    #[inline]
    pub fn encode_event(&mut self, ev: &SseEvent<'_>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.encode_event(ev, s))
    }
    #[doc = "Flushes the underlying writer."]
    #[inline]
    pub fn flush(&mut self) -> Result<(), SseWriteError> {
        self.writer.flush().map_err(SseWriteError::Io)
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub fn wire_written(&self) -> u64 {
        self.encoder.wire_written()
    }
}
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming Server-Sent Events reader over any [`std::io::Read`] and [`SseStreamDecoder`]."]
#[derive(Debug)]
pub struct SseReader<R, D = SseEventDecoder, const BUF: usize = 4096> {
    reader: R,
    decoder: D,
    buf: crate::io::SpillBuf<BUF>,
    eof: bool,
    done: bool,
}
#[cfg(feature = "std")]
impl<R, D, const BUF: usize> SseReader<R, D, BUF> {
    #[doc = "Wraps `reader` and `decoder` into a streaming SSE reader."]
    #[inline]
    pub const fn new(reader: R, decoder: D) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::new(), eof: false, done: false }
    }
    #[doc = "Wraps `reader` and `decoder` seeded with leftover `prefill` bytes."]
    #[inline]
    pub fn with_prefill(reader: R, decoder: D, prefill: &[u8]) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::with_prefill(prefill), eof: false, done: false }
    }
    #[doc = "Returns a shared reference to the underlying SSE decoder."]
    #[inline(always)]
    pub const fn decoder(&self) -> &D {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying SSE decoder."]
    #[inline(always)]
    pub const fn decoder_mut(&mut self) -> &mut D {
        &mut self.decoder
    }
    #[doc = "Returns any unconsumed bytes remaining in the internal read buffer."]
    #[inline(always)]
    pub fn remaining_buffered(&self) -> &[u8] {
        self.buf.buffered()
    }
    #[doc = "Consumes this reader and returns the underlying `R`."]
    #[inline]
    pub fn into_inner(self) -> R {
        self.reader
    }
}
#[cfg(feature = "std")]
impl<R, D: SseStreamDecoder, const BUF: usize> SseReader<R, D, BUF> {
    #[doc = "Returns the current persistent `Last-Event-ID` bytes."]
    #[inline(always)]
    pub fn last_event_id(&self) -> &[u8] {
        self.decoder.last_event_id()
    }
    #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."]
    #[inline(always)]
    pub fn retry(&self) -> Option<u64> {
        self.decoder.retry()
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: SseStreamDecoder, const BUF: usize> SseReader<R, D, BUF> {
    #[inline]
    fn refill(&mut self) -> Result<bool, SseReadError> {
        let cap = self.decoder.config().max_line_bytes.saturating_add(4);
        self.buf.refill_state(&mut self.reader, &mut self.eof, cap, SseReadError::Io, || SseReadError::Sse(SE::LineTooLong))
    }
    #[doc = "Reads and returns the next complete WHATWG §9.2 [`OwnedSseEvent`], or `Ok(None)` on EOF."]
    pub fn next_event(&mut self) -> Result<Option<OwnedSseEvent>, SseReadError> {
        if self.done {
            return Ok(None);
        }
        loop {
            self.buf.maybe_reset();
            match self.decoder.step(self.buf.buffered())? {
                SseEventStep::Event { event, consumed } => {
                    self.buf.advance(consumed, true);
                    return Ok(Some(event));
                }
                SseEventStep::Incomplete { consumed } => {
                    self.buf.advance(consumed, true);
                    if !self.refill()? {
                        self.decoder.finish_eof()?;
                        self.done = true;
                        return Ok(None);
                    }
                }
            }
        }
    }
    #[doc = "Reads the next complete WHATWG §9.2 event into `out` (reusing its buffers), returning `Ok(true)` if an event was written or `Ok(false)` on EOF."]
    pub fn next_event_into(&mut self, out: &mut OwnedSseEvent) -> Result<bool, SseReadError> {
        if self.done {
            return Ok(false);
        }
        loop {
            self.buf.maybe_reset();
            let (dispatched, consumed) = self.decoder.step_into(self.buf.buffered(), out)?;
            self.buf.advance(consumed, true);
            if dispatched {
                return Ok(true);
            }
            if !self.refill()? {
                self.decoder.finish_eof()?;
                self.done = true;
                return Ok(false);
            }
        }
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: SseStreamDecoder, const BUF: usize> core::iter::Iterator for SseReader<R, D, BUF> {
    type Item = Result<OwnedSseEvent, SseReadError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_event().transpose()
    }
}
