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
define_config_builders!(#[doc = "Limits for streaming Server-Sent Events (`text/event-stream`) decoding."] SseConfig {
    max_line_bytes: usize = 64 * 1024 => with_max_line_bytes : "Maximum byte length of a single SSE line excluding line terminator (default: 64 KiB).",
    max_fields_per_event: usize = 256 => with_max_fields_per_event : "Maximum number of field lines per SSE event (default: 256).",
    max_event_bytes: usize = 256 * 1024 => with_max_event_bytes : "Maximum cumulative field bytes per SSE event (default: 256 KiB).",
    max_comment_bytes: usize = 64 * 1024 => with_max_comment_bytes : "Maximum cumulative comment bytes between dispatches (default: 64 KiB).",
    max_stream_bytes: u64 = u64::MAX => with_max_stream_bytes : "Maximum cumulative wire bytes across the entire SSE stream (default: unlimited).",
});
doc_struct_enum!(#[doc = "One explicit-advance pull step from [`SseDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum SseStep<'a> {
    Data => "One `data` field line." {
        data: &'a [u8] => "Field value bytes (at most one leading ASCII space stripped after `:`).",
        consumed: usize => "Number of input wire bytes to advance before the next `step()` call.",
    }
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
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}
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
fn split_sse_field<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let rest = line.strip_prefix(name)?;
    if rest.is_empty() {
        Some(b"")
    } else if let Some(val) = rest.strip_prefix(b":") {
        Some(val.strip_prefix(b" ").unwrap_or(val))
    } else {
        None
    }
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SseState {
    Start,
    Line,
    Errored,
}
#[cfg_attr(feature = "alloc", doc = "Zero-cost decode policy trait parameterizing [`SseDecoder`] and [`SseEventDecoder`].")]
#[cfg_attr(not(feature = "alloc"), doc = "Zero-cost decode policy trait parameterizing [`SseDecoder`] and `SseEventDecoder`.")]
pub trait SsePolicy: Copy {
    #[doc = "Returns the effective [`SseConfig`] limits for this policy."]
    fn config(&self) -> SseConfig;
}
impl SsePolicy for SseConfig {
    fn config(&self) -> SseConfig {
        *self
    }
}
#[doc = "Zero-cost encode policy trait parameterizing [`SseEncoder`]."]
pub trait SseEncodePolicy: Copy {
    #[doc = "Returns optional outbound [`SseConfig`] limits (`None` for unchecked encoding)."]
    fn limits(&self) -> Option<SseConfig> {
        None
    }
    #[doc = "Returns mutable `(event_fields, event_bytes, comment_bytes)` counters when policy enforcement is active."]
    fn counters_mut(&mut self) -> Option<(&mut usize, &mut usize, &mut usize)> {
        None
    }
    #[doc = "Resets per-stream / per-event policy counters."]
    fn reset(&mut self) {}
}
impl SseEncodePolicy for () {}
#[doc = "Stack-allocated, zero-copy streaming pull decoder for Server-Sent Events (`text/event-stream`) per WHATWG HTML Living Standard §9.2."]
#[derive(Clone, Debug)]
pub struct SseDecoder<P = SseConfig> {
    state: SseState,
    latched_err: u8,
    skip_lf: bool,
    line_scanned: usize,
    event_fields: usize,
    event_bytes: usize,
    comment_bytes: usize,
    total_bytes: u64,
    config: P,
}
impl<P> SseDecoder<P> {
    #[doc = "Creates a new streaming SSE decoder enforcing `config`."]
    pub const fn new(config: P) -> Self {
        Self { config, state: SseState::Start, latched_err: 0, skip_lf: false, line_scanned: 0, event_fields: 0, event_bytes: 0, comment_bytes: 0, total_bytes: 0 }
    }
    #[doc = "Returns cumulative wire bytes consumed so far."]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    #[doc = "Returns field count accumulated in the current pending event."]
    pub const fn event_fields(&self) -> usize {
        self.event_fields
    }
    #[doc = "Returns field byte count accumulated in the current pending event."]
    pub const fn event_bytes(&self) -> usize {
        self.event_bytes
    }
}
impl<P: SsePolicy> SseDecoder<P> {
    #[doc = "Resets the decoder for reuse while preserving configuration."]
    pub fn reset(&mut self) {
        *self = Self::new(self.config);
    }
    #[doc = "Returns a copy of the effective [`SseConfig`] limits."]
    pub fn config(&self) -> SseConfig {
        self.config.config()
    }
    #[doc = "Returns a copy of the decoder's full policy configuration."]
    pub const fn policy(&self) -> P {
        self.config
    }
    #[doc = "Returns a copy of the decoder's full policy configuration (compatibility alias for [`Self::policy`])."]
    pub const fn secure_config(&self) -> P {
        self.config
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
    fn charge_stream(&mut self, n: usize) -> Result<(), SE> {
        let next = self.total_bytes.saturating_add(n as u64);
        bail_if!(next > self.config.config().max_stream_bytes, self.fail(SE::StreamTooLarge));
        self.total_bytes = next;
        Ok(())
    }
    fn prepare_start(&mut self, buf: &[u8]) -> Result<Option<usize>, SE> {
        bail_if!(matches!(self.state, SseState::Errored), self.latched());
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
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<SS<'a>, SE> {
        let Some(pos) = self.prepare_start(buf)? else {
            return Ok(SS::Incomplete { consumed: 0 });
        };
        self.step_lines(buf, pos)
    }
    fn consume_eol_term(&mut self, rem: &[u8], idx: usize) -> usize {
        if rem[idx] == b'\r' {
            if idx + 1 < rem.len() {
                1 + usize::from(rem[idx + 1] == b'\n')
            } else {
                self.skip_lf = true;
                1
            }
        } else {
            1
        }
    }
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
            if self.line_scanned == 0 && matches!(rem[0], b'\n' | b'\r') {
                let term = self.consume_eol_term(rem, 0);
                self.charge_stream(term)?;
                pos += term;
                (self.event_fields, self.event_bytes, self.comment_bytes) = (0, 0, 0);
                return Ok(SS::Dispatch { consumed: pos });
            }
            let cfg = self.config.config();
            let eol = match find_eol_simd(&rem[self.line_scanned..rem.len().min(cfg.max_line_bytes.saturating_add(1))]) {
                Some(rel) => {
                    let e = self.line_scanned + rel;
                    self.line_scanned = 0;
                    e
                }
                None => {
                    if rem.len() > cfg.max_line_bytes {
                        return Err(self.fail(SE::LineTooLong));
                    } else if self.total_bytes.saturating_add(rem.len() as u64) > cfg.max_stream_bytes {
                        return Err(self.fail(SE::StreamTooLarge));
                    } else if rem[0] == b':' {
                        bail_if!(self.comment_bytes.saturating_add(rem.len() - 1) > cfg.max_comment_bytes, self.fail(SE::CommentTooLarge));
                    } else if self.event_bytes.saturating_add(rem.len()) > cfg.max_event_bytes {
                        return Err(self.fail(SE::EventTooLarge));
                    }
                    self.line_scanned = rem.len();
                    return Ok(SS::Incomplete { consumed: pos });
                }
            };
            bail_if!(eol > cfg.max_line_bytes, self.fail(SE::LineTooLong));
            let (line, term) = (&rem[..eol], self.consume_eol_term(rem, eol));
            self.charge_stream(eol + term)?;
            pos += eol + term;
            if line[0] == b':' {
                let c = &line[1..];
                let nc = self.comment_bytes.saturating_add(c.len());
                bail_if!(nc > cfg.max_comment_bytes, self.fail(SE::CommentTooLarge));
                self.comment_bytes = nc;
                return Ok(SS::Comment { comment: c, consumed: pos });
            }
            bail_if!(self.event_fields >= cfg.max_fields_per_event, self.fail(SE::TooManyFields));
            let nev = self.event_bytes.saturating_add(line.len());
            bail_if!(nev > cfg.max_event_bytes, self.fail(SE::EventTooLarge));
            (self.event_fields, self.event_bytes) = (self.event_fields + 1, nev);
            match line[0] {
                b'd' if let Some(data) = split_sse_field(line, b"data") => return Ok(SS::Data { data, consumed: pos }),
                b'e' if let Some(event) = split_sse_field(line, b"event") => return Ok(SS::EventType { event, consumed: pos }),
                b'i' if let Some(val) = split_sse_field(line, b"id") => {
                    let has_nul = if val.len() < 16 { val.contains(&0) } else { find_byte_simd(val, 0).is_some() };
                    return if has_nul { Err(self.fail(SE::InvalidField)) } else { Ok(SS::Id { id: val, consumed: pos }) };
                }
                b'r' if let Some(millis) = split_sse_field(line, b"retry").and_then(parse_content_length) => return Ok(SS::Retry { millis, consumed: pos }),
                _ => {}
            }
        }
    }
    #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete trailing line without a newline is discarded)."]
    pub fn finish_eof(&mut self) -> Result<(), SE> {
        if matches!(self.state, SseState::Errored) {
            Err(self.latched())
        } else {
            Ok(())
        }
    }
    #[cfg(feature = "alloc")]
    #[doc = "Wraps this low-level pull decoder in a WHATWG §9.2 [`SseEventDecoder`] that assembles multi-line events and tracks `Last-Event-ID`."]
    pub fn into_event_decoder(self) -> SseEventDecoder<P> {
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
    pub const fn new(data: &'a [u8]) -> Self {
        Self { event: None, data, id: None, retry: None, comment: None }
    }
    #[doc = "Sets the `event:` type field."]
    pub const fn with_event(mut self, event: &'a [u8]) -> Self {
        (self.event = Some(event), self).1
    }
    #[doc = "Sets the `id:` field."]
    pub const fn with_id(mut self, id: &'a [u8]) -> Self {
        (self.id = Some(id), self).1
    }
    #[doc = "Sets the `retry:` reconnection time in milliseconds."]
    pub const fn with_retry(mut self, millis: u64) -> Self {
        (self.retry = Some(millis), self).1
    }
    #[doc = "Attaches a leading comment line."]
    pub const fn with_comment(mut self, comment: &'a [u8]) -> Self {
        (self.comment = Some(comment), self).1
    }
}
fn write_retry_line<S: ByteSink + ?Sized>(millis: u64, n: usize, out: &mut S) -> Result<(), SE> {
    let mut tmp = [0u8; 28];
    tmp[..7].copy_from_slice(b"retry: ");
    let _ = marbhttp_header_secure::_swar::write_u64_slice(millis, &mut tmp[7..7 + n]);
    tmp[7 + n] = b'\n';
    out.try_extend_from_slice(&tmp[..8 + n])?;
    Ok(())
}
fn write_prefixed_line<S: ByteSink + ?Sized>(prefix: &[u8], val: &[u8], out: &mut S) -> Result<(), SE> {
    let total = prefix.len().checked_add(val.len()).and_then(|n| n.checked_add(1)).ok_or(SE::SinkOverflow)?;
    if !out.is_unbounded()
        && !out.claim_is_zero_fill()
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
pub struct SseEncoder<P = ()> {
    wire_written: u64,
    policy: P,
}
impl SseEncoder<()> {
    #[doc = "Creates a new SSE encoder."]
    pub const fn new() -> Self {
        Self::with_policy(())
    }
}
impl<P> SseEncoder<P> {
    #[doc = "Creates a new SSE encoder enforcing `policy`."]
    pub const fn with_policy(policy: P) -> Self {
        Self { wire_written: 0, policy }
    }
    #[doc = "Returns total wire bytes written so far."]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`SseWriter`]."]
    pub const fn into_writer<W>(self, writer: W) -> SseWriter<W, Self> {
        SseWriter::new(writer, self)
    }
}
impl<P: SseEncodePolicy> SseEncoder<P> {
    #[doc = "Resets the encoder for a new stream."]
    pub fn reset(&mut self) {
        self.wire_written = 0;
        self.policy.reset();
    }
    fn record(&mut self, n: usize) -> usize {
        self.wire_written = self.wire_written.saturating_add(n as u64);
        n
    }
    fn check_stream_limit(&self, add: u64) -> Result<(), SE> {
        if let Some(c) = self.policy.limits() {
            bail_if!(self.wire_written.saturating_add(add) > c.max_stream_bytes, SE::StreamTooLarge);
        }
        Ok(())
    }
    fn check_field_budget(&mut self, line_len: usize) -> Result<(), SE> {
        if let Some(c) = self.policy.limits() {
            bail_if!(line_len > c.max_line_bytes, SE::LineTooLong);
            if let Some((ef, eb, _)) = self.policy.counters_mut() {
                bail_if!(*ef >= c.max_fields_per_event, SE::TooManyFields);
                bail_if!(eb.saturating_add(line_len) > c.max_event_bytes, SE::EventTooLarge);
            }
            self.check_stream_limit(line_len.saturating_add(1) as u64)?;
        }
        Ok(())
    }
    fn commit_field_budget(&mut self, line_len: usize) {
        if let Some((ef, eb, _)) = self.policy.counters_mut() {
            (*ef, *eb) = (*ef + 1, *eb + line_len);
        }
    }
    fn write_single<S: ByteSink + ?Sized>(&mut self, prefix: &[u8], val: &[u8], out: &mut S) -> Result<usize, SE> {
        bail_if!(has_cr_lf_or_nul(val), SE::InvalidField);
        let n = if out.is_unbounded() {
            let before = out.len();
            write_prefixed_line(prefix, val, out)?;
            out.len() - before
        } else {
            write_atomic(out, |out| write_prefixed_line(prefix, val, out))?
        };
        Ok(self.record(n))
    }
    fn check_field_budget_raw(cfg: &SseConfig, ll: usize, extra_wire: usize, base_wire: u64, fields: &mut usize, ev_bytes: &mut usize, wire: &mut usize) -> Result<(), SE> {
        bail_if!(ll > cfg.max_line_bytes, SE::LineTooLong);
        bail_if!(*fields >= cfg.max_fields_per_event, SE::TooManyFields);
        *ev_bytes = ev_bytes.saturating_add(ll);
        bail_if!(*ev_bytes > cfg.max_event_bytes, SE::EventTooLarge);
        *wire = wire.saturating_add(ll + extra_wire);
        bail_if!(base_wire.saturating_add(*wire as u64) > cfg.max_stream_bytes, SE::StreamTooLarge);
        *fields += 1;
        Ok(())
    }
    fn for_each_sse_line<'a, E>(data: &'a [u8], mut eol: Option<usize>, mut f: impl FnMut(&'a [u8]) -> Result<(), E>) -> Result<(), E> {
        let mut rem = data;
        loop {
            f(eol.map_or(rem, |i| &rem[..i]))?;
            let Some(i) = eol else { return Ok(()) };
            rem = &rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..];
            eol = find_eol_simd(rem);
        }
    }
    fn write_data_raw<S: ByteSink + ?Sized>(wire_written: u64, data: &[u8], eol: Option<usize>, cfg: Option<&SseConfig>, counters: (&mut usize, &mut usize, &mut usize), out: &mut S) -> Result<(), SE> {
        let (fields, ev_bytes, wire) = counters;
        if eol.is_some() {
            out.reserve(data.len().saturating_add(16));
        }
        Self::for_each_sse_line(data, eol, |seg| {
            if let Some(cfg) = cfg {
                let ll = if seg.is_empty() { 5 } else { 6usize.saturating_add(seg.len()) };
                Self::check_field_budget_raw(cfg, ll, 1, wire_written, fields, ev_bytes, wire)?;
            }
            if seg.is_empty() {
                out.try_extend_from_slice(b"data:\n").map_err(Into::into)
            } else {
                write_prefixed_line(b"data: ", seg, out)
            }
        })
    }
    fn data_inner<S: ByteSink + ?Sized>(&mut self, data: &[u8], cfg: Option<&SseConfig>, event_fields: &mut usize, event_bytes: &mut usize, out: &mut S) -> Result<usize, SE> {
        let (mut f, mut b, mut w) = (*event_fields, *event_bytes, 0usize);
        let first_eol = find_eol_simd(data);
        let n = if first_eol.is_none() {
            let ll = if data.is_empty() { 5 } else { 6usize.checked_add(data.len()).ok_or(SE::SinkOverflow)? };
            if let Some(c) = cfg {
                Self::check_field_budget_raw(c, ll, 1, self.wire_written, &mut f, &mut b, &mut w)?;
            }
            let total = ll.checked_add(1).ok_or(SE::SinkOverflow)?;
            if data.is_empty() {
                out.try_extend_from_slice(b"data:\n")?;
                6
            } else if out.is_unbounded() {
                write_prefixed_line(b"data: ", data, out)?;
                total
            } else {
                write_atomic(out, |out| write_prefixed_line(b"data: ", data, out))?
            }
        } else {
            write_atomic(out, |out| Self::write_data_raw(self.wire_written, data, first_eol, cfg, (&mut f, &mut b, &mut w), out))?
        };
        if cfg.is_some() {
            (*event_fields, *event_bytes) = (f, b);
        }
        Ok(self.record(n))
    }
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
            write_retry_line(ms, retry_len, out)?;
        }
        Ok(())
    }
    fn validate_event_headers(&self, ev: &SseEvent<'_>, cfg: Option<&SseConfig>, fields: &mut usize, ev_bytes: &mut usize, c_bytes: &mut usize, wire: &mut usize) -> Result<(usize, usize), SE> {
        let (base_wire, mut base_len) = (self.wire_written, 0usize);
        if let Some(text) = ev.comment {
            if text.is_empty() {
                if let Some(c) = cfg {
                    bail_if!(1 > c.max_line_bytes, SE::LineTooLong);
                    *wire = wire.saturating_add(2);
                    bail_if!(base_wire.saturating_add(*wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
                }
                base_len = base_len.checked_add(2).ok_or(SE::SinkOverflow)?;
            } else {
                if let Some(c) = cfg {
                    let (ll, cl) = (2usize.saturating_add(text.len()), 1usize.saturating_add(text.len()));
                    *c_bytes = c_bytes.saturating_add(cl);
                    bail_if!(ll > c.max_line_bytes, SE::LineTooLong);
                    bail_if!(*c_bytes > c.max_comment_bytes, SE::CommentTooLarge);
                    *wire = wire.saturating_add(ll + 1);
                    bail_if!(base_wire.saturating_add(*wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
                }
                bail_if!(has_cr_lf_or_nul(text), SE::InvalidField);
                base_len = base_len.checked_add(3).and_then(|n| n.checked_add(text.len())).ok_or(SE::SinkOverflow)?;
            }
        }
        for (val, pre_len) in [(ev.event, 7usize), (ev.id, 4usize)] {
            if let Some(v) = val {
                if let Some(c) = cfg {
                    Self::check_field_budget_raw(c, pre_len.saturating_add(v.len()), 1, base_wire, fields, ev_bytes, wire)?;
                }
                bail_if!(has_cr_lf_or_nul(v), SE::InvalidField);
                base_len = base_len.checked_add(pre_len + 1).and_then(|n| n.checked_add(v.len())).ok_or(SE::SinkOverflow)?;
            }
        }
        let rn = if let Some(ms) = ev.retry {
            let r = u64_dec_len(ms) as usize;
            if let Some(c) = cfg {
                Self::check_field_budget_raw(c, 7usize + r, 1, base_wire, fields, ev_bytes, wire)?;
            }
            base_len = base_len.checked_add(8 + r).ok_or(SE::SinkOverflow)?;
            r
        } else {
            0
        };
        Ok((base_len, rn))
    }
    fn encode_event_inner<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, cfg: Option<&SseConfig>, mut fields: usize, mut ev_bytes: usize, mut c_bytes: usize, out: &mut S) -> Result<usize, SE> {
        let (base_wire, mut wire) = (self.wire_written, 0usize);
        let (base_len, rn) = self.validate_event_headers(ev, cfg, &mut fields, &mut ev_bytes, &mut c_bytes, &mut wire)?;
        let first_eol = find_eol_simd(ev.data);
        if first_eol.is_none() {
            let dline = if ev.data.is_empty() { 5 } else { 6usize.checked_add(ev.data.len()).ok_or(SE::SinkOverflow)? };
            if let Some(c) = cfg {
                Self::check_field_budget_raw(c, dline, 2, base_wire, &mut fields, &mut ev_bytes, &mut wire)?;
            }
            let total = base_len.checked_add(dline + 2).ok_or(SE::SinkOverflow)?;
            fn write_single_event<S2: ByteSink + ?Sized>(ev: &SseEvent<'_>, rn: usize, total: usize, out: &mut S2) -> Result<(), SE> {
                out.reserve(total);
                SseEncoder::<()>::write_event_headers(ev, rn, out)?;
                if ev.data.is_empty() {
                    out.try_extend_from_slice(b"data:\n\n")?;
                } else {
                    out.try_extend_from_slice(b"data: ")?;
                    out.try_extend_from_slice(ev.data)?;
                    out.try_extend_from_slice(b"\n\n")?;
                }
                Ok(())
            }
            if out.is_unbounded() {
                write_single_event(ev, rn, total, out)?;
                return Ok(self.record(total));
            }
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                write_single_event(ev, rn, total, &mut marbhttp_header_secure::SliceSink::new(dst))?;
                return Ok(self.record(total));
            }
            let n = write_atomic(out, |out| write_single_event(ev, rn, total, out))?;
            return Ok(self.record(n));
        }
        let n = write_atomic(out, |out| -> Result<(), SE> {
            out.reserve(base_len.saturating_add(ev.data.len()).saturating_add(24));
            Self::write_event_headers(ev, rn, out)?;
            Self::write_data_raw(base_wire, ev.data, first_eol, cfg, (&mut fields, &mut ev_bytes, &mut wire), out)?;
            if let Some(c) = cfg {
                wire = wire.saturating_add(1);
                bail_if!(base_wire.saturating_add(wire as u64) > c.max_stream_bytes, SE::StreamTooLarge);
            }
            out.try_push(b'\n')?;
            Ok(())
        })?;
        Ok(self.record(n))
    }
    #[doc = "Writes a `data:` payload, safely splitting multi-line input on `\\r\\n`, `\\n`, and `\\r` across separate `data:` lines."]
    pub fn data<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, SE> {
        let cfg = self.policy.limits();
        let (mut f, mut b) = self.policy.counters_mut().map_or((0, 0), |(ef, eb, _)| (*ef, *eb));
        let n = self.data_inner(data, cfg.as_ref(), &mut f, &mut b, out)?;
        if cfg.is_some()
            && let Some((ef, eb, _)) = self.policy.counters_mut()
        {
            (*ef, *eb) = (f, b);
        }
        Ok(n)
    }
    fn write_checked_field<S: ByteSink + ?Sized>(&mut self, prefix: &'static [u8], value: &[u8], out: &mut S) -> Result<usize, SE> {
        let line_len = prefix.len().saturating_add(value.len());
        self.check_field_budget(line_len)?;
        let n = self.write_single(prefix, value, out)?;
        self.commit_field_budget(line_len);
        Ok(n)
    }
    #[doc = "Writes an `event: <type>\\n` line, rejecting CR, LF, and NUL injection."]
    pub fn event<S: ByteSink + ?Sized>(&mut self, event_type: &[u8], out: &mut S) -> Result<usize, SE> {
        self.write_checked_field(b"event: ", event_type, out)
    }
    #[doc = "Writes an `id: <id>\\n` line, rejecting CR, LF, and NUL injection."]
    pub fn id<S: ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, SE> {
        self.write_checked_field(b"id: ", id, out)
    }
    fn retry_with_len<S: ByteSink + ?Sized>(&mut self, millis: u64, n: usize, out: &mut S) -> Result<usize, SE> {
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(8 + n)
        {
            dst[..7].copy_from_slice(b"retry: ");
            let _ = marbhttp_header_secure::_swar::write_u64_slice(millis, &mut dst[7..7 + n]);
            dst[7 + n] = b'\n';
            return Ok(self.record(8 + n));
        }
        write_retry_line(millis, n, out)?;
        Ok(self.record(8 + n))
    }
    #[doc = "Writes a `retry: <millis>\\n` line."]
    pub fn retry<S: ByteSink + ?Sized>(&mut self, millis: u64, out: &mut S) -> Result<usize, SE> {
        let digits = u64_dec_len(millis) as usize;
        let line_len = 7 + digits;
        self.check_field_budget(line_len)?;
        let n = self.retry_with_len(millis, digits, out)?;
        self.commit_field_budget(line_len);
        Ok(n)
    }
    fn check_comment_budget(&mut self, text: &[u8]) -> Result<Option<usize>, SE> {
        let Some(c) = self.policy.limits() else { return Ok(None) };
        let (line_len, comment_len) = (2usize.saturating_add(text.len()), 1usize.saturating_add(text.len()));
        let next_c = self.policy.counters_mut().map_or(comment_len, |(_, _, cb)| cb.saturating_add(comment_len));
        bail_if!(line_len > c.max_line_bytes, SE::LineTooLong);
        bail_if!(next_c > c.max_comment_bytes, SE::CommentTooLarge);
        self.check_stream_limit((line_len + 1) as u64)?;
        Ok(Some(next_c))
    }
    fn commit_comment_budget(&mut self, next_c: Option<usize>) {
        if let (Some(nc), Some((_, _, cb))) = (next_c, self.policy.counters_mut()) {
            *cb = nc;
        }
    }
    #[doc = "Writes a `: <text>\\n` comment line, rejecting CR, LF, and NUL injection."]
    pub fn comment<S: ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, SE> {
        if text.is_empty() {
            return self.keep_alive(out);
        }
        let next_c = self.check_comment_budget(text)?;
        let n = self.write_single(b": ", text, out)?;
        self.commit_comment_budget(next_c);
        Ok(n)
    }
    #[doc = "Writes a keep-alive ping comment (`:\\n`)."]
    pub fn keep_alive<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
        if let Some(c) = self.policy.limits() {
            bail_if!(1 > c.max_line_bytes, SE::LineTooLong);
            self.check_stream_limit(2)?;
        }
        out.try_extend_from_slice(b":\n")?;
        Ok(self.record(2))
    }
    #[doc = "Writes the blank event-dispatch line (`\\n`)."]
    pub fn end_event<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, SE> {
        self.check_stream_limit(1)?;
        out.try_push(b'\n')?;
        if let Some((ef, eb, cb)) = self.policy.counters_mut() {
            (*ef, *eb, *cb) = (0, 0, 0);
        }
        Ok(self.record(1))
    }
    #[doc = "Atomically encodes a complete structured [`SseEvent`] (optional comment, event, id, retry, multi-line data, and terminating blank line) into `out`."]
    pub fn encode_event<S: ByteSink + ?Sized>(&mut self, ev: &SseEvent<'_>, out: &mut S) -> Result<usize, SE> {
        let cfg = self.policy.limits();
        let (ef, eb, cb) = self.policy.counters_mut().map_or((0, 0, 0), |(ef, eb, cb)| (*ef, *eb, *cb));
        let n = self.encode_event_inner(ev, cfg.as_ref(), ef, eb, cb, out)?;
        if cfg.is_some()
            && let Some((ef, eb, cb)) = self.policy.counters_mut()
        {
            (*ef, *eb, *cb) = (0, 0, 0);
        }
        Ok(n)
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
    #[cfg(feature = "std")]
    #[doc = "Writes a `data:` payload directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    fn write_data_vectored<W: std::io::Write>(&mut self, data: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.data(data, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes an `event: <type>\\n` line directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    fn write_event_vectored<W: std::io::Write>(&mut self, event_type: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.event(event_type, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes an `id: <id>\\n` line directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    fn write_id_vectored<W: std::io::Write>(&mut self, id: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.id(id, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes a `: <text>\\n` comment line directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    fn write_comment_vectored<W: std::io::Write>(&mut self, text: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.comment(text, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes a `retry: <millis>\\n` line directly to `writer` without heap allocation when supported."]
    fn write_retry_vectored<W: std::io::Write>(&mut self, millis: u64, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.retry(millis, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes a keep-alive ping comment (`:\\n`) directly to `writer` without heap allocation when supported."]
    fn write_keep_alive_vectored<W: std::io::Write>(&mut self, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.keep_alive(s))
    }
    #[cfg(feature = "std")]
    #[doc = "Writes the blank event-dispatch line (`\\n`) directly to `writer` without heap allocation when supported."]
    fn write_end_event_vectored<W: std::io::Write>(&mut self, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.end_event(s))
    }
    #[cfg(feature = "std")]
    #[doc = "Atomically encodes and writes a complete [`SseEvent`] directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    fn write_encode_event_vectored<W: std::io::Write>(&mut self, ev: &SseEvent<'_>, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.encode_event(ev, s))
    }
}
#[doc(hidden)]
#[macro_export]
macro_rules! impl_sse_stream_encoder {
    (inherent $ty:ident) => {
        fn data<S: $crate::ByteSink + ?Sized>(&mut self, payload: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::data(self, payload, out) }
        fn event<S: $crate::ByteSink + ?Sized>(&mut self, name: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::event(self, name, out) }
        fn id<S: $crate::ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::id(self, id, out) }
        fn retry<S: $crate::ByteSink + ?Sized>(&mut self, ms: u64, out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::retry(self, ms, out) }
        fn comment<S: $crate::ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::comment(self, text, out) }
        fn keep_alive<S: $crate::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::keep_alive(self, out) }
        fn end_event<S: $crate::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::end_event(self, out) }
        fn encode_event<S: $crate::ByteSink + ?Sized>(&mut self, event: &$crate::sse::SseEvent<'_>, out: &mut S) -> Result<usize, $crate::sse::SseError> { $ty::encode_event(self, event, out) }
        fn wire_written(&self) -> u64 { $ty::wire_written(self) }
        fn reset(&mut self) { $ty::reset(self) }
    };
    (impl $(<$($g:ident $(: $b:path)?),*>)? for $ty:ty => |$s:ident| $target:expr) => {
        impl $(<$($g $(: $b)?),*>)? $crate::sse::SseStreamEncoder for $ty {
            fn data<S: $crate::ByteSink + ?Sized>(&mut self, payload: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.data(payload, out) }
            fn event<S: $crate::ByteSink + ?Sized>(&mut self, name: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.event(name, out) }
            fn id<S: $crate::ByteSink + ?Sized>(&mut self, id: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.id(id, out) }
            fn retry<S: $crate::ByteSink + ?Sized>(&mut self, ms: u64, out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.retry(ms, out) }
            fn comment<S: $crate::ByteSink + ?Sized>(&mut self, text: &[u8], out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.comment(text, out) }
            fn keep_alive<S: $crate::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.keep_alive(out) }
            fn end_event<S: $crate::ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.end_event(out) }
            fn encode_event<S: $crate::ByteSink + ?Sized>(&mut self, event: &$crate::sse::SseEvent<'_>, out: &mut S) -> Result<usize, $crate::sse::SseError> { let $s = self; $target.encode_event(event, out) }
            fn wire_written(&self) -> u64 { let $s = self; $target.wire_written() }
            fn reset(&mut self) { let $s = self; $target.reset() }
            #[cfg(feature = "std")]
            fn write_data_vectored<W: std::io::Write>(&mut self, data: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_data_vectored(&mut $target, data, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_event_vectored<W: std::io::Write>(&mut self, event_type: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_event_vectored(&mut $target, event_type, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_id_vectored<W: std::io::Write>(&mut self, id: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_id_vectored(&mut $target, id, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_comment_vectored<W: std::io::Write>(&mut self, text: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_comment_vectored(&mut $target, text, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_retry_vectored<W: std::io::Write>(&mut self, millis: u64, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_retry_vectored(&mut $target, millis, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_keep_alive_vectored<W: std::io::Write>(&mut self, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_keep_alive_vectored(&mut $target, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_end_event_vectored<W: std::io::Write>(&mut self, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_end_event_vectored(&mut $target, writer, scratch)
            }
            #[cfg(feature = "std")]
            fn write_encode_event_vectored<W: std::io::Write>(&mut self, ev: &$crate::sse::SseEvent<'_>, writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, $crate::sse::SseWriteError> {
                let $s = self;
                $crate::sse::SseStreamEncoder::write_encode_event_vectored(&mut $target, ev, writer, scratch)
            }
        }
    };
}
#[cfg(feature = "std")]
struct IoSliceBatch<'a, const N: usize> {
    iov: [std::io::IoSlice<'a>; N],
    cnt: usize,
}
#[cfg(feature = "std")]
impl<'a, const N: usize> IoSliceBatch<'a, N> {
    fn new() -> Self {
        Self { iov: [std::io::IoSlice::new(&[]); N], cnt: 0 }
    }
    fn flush<W: std::io::Write>(&mut self, writer: &mut W) -> Result<(), SseWriteError> {
        if self.cnt > 0 {
            crate::io::write_all_io_slices(writer, &self.iov[..self.cnt])?;
            self.cnt = 0;
        }
        Ok(())
    }
    fn push_one<W: std::io::Write>(&mut self, s: &'a [u8], writer: &mut W) -> Result<(), SseWriteError> {
        if self.cnt == N {
            self.flush(writer)?;
        }
        self.iov[self.cnt] = std::io::IoSlice::new(s);
        self.cnt += 1;
        Ok(())
    }
    fn push_pair<W: std::io::Write>(&mut self, a: &'a [u8], b: &'a [u8], writer: &mut W) -> Result<(), SseWriteError> {
        if self.cnt + 2 > N {
            self.flush(writer)?;
        }
        (self.iov[self.cnt], self.iov[self.cnt + 1]) = (std::io::IoSlice::new(a), std::io::IoSlice::new(b));
        self.cnt += 2;
        Ok(())
    }
    fn push_triple<W: std::io::Write>(&mut self, a: &'a [u8], b: &'a [u8], c: &'a [u8], writer: &mut W) -> Result<(), SseWriteError> {
        if self.cnt + 3 > N {
            self.flush(writer)?;
        }
        (self.iov[self.cnt], self.iov[self.cnt + 1], self.iov[self.cnt + 2]) = (std::io::IoSlice::new(a), std::io::IoSlice::new(b), std::io::IoSlice::new(c));
        self.cnt += 3;
        Ok(())
    }
}
#[cfg(feature = "std")]
impl<P: SseEncodePolicy> SseEncoder<P> {
    fn write_single_vectored<W: std::io::Write>(&mut self, prefix: &'static [u8], value: &[u8], writer: &mut W) -> Result<usize, SseWriteError> {
        bail_if!(has_cr_lf_or_nul(value), SseWriteError::Sse(SE::InvalidField));
        let total = prefix.len().checked_add(value.len()).and_then(|n| n.checked_add(1)).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
        crate::io::write_all_io_slices(writer, &[std::io::IoSlice::new(prefix), std::io::IoSlice::new(value), std::io::IoSlice::new(b"\n")])?;
        Ok(self.record(total))
    }
    fn write_checked_field_vectored<W: std::io::Write>(&mut self, prefix: &'static [u8], value: &[u8], writer: &mut W) -> Result<usize, SseWriteError> {
        let line_len = prefix.len().saturating_add(value.len());
        self.check_field_budget(line_len)?;
        let n = self.write_single_vectored(prefix, value, writer)?;
        self.commit_field_budget(line_len);
        Ok(n)
    }
    fn write_retry_vectored_impl<W: std::io::Write>(&mut self, millis: u64, writer: &mut W) -> Result<usize, SseWriteError> {
        let digits = u64_dec_len(millis) as usize;
        let line_len = 7 + digits;
        self.check_field_budget(line_len)?;
        let mut buf = [0u8; 32];
        buf[..7].copy_from_slice(b"retry: ");
        let _ = marbhttp_header_secure::_swar::write_u64_slice(millis, &mut buf[7..7 + digits]);
        buf[7 + digits] = b'\n';
        writer.write_all(&buf[..8 + digits])?;
        self.commit_field_budget(line_len);
        Ok(self.record(8 + digits))
    }
    fn write_keep_alive_vectored_impl<W: std::io::Write>(&mut self, writer: &mut W) -> Result<usize, SseWriteError> {
        if let Some(c) = self.policy.limits() {
            bail_if!(1 > c.max_line_bytes, SseWriteError::Sse(SE::LineTooLong));
            self.check_stream_limit(2)?;
        }
        writer.write_all(b":\n")?;
        Ok(self.record(2))
    }
    fn write_end_event_vectored_impl<W: std::io::Write>(&mut self, writer: &mut W) -> Result<usize, SseWriteError> {
        self.check_stream_limit(1)?;
        writer.write_all(b"\n")?;
        if let Some((ef, eb, cb)) = self.policy.counters_mut() {
            (*ef, *eb, *cb) = (0, 0, 0);
        }
        Ok(self.record(1))
    }
    fn push_event_headers_coalesced<'a, W: std::io::Write, const N: usize>(batch: &mut IoSliceBatch<'a, N>, ev: &SseEvent<'a>, retry_slice: &'a [u8], writer: &mut W) -> Result<bool, SseWriteError> {
        let mut need_nl = false;
        if let Some(text) = ev.comment {
            if text.is_empty() {
                batch.push_one(b":", writer)?;
            } else {
                batch.push_pair(b": ", text, writer)?;
            }
            need_nl = true;
        }
        if let Some(v) = ev.event {
            batch.push_pair(if need_nl { b"\nevent: " } else { b"event: " }, v, writer)?;
            need_nl = true;
        }
        if let Some(v) = ev.id {
            batch.push_pair(if need_nl { b"\nid: " } else { b"id: " }, v, writer)?;
            need_nl = true;
        }
        if !retry_slice.is_empty() {
            batch.push_one(retry_slice, writer)?;
            need_nl = true;
        }
        Ok(need_nl)
    }
    fn validate_data_lines_budget(base_wire: u64, data: &[u8], first_eol: Option<usize>, cfg: &SseConfig, fields: &mut usize, ev_bytes: &mut usize, wire: &mut usize) -> Result<(), SE> {
        Self::for_each_sse_line(data, first_eol, |seg| {
            let ll = if seg.is_empty() { 5 } else { 6usize.saturating_add(seg.len()) };
            Self::check_field_budget_raw(cfg, ll, 1, base_wire, fields, ev_bytes, wire)
        })
    }
    fn emit_data_lines_into_batch<'a, W: std::io::Write, const N: usize>(
        batch: &mut IoSliceBatch<'a, N>, (has_prev_line, trailing_nl): (bool, bool), base_wire: u64, data: &'a [u8], first_eol: Option<usize>, mut policy_state: Option<(&SseConfig, &mut usize, &mut usize, &mut usize)>,
        writer: &mut W,
    ) -> Result<usize, SseWriteError> {
        let (mut rem, mut eol, mut total, mut need_nl) = (data, first_eol, 0usize, has_prev_line);
        loop {
            let seg = eol.map_or(rem, |i| &rem[..i]);
            let needed = 1 + usize::from(!seg.is_empty());
            if batch.cnt + needed > N {
                if let Some((cfg, fields, ev_bytes, wire)) = policy_state.take() {
                    Self::validate_data_lines_budget(base_wire, rem, eol, cfg, fields, ev_bytes, wire)?;
                    if trailing_nl {
                        *wire = wire.saturating_add(1);
                        bail_if!(base_wire.saturating_add(*wire as u64) > cfg.max_stream_bytes, SseWriteError::Sse(SE::StreamTooLarge));
                    }
                }
                batch.flush(writer)?;
            }
            if let Some((cfg, ref mut fields, ref mut ev_bytes, ref mut wire)) = policy_state {
                let ll = if seg.is_empty() { 5 } else { 6usize.saturating_add(seg.len()) };
                Self::check_field_budget_raw(cfg, ll, 1, base_wire, fields, ev_bytes, wire)?;
            }
            let add = if seg.is_empty() {
                batch.push_one(if need_nl { b"\ndata:" } else { b"data:" }, writer)?;
                6
            } else {
                batch.push_pair(if need_nl { b"\ndata: " } else { b"data: " }, seg, writer)?;
                7usize.checked_add(seg.len()).ok_or(SseWriteError::Sse(SE::SinkOverflow))?
            };
            need_nl = true;
            total = total.checked_add(add).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
            let Some(i) = eol else { break };
            rem = &rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..];
            eol = find_eol_simd(rem);
        }
        if trailing_nl {
            if let Some((cfg, _, _, wire)) = policy_state {
                *wire = wire.saturating_add(1);
                bail_if!(base_wire.saturating_add(*wire as u64) > cfg.max_stream_bytes, SseWriteError::Sse(SE::StreamTooLarge));
            }
            total = total.checked_add(1).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
            batch.push_one(b"\n\n", writer)?;
        } else {
            batch.push_one(b"\n", writer)?;
        }
        batch.flush(writer)?;
        Ok(total)
    }
    fn write_single_data_vectored<W: std::io::Write>(data: &[u8], trailing_nl: bool, writer: &mut W) -> Result<(), SseWriteError> {
        if data.is_empty() {
            writer.write_all(if trailing_nl { b"data:\n\n" } else { b"data:\n" })?;
        } else {
            let suf: &[u8] = if trailing_nl { b"\n\n" } else { b"\n" };
            crate::io::write_all_io_slices(writer, &[std::io::IoSlice::new(b"data: "), std::io::IoSlice::new(data), std::io::IoSlice::new(suf)])?;
        }
        Ok(())
    }
    fn write_data_vectored_impl<W: std::io::Write>(&mut self, data: &[u8], writer: &mut W) -> Result<usize, SseWriteError> {
        let first_eol = find_eol_simd(data);
        let cfg = self.policy.limits();
        let (mut f, mut b, mut w) = self.policy.counters_mut().map_or((0, 0, 0), |(ef, eb, _)| (*ef, *eb, 0));
        let n = if first_eol.is_none() {
            let ll = if data.is_empty() { 5 } else { 6usize.checked_add(data.len()).ok_or(SseWriteError::Sse(SE::SinkOverflow))? };
            if let Some(ref c) = cfg {
                Self::check_field_budget_raw(c, ll, 1, self.wire_written, &mut f, &mut b, &mut w)?;
            }
            let total = ll.checked_add(1).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
            Self::write_single_data_vectored(data, false, writer)?;
            total
        } else {
            let mut batch = IoSliceBatch::<32>::new();
            let policy_state = cfg.as_ref().map(|c| (c, &mut f, &mut b, &mut w));
            Self::emit_data_lines_into_batch(&mut batch, (false, false), self.wire_written, data, first_eol, policy_state, writer)?
        };
        if cfg.is_some()
            && let Some((ef, eb, _)) = self.policy.counters_mut()
        {
            (*ef, *eb) = (f, b);
        }
        Ok(self.record(n))
    }
    fn write_encode_event_vectored_impl<W: std::io::Write>(&mut self, ev: &SseEvent<'_>, writer: &mut W) -> Result<usize, SseWriteError> {
        let cfg = self.policy.limits();
        let (mut fields, mut ev_bytes, mut c_bytes) = self.policy.counters_mut().map_or((0, 0, 0), |(ef, eb, cb)| (*ef, *eb, *cb));
        let (base_wire, mut wire) = (self.wire_written, 0usize);
        let (base_len, rn) = self.validate_event_headers(ev, cfg.as_ref(), &mut fields, &mut ev_bytes, &mut c_bytes, &mut wire)?;
        let has_pre_retry = ev.comment.is_some() || ev.event.is_some() || ev.id.is_some();
        let mut retry_buf = [0u8; 32];
        let retry_len = ev.retry.map_or(0, |ms| {
            let off = usize::from(has_pre_retry);
            if has_pre_retry {
                retry_buf[0] = b'\n';
            }
            retry_buf[off..off + 7].copy_from_slice(b"retry: ");
            let _ = marbhttp_header_secure::_swar::write_u64_slice(ms, &mut retry_buf[off + 7..off + 7 + rn]);
            off + 7 + rn
        });
        let first_eol = find_eol_simd(ev.data);
        let dlen = if first_eol.is_none() {
            let dline = if ev.data.is_empty() { 5 } else { 6usize.checked_add(ev.data.len()).ok_or(SseWriteError::Sse(SE::SinkOverflow))? };
            if let Some(ref c) = cfg {
                Self::check_field_budget_raw(c, dline, 2, base_wire, &mut fields, &mut ev_bytes, &mut wire)?;
            }
            let d = dline.checked_add(2).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
            if !has_pre_retry && retry_len == 0 {
                Self::write_single_data_vectored(ev.data, true, writer)?;
            } else {
                let mut batch = IoSliceBatch::<16>::new();
                let need_nl = Self::push_event_headers_coalesced(&mut batch, ev, &retry_buf[..retry_len], writer)?;
                if ev.data.is_empty() {
                    batch.push_one(if need_nl { b"\ndata:\n\n" } else { b"data:\n\n" }, writer)?;
                } else {
                    batch.push_triple(if need_nl { b"\ndata: " } else { b"data: " }, ev.data, b"\n\n", writer)?;
                }
                batch.flush(writer)?;
            }
            d
        } else {
            let mut batch = IoSliceBatch::<32>::new();
            let need_nl = Self::push_event_headers_coalesced(&mut batch, ev, &retry_buf[..retry_len], writer)?;
            let policy_state = cfg.as_ref().map(|c| (c, &mut fields, &mut ev_bytes, &mut wire));
            Self::emit_data_lines_into_batch(&mut batch, (need_nl, true), base_wire, ev.data, first_eol, policy_state, writer)?
        };
        let total = base_len.checked_add(dlen).ok_or(SseWriteError::Sse(SE::SinkOverflow))?;
        if let Some((ef, eb, cb)) = self.policy.counters_mut() {
            (*ef, *eb, *cb) = (0, 0, 0);
        }
        Ok(self.record(total))
    }
}
impl<P: SseEncodePolicy> SseStreamEncoder for SseEncoder<P> {
    crate::impl_sse_stream_encoder!(inherent SseEncoder);
    #[cfg(feature = "std")]
    fn write_data_vectored<W: std::io::Write>(&mut self, data: &[u8], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_data_vectored_impl(data, writer)
    }
    #[cfg(feature = "std")]
    fn write_event_vectored<W: std::io::Write>(&mut self, event_type: &[u8], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_checked_field_vectored(b"event: ", event_type, writer)
    }
    #[cfg(feature = "std")]
    fn write_id_vectored<W: std::io::Write>(&mut self, id: &[u8], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_checked_field_vectored(b"id: ", id, writer)
    }
    #[cfg(feature = "std")]
    fn write_comment_vectored<W: std::io::Write>(&mut self, text: &[u8], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        if text.is_empty() {
            return self.write_keep_alive_vectored_impl(writer);
        }
        let next_c = self.check_comment_budget(text)?;
        let n = self.write_single_vectored(b": ", text, writer)?;
        self.commit_comment_budget(next_c);
        Ok(n)
    }
    #[cfg(feature = "std")]
    fn write_retry_vectored<W: std::io::Write>(&mut self, millis: u64, writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_retry_vectored_impl(millis, writer)
    }
    #[cfg(feature = "std")]
    fn write_keep_alive_vectored<W: std::io::Write>(&mut self, writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_keep_alive_vectored_impl(writer)
    }
    #[cfg(feature = "std")]
    fn write_end_event_vectored<W: std::io::Write>(&mut self, writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_end_event_vectored_impl(writer)
    }
    #[cfg(feature = "std")]
    fn write_encode_event_vectored<W: std::io::Write>(&mut self, ev: &SseEvent<'_>, writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, SseWriteError> {
        self.write_encode_event_vectored_impl(ev, writer)
    }
}
#[cfg(feature = "alloc")]
mod alloc_sse {
    use super::*;
    use alloc::vec::Vec;
    #[doc = "Owned WHATWG §9.2 Server-Sent Event assembled by [`SseEventDecoder`]."]
    #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
    pub struct OwnedSseEvent {
        #[doc = "Event type bytes (defaults to `b\"message\"` per WHATWG §9.2)."]
        pub event: Vec<u8>,
        #[doc = "Joined `data:` payload bytes (multi-line `data:` fields joined with `\\n`)."]
        pub data: Vec<u8>,
        #[doc = "Persistent `Last-Event-ID` value active at dispatch time."]
        pub last_event_id: Vec<u8>,
        #[doc = "Optional `retry:` reconnection delay (milliseconds) observed on this event."]
        pub retry: Option<u64>,
    }
    impl OwnedSseEvent {
        #[doc = "Returns the event type as UTF-8."]
        pub fn event_str(&self) -> Result<&str, core::str::Utf8Error> {
            core::str::from_utf8(&self.event)
        }
        #[doc = "Returns the joined event data payload as UTF-8."]
        pub fn data_str(&self) -> Result<&str, core::str::Utf8Error> {
            core::str::from_utf8(&self.data)
        }
        #[doc = "Returns the persistent `Last-Event-ID` as UTF-8."]
        pub fn last_event_id_str(&self) -> Result<&str, core::str::Utf8Error> {
            core::str::from_utf8(&self.last_event_id)
        }
        #[doc = "Borrows this owned event as an [`SseEvent`] for re-encoding."]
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
    doc_struct_enum!(#[doc = "One pull step from [`SseEventDecoder::step`]."] #[must_use] #[derive(Clone, Debug, PartialEq, Eq, Hash)] pub enum SseEventStep {
        Event => "A complete WHATWG §9.2 event was dispatched." {
            event: OwnedSseEvent => "Assembled event with joined data, event type, and persistent `Last-Event-ID`.",
            consumed: usize => "Number of input wire bytes to advance before the next `step()` call.",
        }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
    });
    #[doc = "WHATWG §9.2 compliant SSE event assembler and `Last-Event-ID` tracker built on [`SseDecoder`]."]
    #[derive(Clone, Debug)]
    pub struct SseEventDecoder<P = SseConfig> {
        decoder: SseDecoder<P>,
        event_type: Vec<u8>,
        data: Vec<u8>,
        last_event_id: Vec<u8>,
        pending_id: Vec<u8>,
        retry: Option<u64>,
        event_retry: Option<u64>,
        has_data: bool,
        has_pending_id: bool,
    }
    impl<P: SsePolicy> SseEventDecoder<P> {
        #[doc = "Creates a new WHATWG §9.2 SSE event assembler enforcing `config`."]
        pub fn new(config: P) -> Self {
            Self::from_decoder(SseDecoder::new(config))
        }
        #[doc = "Wraps an existing [`SseDecoder`] in an event assembler."]
        pub fn from_decoder(decoder: SseDecoder<P>) -> Self {
            Self { decoder, event_type: Vec::new(), data: Vec::new(), last_event_id: Vec::new(), pending_id: Vec::new(), retry: None, event_retry: None, has_data: false, has_pending_id: false }
        }
        #[doc = "Seeds the initial persistent `Last-Event-ID` (rejecting CR, LF, and NUL)."]
        pub fn with_last_event_id(mut self, id: &[u8]) -> Result<Self, SE> {
            bail_if!(has_cr_lf_or_nul(id), SE::InvalidField);
            self.last_event_id.clear();
            self.last_event_id.extend_from_slice(id);
            Ok(self)
        }
        #[doc = "Resets the underlying decoder and all pending/persistent event state."]
        pub fn reset(&mut self) {
            self.decoder.reset();
            self.event_type.clear();
            self.data.clear();
            self.last_event_id.clear();
            self.pending_id.clear();
            (self.retry, self.event_retry, self.has_data, self.has_pending_id) = (None, None, false, false);
        }
        #[doc = "Returns a copy of the effective [`SseConfig`]."]
        pub fn config(&self) -> SseConfig {
            self.decoder.config()
        }
        #[doc = "Returns a copy of the decoder's full policy configuration."]
        pub const fn policy(&self) -> P {
            self.decoder.policy()
        }
        #[doc = "Returns a copy of the decoder's full policy configuration (compatibility alias for [`Self::policy`])."]
        pub const fn secure_config(&self) -> P {
            self.decoder.secure_config()
        }
        #[doc = "Returns cumulative wire bytes consumed so far."]
        pub const fn total_bytes(&self) -> u64 {
            self.decoder.total_bytes()
        }
        #[doc = "Returns the current persistent `Last-Event-ID` bytes."]
        pub fn last_event_id(&self) -> &[u8] {
            &self.last_event_id
        }
        #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."]
        pub const fn retry(&self) -> Option<u64> {
            self.retry
        }
        #[doc = "Returns a shared reference to the underlying [`SseDecoder`]."]
        pub const fn decoder(&self) -> &SseDecoder<P> {
            &self.decoder
        }
        #[doc = "Returns a mutable reference to the underlying [`SseDecoder`]."]
        pub const fn decoder_mut(&mut self) -> &mut SseDecoder<P> {
            &mut self.decoder
        }
        #[doc = "Checks end-of-stream state on EOF (per WHATWG §9.2, any incomplete pending event without a blank line is discarded)."]
        pub fn finish_eof(&mut self) -> Result<(), SE> {
            self.event_type.clear();
            self.data.clear();
            self.pending_id.clear();
            (self.event_retry, self.has_data, self.has_pending_id) = (None, false, false);
            self.decoder.finish_eof()
        }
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
        /// Advances decoding on `buf`, reusing `out`'s existing buffers on dispatch (avoiding allocations for default `message` types and unchanged `Last-Event-ID`).
        /// Returns `Ok((true, consumed))` when an event was written into `out`, or `Ok((false, consumed))` when more input is needed.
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
            let event = OwnedSseEvent {
                event: if self.event_type.is_empty() { b"message".to_vec() } else { core::mem::take(&mut self.event_type) },
                data: core::mem::take(&mut self.data),
                last_event_id: self.last_event_id.clone(),
                retry: self.event_retry.take(),
            };
            Ok(SseEventStep::Event { event, consumed })
        }
    }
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
    impl<P: SsePolicy> SseStreamDecoder for SseEventDecoder<P> {
        fn step(&mut self, b: &[u8]) -> Result<SseEventStep, SE> {
            SseEventDecoder::step(self, b)
        }
        fn step_into(&mut self, b: &[u8], o: &mut OwnedSseEvent) -> Result<(bool, usize), SE> {
            SseEventDecoder::step_into(self, b, o)
        }
        fn finish_eof(&mut self) -> Result<(), SE> {
            SseEventDecoder::finish_eof(self)
        }
        fn last_event_id(&self) -> &[u8] {
            SseEventDecoder::last_event_id(self)
        }
        fn retry(&self) -> Option<u64> {
            SseEventDecoder::retry(self)
        }
        fn config(&self) -> SseConfig {
            SseEventDecoder::config(self)
        }
    }
    fn sse_next_event_into<S: crate::body::PullByteSource, D: SseStreamDecoder, E: From<SE>>(
        src: &mut S, decoder: &mut D, done: &mut bool, out: &mut OwnedSseEvent, on_src: impl Copy + Fn(S::SourceError) -> E,
    ) -> Result<bool, E> {
        if *done {
            return Ok(false);
        }
        let cap = decoder.config().max_line_bytes.saturating_add(4);
        loop {
            src.maybe_reset();
            let (dispatched, consumed) = decoder.step_into(src.buffered(), out)?;
            src.advance(consumed, true);
            if dispatched {
                return Ok(true);
            }
            if !src.refill(cap, 0).map_err(|e| e.map_into(on_src, || SE::LineTooLong.into()))? {
                decoder.finish_eof()?;
                *done = true;
                return Ok(false);
            }
        }
    }
    macro_rules! impl_sse_pull_methods {
        ($err:ty, $src:ident, $on_src:expr) => {
            #[doc = "Reads and returns the next complete WHATWG §9.2 [`OwnedSseEvent`], or `Ok(None)` on EOF."]
            pub fn next_event(&mut self) -> Result<Option<OwnedSseEvent>, $err> {
                let mut event = OwnedSseEvent::default();
                Ok(self.next_event_into(&mut event)?.then_some(event))
            }
            #[doc = "Reads the next complete WHATWG §9.2 event into `out` (reusing its buffers), returning `Ok(true)` if an event was written or `Ok(false)` on EOF."]
            pub fn next_event_into(&mut self, out: &mut OwnedSseEvent) -> Result<bool, $err> {
                sse_next_event_into(&mut self.$src, &mut self.decoder, &mut self.done, out, $on_src)
            }
        };
    }
    #[cfg(feature = "std")]
    pub(super) mod std_sse {
        use super::*;
        define_io_codec_error!(#[doc = "Error returned by [`SseReader`]."] SseReadError, Sse(SE) => "SSE framing or DoS-limit error from the decoder.");
        define_io_codec_error!(#[doc = "Error returned by [`SseWriter`]."] SseWriteError, Sse(SE) => "SSE encoding or policy error from the encoder.");
        #[doc = "Ergonomic streaming Server-Sent Events writer over any [`std::io::Write`] and [`SseStreamEncoder`]."]
        #[derive(Debug)]
        pub struct SseWriter<W, E = SseEncoder> {
            io: crate::io::BufferedWriterCore<W>,
            encoder: E,
        }
        impl<W, E> SseWriter<W, E> {
            crate::io::impl_stream_writer_accessors!("SSE", "SSE encoder");
        }
        impl<W: std::io::Write, E: SseStreamEncoder> SseWriter<W, E> {
            fn write_vectored(&mut self, f: impl FnOnce(&mut E, &mut W, &mut Vec<u8>) -> Result<usize, SseWriteError>) -> Result<usize, SseWriteError> {
                let (w, scratch) = self.io.parts_mut();
                f(&mut self.encoder, w, scratch)
            }
            #[doc = "Writes a `data:` payload (splitting multi-line input) to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O."]
            pub fn data(&mut self, data: &[u8]) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_data_vectored(data, w, s))
            }
            #[doc = "Writes an `event: <type>\\n` line to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O."]
            pub fn event(&mut self, event_type: &[u8]) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_event_vectored(event_type, w, s))
            }
            #[doc = "Writes an `id: <id>\\n` line to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O."]
            pub fn id(&mut self, id: &[u8]) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_id_vectored(id, w, s))
            }
            #[doc = "Writes a `: <text>\\n` comment line to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O."]
            pub fn comment(&mut self, text: &[u8]) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_comment_vectored(text, w, s))
            }
            #[doc = "Atomically encodes and writes a complete structured [`SseEvent`] to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O."]
            pub fn encode_event(&mut self, ev: &SseEvent<'_>) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_encode_event_vectored(ev, w, s))
            }
            #[doc = "Writes a `retry: <millis>\\n` line to the underlying writer."]
            pub fn retry(&mut self, millis: u64) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_retry_vectored(millis, w, s))
            }
            #[doc = "Writes a keep-alive ping comment (`:\\n`) to the underlying writer."]
            pub fn keep_alive(&mut self) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_keep_alive_vectored(w, s))
            }
            #[doc = "Writes the blank event-dispatch line (`\\n`) to the underlying writer."]
            pub fn end_event(&mut self) -> Result<usize, SseWriteError> {
                self.write_vectored(|e, w, s| e.write_end_event_vectored(w, s))
            }
            #[doc = "Flushes the underlying writer."]
            pub fn flush(&mut self) -> Result<(), SseWriteError> {
                self.io.flush()
            }
            #[doc = "Returns total wire bytes written so far."]
            pub fn wire_written(&self) -> u64 {
                self.encoder.wire_written()
            }
        }
        #[doc = "Ergonomic streaming Server-Sent Events reader over any [`std::io::Read`] and [`SseStreamDecoder`]."]
        #[derive(Debug)]
        pub struct SseReader<R, D = SseEventDecoder, const BUF: usize = 4096> {
            io: crate::io::BufferedReaderCore<R, BUF>,
            decoder: D,
            done: bool,
        }
        impl<R, D, const BUF: usize> SseReader<R, D, BUF> {
            crate::io::impl_stream_reader_accessors!("SSE", D, "SSE decoder", { done: false });
        }
        impl<R, D: SseStreamDecoder, const BUF: usize> SseReader<R, D, BUF> {
            #[doc = "Returns the current persistent `Last-Event-ID` bytes."]
            pub fn last_event_id(&self) -> &[u8] {
                self.decoder.last_event_id()
            }
            #[doc = "Returns the most recent valid `retry:` reconnection delay in milliseconds, if any."]
            pub fn retry(&self) -> Option<u64> {
                self.decoder.retry()
            }
        }
        impl<R: std::io::Read, D: SseStreamDecoder, const BUF: usize> SseReader<R, D, BUF> {
            impl_sse_pull_methods!(SseReadError, io, SseReadError::Io);
        }
        impl<R: std::io::Read, D: SseStreamDecoder, const BUF: usize> core::iter::Iterator for SseReader<R, D, BUF> {
            type Item = Result<OwnedSseEvent, SseReadError>;
            fn next(&mut self) -> Option<Self::Item> {
                self.next_event().transpose()
            }
        }
    }
    /// Error returned by [`BodySse`].
    #[non_exhaustive]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BodySseError<E> {
        /// Underlying [`crate::Body`] error.
        Body(E),
        /// SSE framing or DoS-limit error from the decoder.
        Sse(SE),
    }
    crate::impl_two_variant_error!(BodySseError, Body, Sse(SE));
    /// `no_std + alloc` streaming Server-Sent Events decoder over any [`crate::Body`] and [`SseStreamDecoder`].
    ///
    /// Composes directly with `CodecBody`, `TimeoutBody`, `VerifyDigestBody`, and `RangeBody`.
    pub struct BodySse<B: crate::Body, D = SseEventDecoder> {
        pull: crate::body::BodyPullBuf<B>,
        decoder: D,
        done: bool,
    }
    impl<B: crate::Body + core::fmt::Debug, D: core::fmt::Debug> core::fmt::Debug for BodySse<B, D> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("BodySse")
                .field("body", self.pull.body())
                .field("decoder", &self.decoder)
                .field("has_current", &self.pull.has_current())
                .field("buf_len", &self.pull.buf_len())
                .field("done", &self.done)
                .finish()
        }
    }
    impl<B: crate::Body> BodySse<B, SseEventDecoder> {
        /// Wraps `body` with a new [`SseEventDecoder`] configured by `config`.
        pub fn with_config(body: B, config: SseConfig) -> Self {
            Self::new(body, SseEventDecoder::new(config))
        }
    }
    impl<B: crate::Body, D> BodySse<B, D> {
        /// Wraps `body` and `decoder` into a streaming `Body`-backed SSE event decoder.
        pub const fn new(body: B, decoder: D) -> Self {
            Self { pull: crate::body::BodyPullBuf::new(body), decoder, done: false }
        }
        /// Returns a shared reference to the underlying [`crate::Body`].
        pub const fn inner(&self) -> &B {
            self.pull.body()
        }
        /// Returns a mutable reference to the underlying [`crate::Body`].
        pub const fn inner_mut(&mut self) -> &mut B {
            self.pull.body_mut()
        }
        /// Consumes the reader and returns the underlying [`crate::Body`].
        pub fn into_inner(self) -> B {
            self.pull.into_body()
        }
        /// Returns a shared reference to the underlying SSE decoder.
        pub const fn decoder(&self) -> &D {
            &self.decoder
        }
        /// Returns a mutable reference to the underlying SSE decoder.
        pub const fn decoder_mut(&mut self) -> &mut D {
            &mut self.decoder
        }
    }
    impl<B: crate::Body, D: SseStreamDecoder> BodySse<B, D> {
        /// Returns the current persistent `Last-Event-ID` bytes.
        pub fn last_event_id(&self) -> &[u8] {
            self.decoder.last_event_id()
        }
        /// Returns the most recent valid `retry:` reconnection delay in milliseconds, if any.
        pub fn retry(&self) -> Option<u64> {
            self.decoder.retry()
        }
        impl_sse_pull_methods!(BodySseError<B::Error>, pull, BodySseError::Body);
    }
    impl<B: crate::Body, D: SseStreamDecoder> core::iter::Iterator for BodySse<B, D> {
        type Item = Result<OwnedSseEvent, BodySseError<B::Error>>;
        fn next(&mut self) -> Option<Self::Item> {
            self.next_event().transpose()
        }
    }
    /// Item yielded into [`SseBody`] for streaming SSE wire encoding.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SseBodyItem {
        /// Complete structured SSE event (encoded via [`SseStreamEncoder::encode_event`]).
        Event(OwnedSseEvent),
        /// Keep-alive ping comment (`:\n`).
        KeepAlive,
        /// Comment line (`: <text>\n`).
        Comment(Vec<u8>),
    }
    impl SseBodyItem {
        /// Creates an [`SseBodyItem::Event`] with the given `data` bytes and default `"message"` event type.
        pub fn data(data: impl Into<Vec<u8>>) -> Self {
            Self::Event(OwnedSseEvent { event: Vec::new(), data: data.into(), last_event_id: Vec::new(), retry: None })
        }
        /// Creates an [`SseBodyItem::Event`] from an [`OwnedSseEvent`].
        pub const fn event(ev: OwnedSseEvent) -> Self {
            Self::Event(ev)
        }
        /// Creates a keep-alive ping item (`:\n`).
        pub const fn keep_alive() -> Self {
            Self::KeepAlive
        }
        /// Creates a comment item (`: <text>\n`).
        pub fn comment(text: impl Into<Vec<u8>>) -> Self {
            Self::Comment(text.into())
        }
    }
    /// `no_std + alloc` streaming [`crate::Body`] adapter encoding [`SseBodyItem`] values via any [`SseStreamEncoder`].
    ///
    /// Composes directly with `CodecBody`, `DigestBody`, `TimeoutBody`, and `VerifyDigestBody`.
    #[derive(Clone, Debug)]
    pub struct SseBody<I, E = SseEncoder> {
        items: I,
        encoder: E,
        latched_err: Option<SE>,
        done: bool,
    }
    impl<I> SseBody<I, SseEncoder> {
        /// Creates a new [`SseBody`] with a default [`SseEncoder`] over `items`.
        pub fn from_items(items: I) -> Self {
            Self::new(items, SseEncoder::new())
        }
    }
    impl<I, E> SseBody<I, E> {
        /// Creates a new [`SseBody`] wrapping `items` and `encoder`.
        pub const fn new(items: I, encoder: E) -> Self {
            Self { items, encoder, latched_err: None, done: false }
        }
        /// Returns a shared reference to the underlying SSE encoder.
        pub const fn encoder(&self) -> &E {
            &self.encoder
        }
        /// Returns a mutable reference to the underlying SSE encoder.
        pub const fn encoder_mut(&mut self) -> &mut E {
            &mut self.encoder
        }
        /// Returns total wire bytes emitted so far.
        pub fn wire_written(&self) -> u64
        where
            E: SseStreamEncoder,
        {
            self.encoder.wire_written()
        }
    }
    impl<I: core::iter::Iterator<Item = SseBodyItem>, E: SseStreamEncoder> crate::Body for SseBody<I, E> {
        type Data = Vec<u8>;
        type Trailers = ();
        type Error = SE;
        fn next_frame(&mut self) -> crate::body::NextFrame<Self::Data, Self::Trailers, Self::Error> {
            if let Some(e) = self.latched_err {
                return Err(e);
            }
            if self.done {
                return Ok(None);
            }
            let Some(item) = self.items.next() else {
                self.done = true;
                return Ok(None);
            };
            let mut out = Vec::new();
            let res = match item {
                SseBodyItem::Event(ev) => {
                    let s = SseEvent {
                        event: (!ev.event.is_empty()).then_some(ev.event.as_slice()),
                        id: (!ev.last_event_id.is_empty()).then_some(ev.last_event_id.as_slice()),
                        retry: ev.retry,
                        comment: None,
                        data: &ev.data,
                    };
                    self.encoder.encode_event(&s, &mut out)
                }
                SseBodyItem::KeepAlive => self.encoder.keep_alive(&mut out),
                SseBodyItem::Comment(c) => self.encoder.comment(&c, &mut out),
            };
            match res {
                Ok(_) => Ok(Some(crate::BodyFrame::Data(out))),
                Err(e) => {
                    self.latched_err = Some(e);
                    self.done = true;
                    Err(e)
                }
            }
        }
        fn is_end_stream(&self) -> bool {
            self.done && self.latched_err.is_none()
        }
        fn size_hint(&self) -> crate::SizeHint {
            if self.done && self.latched_err.is_none() {
                crate::SizeHint::with_exact(0)
            } else {
                crate::SizeHint::default()
            }
        }
    }
}
#[cfg(feature = "std")]
pub use alloc_sse::std_sse::{SseReadError, SseReader, SseWriteError, SseWriter};
#[cfg(feature = "alloc")]
pub use alloc_sse::{BodySse, BodySseError, OwnedSseEvent, SseBody, SseBodyItem, SseEventDecoder, SseEventStep, SseStreamDecoder};
