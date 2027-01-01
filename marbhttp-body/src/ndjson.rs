//! Zero-copy, stack-allocated, `no_std` streaming NDJSON (`application/x-ndjson`) and RFC 7464 JSON Text Sequences (`application/json-seq`) codec.
//!
//! ```rust
//! use marbhttp_body::{SliceSink, ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonStep}};
//! let (mut buf, mut enc) = ([0u8; 64], NdjsonEncoder::new(NdjsonFormat::Ndjson));
//! let mut sink = SliceSink::new(&mut buf);
//! enc.write_record(br#"{"a":1}"#, &mut sink).unwrap();
//! let mut dec = NdjsonDecoder::new(NdjsonConfig::new());
//! assert_eq!(dec.step(sink.as_slice()), Ok(NdjsonStep::Record { data: br#"{"a":1}"#, consumed: 8 }));
//! ```

use marbhttp_header_secure::{_swar::word_has_mask, bail_if, binary_http::write_atomic, doc_struct_enum, ByteSink, SinkOverflow};

#[doc = "Wire framing format for streaming JSON record codecs."]
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NdjsonFormat {
    #[doc = "Newline-delimited JSON (`application/x-ndjson`): `<json>\\n` (tolerant of `\\r\\n`)."]
    #[default]
    Ndjson,
    #[doc = "RFC 7464 JSON Text Sequences (`application/json-seq`): `0x1E <json> 0x0A`."]
    JsonSeq,
}
define_body_error!(#[doc = "Errors returned by NDJSON and RFC 7464 JSON-seq decoders and encoders."] NdjsonError {
    RecordTooLarge => "NDJSON/JSON-seq record exceeds maximum byte length", TooManyRecords => "NDJSON/JSON-seq stream exceeds maximum record count",
    StreamTooLarge => "NDJSON/JSON-seq stream exceeds maximum total byte budget", MissingRecordSeparator => "RFC 7464 JSON-seq record missing leading RS (0x1E) byte",
    TruncatedRecord => "NDJSON/JSON-seq record terminated without newline before EOF", InvalidRecord => "NDJSON/JSON-seq record contains forbidden delimiter byte",
    InvalidUtf8 => "NDJSON/JSON-seq record is not valid UTF-8", SinkOverflow => "destination byte sink overflow",
});
define_config_builders!(#[doc = "Limits and framing options for streaming NDJSON and RFC 7464 JSON-seq decoding."] NdjsonConfig {
    format: NdjsonFormat = NdjsonFormat::Ndjson => with_format : "Wire framing format: NDJSON or RFC 7464 JSON-seq (default: `NdjsonFormat::Ndjson`).",
    max_record_bytes: usize = 1024 * 1024 => with_max_record_bytes : "Maximum byte length of a single record excluding framing delimiters (default: 1 MiB).",
    max_records: usize = usize::MAX => with_max_records : "Maximum number of records per stream (default: unlimited).",
    max_stream_bytes: u64 = u64::MAX => with_max_stream_bytes : "Maximum cumulative wire bytes across the entire stream (default: unlimited).",
    require_utf8: bool = true => with_require_utf8 : "Require every record payload to be valid UTF-8 (default: `true`).",
    allow_trailing_without_lf: bool = false => with_allow_trailing_without_lf : "Allow a final NDJSON record without a trailing `\\n` at EOF (default: `false`; ignored for RFC 7464 JSON-seq).",
    skip_empty_lines: bool = true => with_skip_empty_lines : "Skip empty lines in NDJSON streams (default: `true`; ignored for RFC 7464 JSON-seq).",
});
impl NdjsonConfig {
    #[doc = "Creates a default configuration for RFC 7464 JSON Text Sequences (`application/json-seq`)."]
    #[inline(always)]
    pub const fn json_seq() -> Self {
        Self::new().with_format(NdjsonFormat::JsonSeq)
    }
}
doc_struct_enum!(#[doc = "One explicit-advance pull step from [`NdjsonDecoder::step`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum NdjsonStep<'a> {
    Record => "One complete framed record slice (without RS/CR/LF delimiters)." {
        data: &'a [u8] => "Zero-copy record payload bytes.",
        consumed: usize => "Number of input wire bytes to advance before the next `step()` call.",
    }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
});
type NE = NdjsonError;
type NS<'a> = NdjsonStep<'a>;
const RS: u8 = 0x1E;
const LINE_NON_ASCII: u8 = 1;
const LINE_SAW_RS: u8 = 2;
const LINE_SAW_BOM: u8 = 4;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline(always)]
fn word_delim_mask<const CHECK_CR: bool, const CHECK_RS: bool>(w: u64) -> u64 {
    word_has_mask(w, b'\n') | if CHECK_CR { word_has_mask(w, b'\r') } else { 0 } | if CHECK_RS { word_has_mask(w, RS) } else { 0 }
}

#[inline(always)]
fn swar_hit_pos<const TRACK_ASCII: bool>(base: usize, w: u64, m: u64, hi_acc: u64) -> (Option<usize>, bool) {
    let rel = (m.trailing_zeros() >> 3) as usize;
    let non_ascii = if TRACK_ASCII {
        let lo_mask = if rel == 0 { 0u64 } else { (1u64 << (rel << 3)).wrapping_sub(1) };
        ((hi_acc | (w & lo_mask)) & SWAR_HI) != 0
    } else {
        false
    };
    (Some(base + rel), non_ascii)
}

#[inline]
fn scan_delim_chunks<'a, const N: usize, const TRACK_ASCII: bool>(
    bytes: &'a [u8], mut delim_mask: impl FnMut(&[u8; N]) -> u32, mut hi_mask: impl FnMut(&[u8; N]) -> u32, i: &mut usize, hi_acc: &mut u64,
) -> Result<(usize, bool), &'a [u8]> {
    let mut hi_or = [0u8; N];
    let (chunks, rem) = bytes.as_chunks::<N>();
    for ch in chunks {
        let m = delim_mask(ch);
        if m != 0 {
            let rel = m.trailing_zeros() as usize;
            let non_ascii = TRACK_ASCII && ((hi_or.iter().fold(0u8, |a, &b| a | b) & 0x80) != 0 || (hi_mask(ch) & ((1u32 << rel).wrapping_sub(1))) != 0);
            return Ok((*i + rel, non_ascii));
        }
        if TRACK_ASCII {
            for k in 0..N {
                hi_or[k] |= ch[k];
            }
        }
        *i += N;
    }
    if TRACK_ASCII && (hi_or.iter().fold(0u8, |a, &b| a | b) & 0x80) != 0 {
        *hi_acc |= SWAR_HI;
    }
    Err(rem)
}

#[inline]
fn scan_delim_fused<const CHECK_CR: bool, const CHECK_RS: bool, const TRACK_ASCII: bool>(bytes: &[u8]) -> (Option<usize>, bool) {
    let (mut i, mut hi_acc) = (0usize, 0u64);
    let rem = match if CHECK_CR && CHECK_RS {
        scan_delim_chunks::<16, TRACK_ASCII>(bytes, |ch| u32::from(crate::mask16(ch, |b| (b == b'\n') | (b == b'\r') | (b == RS))), |ch| u32::from(crate::mask16(ch, |b| b >= 0x80)), &mut i, &mut hi_acc)
    } else {
        scan_delim_chunks::<32, TRACK_ASCII>(bytes, |ch| crate::mask32(ch, |b| (b == b'\n') | (CHECK_CR && b == b'\r') | (CHECK_RS && b == RS)), |ch| crate::mask32(ch, |b| b >= 0x80), &mut i, &mut hi_acc)
    } {
        Ok((pos, non_ascii)) => return (Some(pos), non_ascii),
        Err(rem) => rem,
    };
    let (c8, _) = rem.as_chunks::<8>();
    for ch in c8 {
        let w = u64::from_le_bytes(*ch);
        let m = word_delim_mask::<CHECK_CR, CHECK_RS>(w);
        if m != 0 {
            return swar_hit_pos::<TRACK_ASCII>(i, w, m, hi_acc);
        }
        if TRACK_ASCII {
            hi_acc |= w;
        }
        i += 8;
    }
    let mut hi_tail = 0u8;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || (CHECK_CR && b == b'\r') || (CHECK_RS && b == RS) {
            return (Some(i), TRACK_ASCII && (((hi_acc & SWAR_HI) != 0) || ((hi_tail & 0x80) != 0)));
        }
        if TRACK_ASCII {
            hi_tail |= b;
        }
        i += 1;
    }
    (None, TRACK_ASCII && (((hi_acc & SWAR_HI) != 0) || ((hi_tail & 0x80) != 0)))
}

#[inline]
fn scan_line_fused<const CHECK_RS: bool, const TRACK_ASCII: bool>(bytes: &[u8]) -> (Option<usize>, bool, bool) {
    let (hit, mut non_ascii) = scan_delim_fused::<false, CHECK_RS, TRACK_ASCII>(bytes);
    let Some(pos) = hit else {
        return (None, non_ascii, false);
    };
    if !CHECK_RS || bytes[pos] == b'\n' {
        return (Some(pos), non_ascii, false);
    }
    let (lf_rel, na2) = scan_delim_fused::<false, false, TRACK_ASCII>(&bytes[pos + 1..]);
    non_ascii |= na2;
    (lf_rel.map(|rel| pos + 1 + rel), non_ascii, true)
}

#[inline]
fn scan_outbound_fused<const CHECK_RS: bool, const TRACK_ASCII: bool>(bytes: &[u8]) -> (bool, bool) {
    let (hit, non_ascii) = scan_delim_fused::<true, CHECK_RS, TRACK_ASCII>(bytes);
    (hit.is_some(), non_ascii)
}

impl From<SinkOverflow> for NE {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NdState {
    Start,
    Line,
    Errored,
}
#[doc = "Stack-allocated, zero-copy streaming pull decoder for NDJSON (`application/x-ndjson`) and RFC 7464 JSON Text Sequences (`application/json-seq`)."]
#[derive(Clone, Debug)]
pub struct NdjsonDecoder {
    state: NdState,
    latched_err: u8,
    line_flags: u8,
    scanned: usize,
    record_count: usize,
    total_bytes: u64,
    config: NdjsonConfig,
}
impl NdjsonDecoder {
    #[doc = "Creates a new streaming NDJSON / JSON-seq decoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: NdjsonConfig) -> Self {
        Self { state: NdState::Start, latched_err: 0, line_flags: 0, scanned: 0, record_count: 0, total_bytes: 0, config }
    }
    #[doc = "Resets the decoder for reuse while preserving configuration."]
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::new(self.config);
    }
    #[doc = "Returns a copy of the decoder's configuration."]
    #[inline(always)]
    pub const fn config(&self) -> NdjsonConfig {
        self.config
    }
    #[doc = "Returns the number of records emitted so far."]
    #[inline(always)]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }
    #[doc = "Returns cumulative wire bytes consumed so far."]
    #[inline(always)]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    #[cold]
    #[inline(never)]
    fn fail(&mut self, err: NE) -> NE {
        (self.state, self.latched_err, self.line_flags, self.scanned) = (NdState::Errored, err._to_u8(), 0, 0);
        err
    }
    #[cold]
    #[inline(never)]
    fn latched(&self) -> NE {
        NE::_from_u8(self.latched_err).unwrap_or(NE::InvalidRecord)
    }
    #[inline]
    fn check_record_valid(&self, data: &[u8], non_ascii: bool) -> Result<(), NE> {
        if data.len() > self.config.max_record_bytes {
            return Err(NE::RecordTooLarge);
        } else if self.record_count >= self.config.max_records {
            return Err(NE::TooManyRecords);
        } else if self.config.require_utf8 && non_ascii && core::str::from_utf8(data).is_err() {
            return Err(NE::InvalidUtf8);
        }
        Ok(())
    }
    #[inline(always)]
    fn add_stream_bytes(&mut self, cur: u64, delta: u64) -> Result<u64, NE> {
        let next = cur.saturating_add(delta);
        if next > self.config.max_stream_bytes {
            Err(self.fail(NE::StreamTooLarge))
        } else {
            Ok(next)
        }
    }
    #[inline]
    fn step_with_sink<'a>(&mut self, buf: &'a [u8], on_record: impl FnMut(&'a [u8]) -> Result<(), SinkOverflow>) -> Result<NS<'a>, NE> {
        if matches!(self.state, NdState::Errored) {
            return Err(self.latched());
        }
        let (mut pos, mut pending_total, mut cur_state, mut cur_flags, mut cur_scanned) = (0usize, self.total_bytes, self.state, self.line_flags, self.scanned);
        if matches!(cur_state, NdState::Start) {
            match crate::check_utf8_bom(buf) {
                crate::BomCheck::Incomplete => return Ok(NS::Incomplete { consumed: 0 }),
                crate::BomCheck::Strip => {
                    pending_total = self.add_stream_bytes(pending_total, 3)?;
                    (pos, cur_flags, cur_state) = (3, cur_flags | LINE_SAW_BOM, NdState::Line);
                }
                crate::BomCheck::None => cur_state = NdState::Line,
            }
        }
        let (is_seq, max_raw, req_utf8) = (matches!(self.config.format, NdjsonFormat::JsonSeq), self.config.max_record_bytes.saturating_add(1), self.config.require_utf8);
        loop {
            if pos >= buf.len() {
                (self.state, self.total_bytes, self.line_flags, self.scanned) = (cur_state, pending_total, cur_flags, cur_scanned);
                return Ok(NS::Incomplete { consumed: pos });
            }
            let rem = &buf[pos..];
            if cur_scanned > rem.len() {
                (cur_scanned, cur_flags) = (0, 0);
            }
            if is_seq && rem[0] != RS {
                return Err(self.fail(NE::MissingRecordSeparator));
            }
            let scan_start = if is_seq { cur_scanned.max(1) } else { cur_scanned };
            let scan_end = rem.len().min(max_raw.saturating_add(1));
            let (lf_opt, chunk_non_ascii, chunk_saw_rs) = if scan_start < scan_end {
                match (is_seq, req_utf8) {
                    (true, true) => scan_line_fused::<true, true>(&rem[scan_start..scan_end]),
                    (true, false) => scan_line_fused::<true, false>(&rem[scan_start..scan_end]),
                    (false, true) => scan_line_fused::<false, true>(&rem[scan_start..scan_end]),
                    (false, false) => scan_line_fused::<false, false>(&rem[scan_start..scan_end]),
                }
            } else {
                (None, false, false)
            };
            let non_ascii = (cur_flags & LINE_NON_ASCII) != 0 || chunk_non_ascii;
            let saw_rs = (cur_flags & LINE_SAW_RS) != 0 || chunk_saw_rs;
            let had_bom = (cur_flags & LINE_SAW_BOM) != 0;
            let Some(rel) = lf_opt else {
                if rem.len() > max_raw {
                    return Err(self.fail(NE::RecordTooLarge));
                }
                self.add_stream_bytes(pending_total, rem.len() as u64)?;
                (self.state, self.total_bytes, self.scanned) = (cur_state, pending_total, rem.len());
                self.line_flags = (u8::from(non_ascii) * LINE_NON_ASCII) | (u8::from(saw_rs) * LINE_SAW_RS) | (u8::from(had_bom) * LINE_SAW_BOM);
                return Ok(NS::Incomplete { consumed: pos });
            };
            let lf = scan_start + rel;
            (cur_scanned, cur_flags) = (0, 0);
            pending_total = self.add_stream_bytes(pending_total, (lf + 1) as u64)?;
            pos += lf + 1;
            let payload = if is_seq {
                if saw_rs {
                    return Err(self.fail(NE::InvalidRecord));
                }
                &rem[1..lf]
            } else {
                let line = if lf > 0 && rem[lf - 1] == b'\r' { &rem[..lf - 1] } else { &rem[..lf] };
                if line.is_empty() && self.config.skip_empty_lines && !had_bom {
                    continue;
                }
                line
            };
            self.commit_record(cur_state, pending_total, payload, non_ascii, on_record)?;
            return Ok(NS::Record { data: payload, consumed: pos });
        }
    }
    #[inline]
    fn commit_record<'a>(&mut self, cur_state: NdState, next_total: u64, payload: &'a [u8], non_ascii: bool, on_record: impl FnOnce(&'a [u8]) -> Result<(), SinkOverflow>) -> Result<(), NE> {
        if let Err(e) = self.check_record_valid(payload, non_ascii) {
            return Err(self.fail(e));
        }
        if on_record(payload).is_err() {
            return Err(NE::SinkOverflow);
        }
        (self.state, self.total_bytes, self.line_flags, self.scanned) = (cur_state, next_total, 0, 0);
        self.record_count += 1;
        Ok(())
    }
    #[doc = "Advances decoding on `buf`, yielding the next [`NdjsonStep`] and exact wire bytes consumed."]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<NS<'a>, NE> {
        self.step_with_sink(buf, |_| Ok(()))
    }
    #[inline]
    fn finish_eof_with_sink<'a>(&mut self, mut rem: &'a [u8], on_record: impl FnOnce(&'a [u8]) -> Result<(), SinkOverflow>) -> Result<Option<&'a [u8]>, NE> {
        if matches!(self.state, NdState::Errored) {
            return Err(self.latched());
        }
        let (mut pending_total, mut had_bom, mut cur_state) = (self.total_bytes, (self.line_flags & LINE_SAW_BOM) != 0, self.state);
        if matches!(cur_state, NdState::Start) {
            if rem.is_empty() {
                return Ok(None);
            }
            if let Some(rest) = rem.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
                pending_total = self.add_stream_bytes(pending_total, 3)?;
                (rem, had_bom) = (rest, true);
            }
            cur_state = NdState::Line;
        }
        if rem.is_empty() {
            (self.state, self.total_bytes, self.line_flags, self.scanned) = (cur_state, pending_total, 0, 0);
            return Ok(None);
        } else if matches!(self.config.format, NdjsonFormat::JsonSeq) || !self.config.allow_trailing_without_lf {
            return Err(self.fail(NE::TruncatedRecord));
        }
        let next_total = self.add_stream_bytes(pending_total, rem.len() as u64)?;
        let (has_lf, non_ascii) = if self.config.require_utf8 { scan_delim_fused::<false, false, true>(rem) } else { scan_delim_fused::<false, false, false>(rem) };
        if has_lf.is_some() {
            return Err(self.fail(NE::InvalidRecord));
        }
        let line = rem.strip_suffix(b"\r").unwrap_or(rem);
        if line.is_empty() && self.config.skip_empty_lines && !had_bom {
            (self.state, self.total_bytes, self.line_flags, self.scanned) = (cur_state, next_total, 0, 0);
            return Ok(None);
        }
        self.commit_record(cur_state, next_total, line, non_ascii, on_record)?;
        Ok(Some(line))
    }
    #[doc = "Finalizes decoding at EOF given any unconsumed trailing bytes `rem`, returning an optional final NDJSON record when `allow_trailing_without_lf` is enabled."]
    pub fn finish_eof<'a>(&mut self, rem: &'a [u8]) -> Result<Option<&'a [u8]>, NE> {
        self.finish_eof_with_sink(rem, |_| Ok(()))
    }
}
#[doc = "Shared streaming NDJSON / RFC 7464 JSON-seq encoder interface unifying [`NdjsonEncoder`] and policy-enforcing wrappers."]
pub trait NdjsonStreamEncoder {
    #[doc = "Returns the encoder's wire format."]
    fn format(&self) -> NdjsonFormat;
    #[doc = "Returns the number of records written so far."]
    fn records_written(&self) -> usize;
    #[doc = "Returns total wire bytes written so far."]
    fn wire_written(&self) -> u64;
    #[doc = "Atomically writes one framed record into `out`, returning wire bytes written."]
    fn write_record<S: ByteSink + ?Sized>(&mut self, record: &[u8], out: &mut S) -> Result<usize, NE>;
    #[cfg(feature = "std")]
    #[doc = "Atomically validates and writes one framed record directly to `writer` using vectored [`std::io::IoSlice`] I/O when supported."]
    #[inline]
    fn write_record_vectored<W: std::io::Write>(&mut self, record: &[u8], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, NdjsonWriteError> {
        crate::io::run_vec_flush_sink(writer, scratch, |s| self.write_record(record, s))
    }
    #[cfg(feature = "std")]
    #[doc = "Validates and writes a slice of framed records directly to `writer`, coalescing [`std::io::IoSlice`] batches when supported."]
    #[inline]
    fn write_records_vectored<W: std::io::Write>(&mut self, records: &[&[u8]], writer: &mut W, scratch: &mut std::vec::Vec<u8>) -> Result<usize, NdjsonWriteError> {
        let mut total = 0usize;
        for &rec in records {
            total += self.write_record_vectored(rec, writer, scratch)?;
        }
        Ok(total)
    }
}
#[doc = "Zero-cost outbound policy trait parameterizing [`NdjsonEncoder`]."]
pub trait NdjsonEncodePolicy: Copy {
    #[doc = "Returns the encoder's wire format."]
    fn format(&self) -> NdjsonFormat;
    #[doc = "Returns optional DoS/UTF-8 enforcement limits (`None` for unchecked framing)."]
    #[inline(always)]
    fn limits(&self) -> Option<NdjsonConfig> {
        None
    }
}
impl NdjsonEncodePolicy for NdjsonFormat {
    #[inline(always)]
    fn format(&self) -> NdjsonFormat {
        *self
    }
}
impl NdjsonEncodePolicy for NdjsonConfig {
    #[inline(always)]
    fn format(&self) -> NdjsonFormat {
        self.format
    }
    #[inline(always)]
    fn limits(&self) -> Option<NdjsonConfig> {
        Some(*self)
    }
}
#[doc = "Stack-allocated, zero-allocation streaming encoder for NDJSON (`application/x-ndjson`) and RFC 7464 JSON Text Sequences (`application/json-seq`) targeting any [`ByteSink`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdjsonEncoder<P = NdjsonFormat> {
    policy: P,
    records_written: usize,
    wire_written: u64,
}
marbhttp_header_secure::impl_default!(NdjsonEncoder<NdjsonFormat> => Self::ndjson());
impl NdjsonEncoder<NdjsonFormat> {
    #[doc = "Creates a new NDJSON (`application/x-ndjson`) encoder."]
    #[inline(always)]
    pub const fn ndjson() -> Self {
        Self::new(NdjsonFormat::Ndjson)
    }
    #[doc = "Creates a new RFC 7464 JSON Text Sequences (`application/json-seq`) encoder."]
    #[inline(always)]
    pub const fn json_seq() -> Self {
        Self::new(NdjsonFormat::JsonSeq)
    }
}
impl<P> NdjsonEncoder<P> {
    #[doc = "Creates a new encoder from `policy` (an [`NdjsonFormat`] or policy config such as `SecureNdjsonConfig`)."]
    #[inline(always)]
    pub const fn new(policy: P) -> Self {
        Self { policy, records_written: 0, wire_written: 0 }
    }
    #[doc = "Resets counters while preserving format and policy."]
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.records_written, self.wire_written) = (0, 0);
    }
    #[doc = "Returns the number of records written so far."]
    #[inline(always)]
    pub const fn records_written(&self) -> usize {
        self.records_written
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`NdjsonWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> NdjsonWriter<W, Self> {
        NdjsonWriter::new(writer, self)
    }
}
impl<P: NdjsonEncodePolicy> NdjsonEncoder<P> {
    #[doc = "Returns the encoder's wire format."]
    #[inline(always)]
    pub fn format(&self) -> NdjsonFormat {
        self.policy.format()
    }
    #[doc = "Returns a copy of the encoder's policy."]
    #[inline(always)]
    pub const fn policy(&self) -> P {
        self.policy
    }
    #[doc = "Returns a copy of the effective underlying [`NdjsonConfig`] limits."]
    #[inline(always)]
    pub fn config(&self) -> NdjsonConfig {
        self.policy.limits().unwrap_or_else(|| NdjsonConfig::new().with_format(self.policy.format()))
    }
    #[inline]
    fn write_framed_record<S: ByteSink + ?Sized>(record: &[u8], is_seq: bool, total: usize, out: &mut S) -> Result<(), NE> {
        out.reserve(total);
        if is_seq {
            out.try_push(RS)?;
        }
        out.try_extend_from_slice(record)?;
        out.try_push(b'\n')?;
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn write_record_fallback<S: ByteSink + ?Sized>(record: &[u8], is_seq: bool, total: usize, out: &mut S) -> Result<usize, NE> {
        write_atomic(out, |out| Self::write_framed_record(record, is_seq, total, out))
    }
    #[inline]
    fn write_record_raw<S: ByteSink + ?Sized>(&mut self, record: &[u8], is_seq: bool, total: usize, out: &mut S) -> Result<usize, NE> {
        let n = if out.is_unbounded() {
            Self::write_framed_record(record, is_seq, total, out)?;
            total
        } else if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            let p = usize::from(is_seq);
            if is_seq {
                dst[0] = RS;
            }
            dst[p..p + record.len()].copy_from_slice(record);
            dst[total - 1] = b'\n';
            total
        } else {
            Self::write_record_fallback(record, is_seq, total, out)?
        };
        (self.records_written, self.wire_written) = (self.records_written + 1, self.wire_written.saturating_add(n as u64));
        Ok(n)
    }
    #[inline]
    fn validate_outbound_unchecked(record: &[u8], is_seq: bool) -> Result<usize, NE> {
        let (bad, _) = if is_seq { scan_outbound_fused::<true, false>(record) } else { scan_outbound_fused::<false, false>(record) };
        bail_if!(bad, NE::InvalidRecord);
        record.len().checked_add(1 + usize::from(is_seq)).ok_or(NE::SinkOverflow)
    }
    #[inline]
    fn validate_outbound_checked_at(record: &[u8], cfg: &NdjsonConfig, records_written: usize, wire_written: u64) -> Result<(bool, usize), NE> {
        let is_seq = matches!(cfg.format, NdjsonFormat::JsonSeq);
        bail_if!(record.len() > cfg.max_record_bytes, NE::RecordTooLarge);
        bail_if!(records_written >= cfg.max_records, NE::TooManyRecords);
        let total = record.len().checked_add(1 + usize::from(is_seq)).ok_or(NE::SinkOverflow)?;
        bail_if!(wire_written.saturating_add(total as u64) > cfg.max_stream_bytes, NE::StreamTooLarge);
        let (bad, non_ascii) = match (is_seq, cfg.require_utf8) {
            (true, true) => scan_outbound_fused::<true, true>(record),
            (true, false) => scan_outbound_fused::<true, false>(record),
            (false, true) => scan_outbound_fused::<false, true>(record),
            (false, false) => scan_outbound_fused::<false, false>(record),
        };
        bail_if!(bad, NE::InvalidRecord);
        bail_if!(cfg.require_utf8 && non_ascii && core::str::from_utf8(record).is_err(), NE::InvalidUtf8);
        Ok((is_seq, total))
    }
    #[inline]
    fn validate_outbound_checked(&self, record: &[u8], cfg: &NdjsonConfig) -> Result<(bool, usize), NE> {
        Self::validate_outbound_checked_at(record, cfg, self.records_written, self.wire_written)
    }
    #[doc = "Atomically writes one framed record into `out`, enforcing any configured policy limits and rejecting embedded CR, LF, or (for JSON-seq) RS (`0x1E`) bytes."]
    #[inline]
    pub fn write_record<S: ByteSink + ?Sized>(&mut self, record: &[u8], out: &mut S) -> Result<usize, NE> {
        match self.policy.limits() {
            Some(cfg) => self.write_record_checked(record, &cfg, out),
            None => {
                let is_seq = matches!(self.policy.format(), NdjsonFormat::JsonSeq);
                let total = Self::validate_outbound_unchecked(record, is_seq)?;
                self.write_record_raw(record, is_seq, total, out)
            }
        }
    }
    #[doc = "Atomically writes one framed record into `out` while enforcing `cfg`'s DoS limits (`max_record_bytes`, `max_records`, `max_stream_bytes`) and optional UTF-8 validation in a single pass."]
    #[inline]
    pub fn write_record_checked<S: ByteSink + ?Sized>(&mut self, record: &[u8], cfg: &NdjsonConfig, out: &mut S) -> Result<usize, NE> {
        let (is_seq, total) = self.validate_outbound_checked(record, cfg)?;
        self.write_record_raw(record, is_seq, total, out)
    }
}
impl<P: NdjsonEncodePolicy> NdjsonStreamEncoder for NdjsonEncoder<P> {
    #[inline(always)]
    fn format(&self) -> NdjsonFormat {
        NdjsonEncoder::format(self)
    }
    #[inline(always)]
    fn records_written(&self) -> usize {
        NdjsonEncoder::records_written(self)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        NdjsonEncoder::wire_written(self)
    }
    #[inline]
    fn write_record<S: ByteSink + ?Sized>(&mut self, record: &[u8], out: &mut S) -> Result<usize, NE> {
        NdjsonEncoder::write_record(self, record, out)
    }
    #[cfg(feature = "std")]
    #[inline]
    fn write_record_vectored<W: std::io::Write>(&mut self, record: &[u8], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, NdjsonWriteError> {
        let (is_seq, total) = match self.policy.limits() {
            Some(cfg) => self.validate_outbound_checked(record, &cfg)?,
            None => {
                let is_seq = matches!(self.policy.format(), NdjsonFormat::JsonSeq);
                (is_seq, Self::validate_outbound_unchecked(record, is_seq)?)
            }
        };
        if is_seq {
            let rs = [RS];
            let iov = [std::io::IoSlice::new(&rs), std::io::IoSlice::new(record), std::io::IoSlice::new(b"\n")];
            crate::io::write_all_io_slices(writer, &iov)?;
        } else {
            let iov = [std::io::IoSlice::new(record), std::io::IoSlice::new(b"\n")];
            crate::io::write_all_io_slices(writer, &iov)?;
        }
        (self.records_written, self.wire_written) = (self.records_written + 1, self.wire_written.saturating_add(total as u64));
        Ok(total)
    }
    #[cfg(feature = "std")]
    #[inline]
    fn write_records_vectored<W: std::io::Write>(&mut self, records: &[&[u8]], writer: &mut W, _scratch: &mut std::vec::Vec<u8>) -> Result<usize, NdjsonWriteError> {
        const RS_BYTE: [u8; 1] = [RS];
        let limits = self.policy.limits();
        let is_seq = matches!(self.policy.format(), NdjsonFormat::JsonSeq);
        let slices_per_rec = if is_seq { 3usize } else { 2usize };
        let (mut total_written, mut idx) = (0usize, 0usize);
        while idx < records.len() {
            let mut iov = [std::io::IoSlice::new(&[]); 32];
            let (mut cnt, mut batch_recs, mut batch_bytes, mut batch_err) = (0usize, 0usize, 0usize, None);
            while idx < records.len() && cnt + slices_per_rec <= iov.len() {
                let rec = records[idx];
                let res = match limits {
                    Some(cfg) => Self::validate_outbound_checked_at(rec, &cfg, self.records_written + batch_recs, self.wire_written.saturating_add(batch_bytes as u64)).map(|(_, n)| n),
                    None => Self::validate_outbound_unchecked(rec, is_seq),
                };
                match res {
                    Ok(n) => {
                        if is_seq {
                            iov[cnt] = std::io::IoSlice::new(&RS_BYTE);
                            iov[cnt + 1] = std::io::IoSlice::new(rec);
                            iov[cnt + 2] = std::io::IoSlice::new(b"\n");
                            cnt += 3;
                        } else {
                            iov[cnt] = std::io::IoSlice::new(rec);
                            iov[cnt + 1] = std::io::IoSlice::new(b"\n");
                            cnt += 2;
                        }
                        batch_recs += 1;
                        batch_bytes += n;
                        idx += 1;
                    }
                    Err(e) => {
                        batch_err = Some(e);
                        break;
                    }
                }
            }
            if cnt > 0 {
                crate::io::write_all_io_slices(writer, &iov[..cnt])?;
                self.records_written += batch_recs;
                self.wire_written = self.wire_written.saturating_add(batch_bytes as u64);
                total_written += batch_bytes;
            }
            if let Some(e) = batch_err {
                return Err(NdjsonWriteError::Ndjson(e));
            }
        }
        Ok(total_written)
    }
}
define_io_codec_error!(#[doc = "Error returned by [`NdjsonReader`]."] NdjsonReadError, Ndjson(NE) => "NDJSON/JSON-seq framing or DoS-limit error from the decoder.");
define_io_codec_error!(#[doc = "Error returned by [`NdjsonWriter`]."] NdjsonWriteError, Ndjson(NE) => "NDJSON/JSON-seq encoding error from the encoder.");
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming NDJSON / RFC 7464 JSON-seq reader over any [`std::io::Read`]."]
#[derive(Debug)]
pub struct NdjsonReader<R, const BUF: usize = 4096> {
    io: crate::io::BufferedReaderCore<R, BUF>,
    decoder: NdjsonDecoder,
    done: bool,
    latched_err: Option<NE>,
}
#[cfg(feature = "std")]
impl<R, const BUF: usize> NdjsonReader<R, BUF> {
    crate::io::impl_stream_reader_accessors!("NDJSON / JSON-seq", NdjsonDecoder, "decoder", { done: false, latched_err: None });
}
#[cfg(feature = "std")]
impl<R: std::io::Read, const BUF: usize> NdjsonReader<R, BUF> {
    #[inline]
    fn refill(&mut self) -> Result<bool, NdjsonReadError> {
        let cap = self.decoder.config().max_record_bytes.saturating_add(5);
        self.io.refill(cap, NdjsonReadError::Io, || NdjsonReadError::Ndjson(NE::RecordTooLarge))
    }
    #[inline]
    fn latch(slot: &mut Option<NE>, e: NE) -> NdjsonReadError {
        *slot = Some(e);
        NdjsonReadError::Ndjson(e)
    }
    #[inline]
    fn copy_into_sink<S: ByteSink + ?Sized>(out: &mut S, data: &[u8]) -> Result<(), SinkOverflow> {
        out.truncate(0);
        if out.try_extend_from_slice(data).is_err() {
            out.truncate(0);
            return Err(SinkOverflow);
        }
        Ok(())
    }
    /// Reads the next record into any [`ByteSink`] `out` (clearing and reusing it), returning `Ok(true)` if a record was read or `Ok(false)` at EOF.
    ///
    /// If `out` overflows, returns `Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))` without advancing the stream or corrupting reader state, allowing retry with a larger sink.
    #[inline]
    pub fn next_record_into_sink<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<bool, NdjsonReadError> {
        if let Some(e) = self.latched_err {
            return Err(NdjsonReadError::Ndjson(e));
        }
        if self.done {
            return Ok(false);
        }
        loop {
            self.io.maybe_reset();
            match self.decoder.step_with_sink(self.io.buffered(), |data| Self::copy_into_sink(out, data)) {
                Ok(NS::Record { consumed, .. }) => {
                    self.io.advance(consumed, true);
                    return Ok(true);
                }
                Ok(NS::Incomplete { consumed }) => {
                    self.io.advance(consumed, true);
                    let refilled = self.refill().map_err(|err| match err {
                        NdjsonReadError::Ndjson(e) => Self::latch(&mut self.latched_err, e),
                        other => other,
                    })?;
                    if !refilled {
                        let tail = match self.decoder.finish_eof_with_sink(self.io.buffered(), |rec| Self::copy_into_sink(out, rec)) {
                            Ok(t) => t,
                            Err(NE::SinkOverflow) => return Err(NdjsonReadError::Ndjson(NE::SinkOverflow)),
                            Err(e) => return Err(Self::latch(&mut self.latched_err, e)),
                        };
                        if tail.is_some() {
                            let n = self.io.buffered().len();
                            self.io.advance(n, true);
                            self.done = true;
                            return Ok(true);
                        }
                        self.done = true;
                        return Ok(false);
                    }
                }
                Err(NE::SinkOverflow) => return Err(NdjsonReadError::Ndjson(NE::SinkOverflow)),
                Err(e) => return Err(Self::latch(&mut self.latched_err, e)),
            }
        }
    }
    #[doc = "Reads the next record into `out` (clearing and reusing its buffer), returning `Ok(true)` if a record was read or `Ok(false)` at EOF."]
    #[inline]
    pub fn next_record_into(&mut self, out: &mut alloc::vec::Vec<u8>) -> Result<bool, NdjsonReadError> {
        self.next_record_into_sink(out)
    }
    #[doc = "Reads and returns the next record as an owned `Vec<u8>`, or `Ok(None)` at EOF."]
    pub fn next_record(&mut self) -> Result<Option<alloc::vec::Vec<u8>>, NdjsonReadError> {
        let mut out = alloc::vec::Vec::new();
        Ok(self.next_record_into(&mut out)?.then_some(out))
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, const BUF: usize> core::iter::Iterator for NdjsonReader<R, BUF> {
    type Item = Result<alloc::vec::Vec<u8>, NdjsonReadError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().transpose()
    }
}
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming NDJSON / RFC 7464 JSON-seq writer over any [`std::io::Write`] and [`NdjsonStreamEncoder`]."]
#[derive(Debug)]
pub struct NdjsonWriter<W, E = NdjsonEncoder> {
    io: crate::io::BufferedWriterCore<W>,
    encoder: E,
}
#[cfg(feature = "std")]
impl<W, E> NdjsonWriter<W, E> {
    crate::io::impl_stream_writer_accessors!("NDJSON / JSON-seq", "encoder");
}
#[cfg(feature = "std")]
impl<W: std::io::Write, E: NdjsonStreamEncoder> NdjsonWriter<W, E> {
    #[doc = "Encodes and writes one framed record to the underlying writer using zero-copy vectored [`std::io::IoSlice`] I/O, returning wire bytes written."]
    #[inline]
    pub fn write_record(&mut self, record: &[u8]) -> Result<usize, NdjsonWriteError> {
        let (w, scratch) = self.io.parts_mut();
        self.encoder.write_record_vectored(record, w, scratch)
    }
    #[doc = "Encodes and writes a slice of framed records to the underlying writer using coalesced zero-copy vectored [`std::io::IoSlice`] I/O, returning total wire bytes written."]
    #[inline]
    pub fn write_records_vectored(&mut self, records: &[&[u8]]) -> Result<usize, NdjsonWriteError> {
        let (w, scratch) = self.io.parts_mut();
        self.encoder.write_records_vectored(records, w, scratch)
    }
    #[doc = "Flushes the underlying writer."]
    #[inline]
    pub fn flush(&mut self) -> Result<(), NdjsonWriteError> {
        self.io.flush()
    }
    #[doc = "Returns the number of records written so far."]
    #[inline(always)]
    pub fn records_written(&self) -> usize {
        self.encoder.records_written()
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub fn wire_written(&self) -> u64 {
        self.encoder.wire_written()
    }
}
