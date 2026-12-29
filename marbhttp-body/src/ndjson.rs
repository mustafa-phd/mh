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
    Record => "One complete framed record slice (without RS/CR/LF delimiters)." { data: &'a [u8] => "Zero-copy record payload bytes.", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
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
fn scan_swar_prefix<const CHECK_CR: bool, const CHECK_RS: bool, const TRACK_ASCII: bool>(bytes: &[u8]) -> (usize, bool) {
    let (mut i, mut non_ascii) = (0usize, false);
    let (chunks32, _) = bytes.as_chunks::<32>();
    for ch in chunks32 {
        let w0 = u64::from_ne_bytes([ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7]]);
        let w1 = u64::from_ne_bytes([ch[8], ch[9], ch[10], ch[11], ch[12], ch[13], ch[14], ch[15]]);
        let w2 = u64::from_ne_bytes([ch[16], ch[17], ch[18], ch[19], ch[20], ch[21], ch[22], ch[23]]);
        let w3 = u64::from_ne_bytes([ch[24], ch[25], ch[26], ch[27], ch[28], ch[29], ch[30], ch[31]]);
        if (word_delim_mask::<CHECK_CR, CHECK_RS>(w0) | word_delim_mask::<CHECK_CR, CHECK_RS>(w1) | word_delim_mask::<CHECK_CR, CHECK_RS>(w2) | word_delim_mask::<CHECK_CR, CHECK_RS>(w3)) != 0 {
            break;
        }
        if TRACK_ASCII {
            non_ascii |= ((w0 | w1 | w2 | w3) & SWAR_HI) != 0;
        }
        i += 32;
    }
    while i + 8 <= bytes.len() {
        let w = u64::from_ne_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
        if word_delim_mask::<CHECK_CR, CHECK_RS>(w) != 0 {
            break;
        }
        if TRACK_ASCII {
            non_ascii |= (w & SWAR_HI) != 0;
        }
        i += 8;
    }
    (i, non_ascii)
}

#[inline]
fn scan_line_fused<const CHECK_RS: bool>(bytes: &[u8]) -> (Option<usize>, bool, bool) {
    let ((mut i, mut non_ascii), mut saw_rs) = (scan_swar_prefix::<false, CHECK_RS, true>(bytes), false);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            return (Some(i), non_ascii, saw_rs);
        }
        if CHECK_RS && b == RS {
            saw_rs = true;
            i += 1;
            let (adv, na) = scan_swar_prefix::<false, false, true>(&bytes[i..]);
            non_ascii |= na;
            i += adv;
            continue;
        }
        non_ascii |= (b & 0x80) != 0;
        i += 1;
    }
    (None, non_ascii, saw_rs)
}

#[inline]
fn scan_outbound_fused<const CHECK_RS: bool, const TRACK_ASCII: bool>(bytes: &[u8]) -> (bool, bool) {
    let (mut i, mut non_ascii) = scan_swar_prefix::<true, CHECK_RS, TRACK_ASCII>(bytes);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' || (CHECK_RS && b == RS) {
            return (true, non_ascii);
        }
        if TRACK_ASCII {
            non_ascii |= (b & 0x80) != 0;
        }
        i += 1;
    }
    (false, non_ascii)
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
    #[inline(always)]
    fn charge_stream(&mut self, n: usize) -> Result<(), NE> {
        let next = self.total_bytes.saturating_add(n as u64);
        if next > self.config.max_stream_bytes {
            return Err(self.fail(NE::StreamTooLarge));
        }
        self.total_bytes = next;
        Ok(())
    }
    #[inline]
    fn validate_record_inner(&mut self, data: &[u8], non_ascii: bool) -> Result<(), NE> {
        if data.len() > self.config.max_record_bytes {
            return Err(self.fail(NE::RecordTooLarge));
        } else if self.record_count >= self.config.max_records {
            return Err(self.fail(NE::TooManyRecords));
        } else if self.config.require_utf8 && non_ascii && core::str::from_utf8(data).is_err() {
            return Err(self.fail(NE::InvalidUtf8));
        }
        self.record_count += 1;
        Ok(())
    }
    #[doc = "Advances decoding on `buf`, yielding the next [`NdjsonStep`] and exact wire bytes consumed."]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<NS<'a>, NE> {
        if matches!(self.state, NdState::Errored) {
            return Err(self.latched());
        }
        let mut pos = 0usize;
        if matches!(self.state, NdState::Start) {
            match crate::check_utf8_bom(buf) {
                crate::BomCheck::Incomplete => return Ok(NS::Incomplete { consumed: 0 }),
                crate::BomCheck::Strip => {
                    self.charge_stream(3)?;
                    pos = 3;
                    self.line_flags |= LINE_SAW_BOM;
                    self.state = NdState::Line;
                }
                crate::BomCheck::None => {
                    self.state = NdState::Line;
                }
            }
        }
        let (is_seq, max_raw) = (matches!(self.config.format, NdjsonFormat::JsonSeq), self.config.max_record_bytes.saturating_add(1));
        loop {
            if pos >= buf.len() {
                return Ok(NS::Incomplete { consumed: pos });
            }
            let rem = &buf[pos..];
            if self.scanned > rem.len() {
                self.scanned = 0;
                self.line_flags = 0;
            }
            if is_seq && rem[0] != RS {
                return Err(self.fail(NE::MissingRecordSeparator));
            }
            let scan_start = if is_seq { self.scanned.max(1) } else { self.scanned };
            let scan_end = rem.len().min(max_raw.saturating_add(1));
            let (lf_opt, chunk_non_ascii, chunk_saw_rs) = if scan_start < scan_end {
                if is_seq {
                    scan_line_fused::<true>(&rem[scan_start..scan_end])
                } else {
                    scan_line_fused::<false>(&rem[scan_start..scan_end])
                }
            } else {
                (None, false, false)
            };
            let non_ascii = (self.line_flags & LINE_NON_ASCII) != 0 || chunk_non_ascii;
            let saw_rs = (self.line_flags & LINE_SAW_RS) != 0 || chunk_saw_rs;
            let had_bom = (self.line_flags & LINE_SAW_BOM) != 0;
            let lf = match lf_opt {
                Some(rel) => {
                    let e = scan_start + rel;
                    self.scanned = 0;
                    self.line_flags = 0;
                    e
                }
                None => {
                    if rem.len() > max_raw {
                        return Err(self.fail(NE::RecordTooLarge));
                    } else if self.total_bytes.saturating_add(rem.len() as u64) > self.config.max_stream_bytes {
                        return Err(self.fail(NE::StreamTooLarge));
                    }
                    self.scanned = rem.len();
                    self.line_flags = (u8::from(non_ascii) * LINE_NON_ASCII) | (u8::from(saw_rs) * LINE_SAW_RS) | (u8::from(had_bom) * LINE_SAW_BOM);
                    return Ok(NS::Incomplete { consumed: pos });
                }
            };
            self.charge_stream(lf + 1)?;
            pos += lf + 1;
            if is_seq {
                let payload = &rem[1..lf];
                if saw_rs {
                    return Err(self.fail(NE::InvalidRecord));
                }
                self.validate_record_inner(payload, non_ascii)?;
                return Ok(NS::Record { data: payload, consumed: pos });
            }
            let line = if lf > 0 && rem[lf - 1] == b'\r' { &rem[..lf - 1] } else { &rem[..lf] };
            if line.is_empty() && self.config.skip_empty_lines && !had_bom {
                continue;
            }
            self.validate_record_inner(line, non_ascii)?;
            return Ok(NS::Record { data: line, consumed: pos });
        }
    }
    #[doc = "Finalizes decoding at EOF given any unconsumed trailing bytes `rem`, returning an optional final NDJSON record when `allow_trailing_without_lf` is enabled."]
    pub fn finish_eof<'a>(&mut self, rem: &'a [u8]) -> Result<Option<&'a [u8]>, NE> {
        if matches!(self.state, NdState::Errored) {
            return Err(self.latched());
        } else if rem.is_empty() {
            return Ok(None);
        } else if matches!(self.config.format, NdjsonFormat::JsonSeq) || !self.config.allow_trailing_without_lf {
            return Err(self.fail(NE::TruncatedRecord));
        }
        self.charge_stream(rem.len())?;
        let line = rem.strip_suffix(b"\r").unwrap_or(rem);
        if line.is_empty() && self.config.skip_empty_lines {
            return Ok(None);
        }
        let non_ascii = !line.is_ascii();
        self.validate_record_inner(line, non_ascii)?;
        Ok(Some(line))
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
impl Default for NdjsonEncoder<NdjsonFormat> {
    #[inline(always)]
    fn default() -> Self {
        Self::ndjson()
    }
}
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
    #[inline(never)]
    fn write_record_raw_dyn(&mut self, record: &[u8], is_seq: bool, total: usize, out: &mut dyn ByteSink) -> Result<usize, NE> {
        let n = if !out.claim_is_zero_fill()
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
            write_atomic(out, |out| -> Result<(), NE> {
                out.reserve(total);
                if is_seq {
                    out.try_push(RS)?;
                }
                out.try_extend_from_slice(record)?;
                out.try_push(b'\n')?;
                Ok(())
            })?
        };
        (self.records_written, self.wire_written) = (self.records_written + 1, self.wire_written.saturating_add(n as u64));
        Ok(n)
    }
    #[inline(never)]
    fn write_record_dyn(&mut self, record: &[u8], out: &mut dyn ByteSink) -> Result<usize, NE> {
        let is_seq = matches!(self.policy.format(), NdjsonFormat::JsonSeq);
        let (bad, _) = if is_seq { scan_outbound_fused::<true, false>(record) } else { scan_outbound_fused::<false, false>(record) };
        bail_if!(bad, NE::InvalidRecord);
        let total = record.len().checked_add(1 + usize::from(is_seq)).ok_or(NE::SinkOverflow)?;
        self.write_record_raw_dyn(record, is_seq, total, out)
    }
    #[inline(never)]
    fn write_record_checked_dyn(&mut self, record: &[u8], cfg: &NdjsonConfig, out: &mut dyn ByteSink) -> Result<usize, NE> {
        let is_seq = matches!(cfg.format, NdjsonFormat::JsonSeq);
        bail_if!(record.len() > cfg.max_record_bytes, NE::RecordTooLarge);
        bail_if!(self.records_written >= cfg.max_records, NE::TooManyRecords);
        let total = record.len().checked_add(1 + usize::from(is_seq)).ok_or(NE::SinkOverflow)?;
        bail_if!(self.wire_written.saturating_add(total as u64) > cfg.max_stream_bytes, NE::StreamTooLarge);
        let (bad, non_ascii) = match (is_seq, cfg.require_utf8) {
            (true, true) => scan_outbound_fused::<true, true>(record),
            (true, false) => scan_outbound_fused::<true, false>(record),
            (false, true) => scan_outbound_fused::<false, true>(record),
            (false, false) => scan_outbound_fused::<false, false>(record),
        };
        bail_if!(bad, NE::InvalidRecord);
        bail_if!(cfg.require_utf8 && non_ascii && core::str::from_utf8(record).is_err(), NE::InvalidUtf8);
        self.write_record_raw_dyn(record, is_seq, total, out)
    }
    #[doc = "Atomically writes one framed record into `out`, enforcing any configured policy limits and rejecting embedded CR, LF, or (for JSON-seq) RS (`0x1E`) bytes."]
    #[inline(always)]
    pub fn write_record<S: ByteSink + ?Sized>(&mut self, record: &[u8], out: &mut S) -> Result<usize, NE> {
        let sink = &mut marbhttp_header_secure::binary_http::as_dyn_sink(out);
        match self.policy.limits() {
            Some(cfg) => self.write_record_checked_dyn(record, &cfg, sink),
            None => self.write_record_dyn(record, sink),
        }
    }
    #[doc = "Atomically writes one framed record into `out` while enforcing `cfg`'s DoS limits (`max_record_bytes`, `max_records`, `max_stream_bytes`) and optional UTF-8 validation in a single pass."]
    #[inline(always)]
    pub fn write_record_checked<S: ByteSink + ?Sized>(&mut self, record: &[u8], cfg: &NdjsonConfig, out: &mut S) -> Result<usize, NE> {
        self.write_record_checked_dyn(record, cfg, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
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
}
define_io_codec_error!(#[doc = "Error returned by [`NdjsonReader`]."] NdjsonReadError, Ndjson(NE) => "NDJSON/JSON-seq framing or DoS-limit error from the decoder.");
define_io_codec_error!(#[doc = "Error returned by [`NdjsonWriter`]."] NdjsonWriteError, Ndjson(NE) => "NDJSON/JSON-seq encoding error from the encoder.");
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming NDJSON / RFC 7464 JSON-seq reader over any [`std::io::Read`]."]
#[derive(Debug)]
pub struct NdjsonReader<R, const BUF: usize = 4096> {
    reader: R,
    decoder: NdjsonDecoder,
    buf: crate::io::SpillBuf<BUF>,
    eof: bool,
    done: bool,
    latched_err: Option<NE>,
}
#[cfg(feature = "std")]
impl<R, const BUF: usize> NdjsonReader<R, BUF> {
    #[doc = "Wraps `reader` and `decoder` into a streaming NDJSON / JSON-seq reader."]
    #[inline(always)]
    pub const fn new(reader: R, decoder: NdjsonDecoder) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::new(), eof: false, done: false, latched_err: None }
    }
    #[doc = "Wraps `reader` and `decoder` seeded with leftover `prefill` bytes."]
    #[inline]
    pub fn with_prefill(reader: R, decoder: NdjsonDecoder, prefill: &[u8]) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::with_prefill(prefill), eof: false, done: false, latched_err: None }
    }
    #[doc = "Returns a shared reference to the underlying decoder."]
    #[inline(always)]
    pub const fn decoder(&self) -> &NdjsonDecoder {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying decoder."]
    #[inline(always)]
    pub const fn decoder_mut(&mut self) -> &mut NdjsonDecoder {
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
impl<R: std::io::Read, const BUF: usize> NdjsonReader<R, BUF> {
    #[inline]
    fn refill(&mut self) -> Result<bool, NdjsonReadError> {
        let cap = self.decoder.config().max_record_bytes.saturating_add(4);
        self.buf.refill_state(&mut self.reader, &mut self.eof, cap, NdjsonReadError::Io, || NdjsonReadError::Ndjson(NE::RecordTooLarge))
    }
    #[inline]
    fn latch(slot: &mut Option<NE>, e: NE) -> NdjsonReadError {
        *slot = Some(e);
        NdjsonReadError::Ndjson(e)
    }
    #[inline(never)]
    fn next_record_into_sink_dyn(&mut self, out: &mut dyn ByteSink) -> Result<bool, NdjsonReadError> {
        if let Some(e) = self.latched_err {
            return Err(NdjsonReadError::Ndjson(e));
        }
        if self.done {
            return Ok(false);
        }
        loop {
            self.buf.maybe_reset();
            let saved = self.decoder.clone();
            match self.decoder.step(self.buf.buffered()).map_err(|e| Self::latch(&mut self.latched_err, e))? {
                NS::Record { data, consumed } => {
                    out.truncate(0);
                    if out.try_extend_from_slice(data).is_err() {
                        out.truncate(0);
                        self.decoder = saved;
                        return Err(NdjsonReadError::Ndjson(NE::SinkOverflow));
                    }
                    self.buf.advance(consumed, true);
                    return Ok(true);
                }
                NS::Incomplete { consumed } => {
                    self.buf.advance(consumed, true);
                    let refilled = self.refill().map_err(|err| match err {
                        NdjsonReadError::Ndjson(e) => Self::latch(&mut self.latched_err, e),
                        other => other,
                    })?;
                    if !refilled {
                        let saved_eof = self.decoder.clone();
                        let tail = self.decoder.finish_eof(self.buf.buffered()).map_err(|e| Self::latch(&mut self.latched_err, e))?;
                        if let Some(rec) = tail {
                            out.truncate(0);
                            if out.try_extend_from_slice(rec).is_err() {
                                out.truncate(0);
                                self.decoder = saved_eof;
                                return Err(NdjsonReadError::Ndjson(NE::SinkOverflow));
                            }
                            let n = self.buf.buffered().len();
                            self.buf.advance(n, true);
                            self.done = true;
                            return Ok(true);
                        }
                        self.done = true;
                        return Ok(false);
                    }
                }
            }
        }
    }
    #[doc = "Reads the next record into any [`ByteSink`] `out` (clearing and reusing it), returning `Ok(true)` if a record was read or `Ok(false)` at EOF.\n\nIf `out` overflows, returns `Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))` without advancing the stream or corrupting reader state, allowing retry with a larger sink."]
    #[inline(always)]
    pub fn next_record_into_sink<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<bool, NdjsonReadError> {
        self.next_record_into_sink_dyn(&mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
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
    writer: W,
    encoder: E,
    scratch: std::vec::Vec<u8>,
}
#[cfg(feature = "std")]
impl<W, E> NdjsonWriter<W, E> {
    #[doc = "Wraps `writer` and `encoder` into a streaming NDJSON / JSON-seq writer."]
    #[inline(always)]
    pub const fn new(writer: W, encoder: E) -> Self {
        Self { writer, encoder, scratch: std::vec::Vec::new() }
    }
    #[doc = "Returns a shared reference to the underlying encoder."]
    #[inline(always)]
    pub const fn encoder(&self) -> &E {
        &self.encoder
    }
    #[doc = "Returns a mutable reference to the underlying encoder."]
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
impl<W: std::io::Write, E: NdjsonStreamEncoder> NdjsonWriter<W, E> {
    #[doc = "Encodes and writes one framed record to the underlying writer, returning wire bytes written."]
    #[inline]
    pub fn write_record(&mut self, record: &[u8]) -> Result<usize, NdjsonWriteError> {
        crate::io::run_vec_flush_sink(&mut self.writer, &mut self.scratch, |s| self.encoder.write_record(record, s))
    }
    #[doc = "Flushes the underlying writer."]
    #[inline]
    pub fn flush(&mut self) -> Result<(), NdjsonWriteError> {
        self.writer.flush().map_err(NdjsonWriteError::Io)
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
