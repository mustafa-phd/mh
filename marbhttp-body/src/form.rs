//! Zero-copy, stack-allocated, `no_std` streaming pull & slice `application/x-www-form-urlencoded` codec (WHATWG URL Standard §5).
//!
//! ```rust
//! use marbhttp_body::{SliceSink, form::{FormConfig, FormDecoder, FormEncoder, FormStep}};
//! let (mut buf, mut enc) = ([0u8; 64], FormEncoder::new());
//! let mut sink = SliceSink::new(&mut buf);
//! enc.field(b"q", b"a b", &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"q=a+b");
//! let mut dec = FormDecoder::new(FormConfig::new());
//! assert_eq!(dec.step(sink.as_slice()), Ok(FormStep::Name { data: b"q", consumed: 1 }));
//! ```

use marbhttp_header_secure::{
    _swar::{word_has_mask, HEX_UPPER},
    bail_if,
    binary_http::write_atomic,
    doc_struct_enum, ByteSink, SinkOverflow, SliceSink, HEX_LUT,
};

use crate::{find_byte_simd, find_simd_32_16, find_simd_swar};

const FORM_SAFE_MASK: [u64; 2] = {
    let (mut m, mut i) = ([0u64; 2], 0usize);
    while i < 128 {
        let b = i as u8;
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            m[i >> 6] |= 1u64 << (i & 63);
        }
        i += 1;
    }
    m
};
#[inline(always)]
const fn is_form_safe(b: u8) -> bool {
    b < 128 && (FORM_SAFE_MASK[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
}
#[inline(always)]
const fn is_form_unquoted(b: u8, is_name: bool) -> bool {
    b != 0 && b != b'&' && b != b'+' && b != b'%' && (!is_name || b != b'=')
}
define_body_error!(
    #[doc = "Errors returned by `application/x-www-form-urlencoded` decoders and encoders."]
    FormError {
        TooManyFields => "form exceeds maximum field count",
        NameTooLong => "form field name exceeds maximum byte length",
        ValueTooLong => "form field value exceeds maximum byte length",
        TotalBytesTooLarge => "form payload exceeds maximum total byte budget",
        InvalidPercentEncoding => "invalid percent-encoding in form field",
        NullByte => "forbidden NUL byte in form field",
        InvalidUtf8 => "invalid UTF-8 in form field",
        SinkOverflow => "destination byte sink overflow",
    }
);
define_config_builders!(#[doc = "Limits and validation flags for streaming `application/x-www-form-urlencoded` decoding."] FormConfig {
    max_fields: usize = 1024 => with_max_fields : "Maximum number of non-empty form fields (default: 1024).",
    max_name_bytes: usize = 4096 => with_max_name_bytes : "Maximum decoded byte length of a single field name (default: 4096).",
    max_value_bytes: usize = 1024 * 1024 => with_max_value_bytes : "Maximum decoded byte length of a single field value (default: 1 MiB).",
    max_total_bytes: u64 = 16 * 1024 * 1024 => with_max_total_bytes : "Maximum cumulative wire bytes across the entire form body (default: 16 MiB).",
    strict_percent: bool = true => with_strict_percent : "Reject malformed or truncated `%XX` escapes (default: `true`).",
    reject_nul: bool = false => with_reject_nul : "Reject decoded NUL (`0x00`) bytes in names and values (default: `false`).",
    require_utf8: bool = false => with_require_utf8 : "Require decoded field names and values to be valid UTF-8 (default: `false`).",
});
doc_struct_enum!(#[doc = "One explicit-advance pull step from [`FormDecoder::step`] or [`FormDecoder::finish`]."] #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum FormStep<'a> {
    Name => "Decoded slice of the current field's name." { data: &'a [u8] => "Decoded name bytes (zero-copy for unescaped runs).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    Value => "Decoded slice of the current field's value." { data: &'a [u8] => "Decoded value bytes (zero-copy for unescaped runs).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    FieldEnd => "End of the current field (`&` separator or EOF)." { consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
    End => "End of the form stream after [`FormDecoder::finish`]." { consumed: usize => "Number of input wire bytes consumed (always `0`).", }
    Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
});
type FE = FormError;
type FS<'a> = FormStep<'a>;
impl From<SinkOverflow> for FE {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}
#[inline(always)]
fn find_form_esc(s: &[u8]) -> usize {
    let mut i = if s.len() >= 8 { find_simd_swar(s, |b| (b == b'+') | (b == b'%'), |w| word_has_mask(w, b'+') | word_has_mask(w, b'%')) } else { 0 };
    while i < s.len() && s[i] != b'+' && s[i] != b'%' {
        i += 1;
    }
    i
}
#[inline(always)]
fn next_form_run(raw: &[u8], mut i: usize) -> usize {
    if raw.len() - i < 16 {
        while i < raw.len() && raw[i] != b'+' && raw[i] != b'%' {
            i += 1;
        }
        i
    } else {
        i + find_form_esc(&raw[i..])
    }
}
#[inline(always)]
fn decode_esc_byte(raw: &[u8], i: &mut usize, strict: bool) -> Result<u8, FE> {
    if raw[*i] == b'+' {
        *i += 1;
        return Ok(b' ');
    }
    if *i + 2 < raw.len() {
        let (hi, lo) = (HEX_LUT[raw[*i + 1] as usize], HEX_LUT[raw[*i + 2] as usize]);
        if (hi | lo) != 0xFF {
            *i += 3;
            return Ok((hi << 4) | lo);
        }
    }
    bail_if!(strict, FE::InvalidPercentEncoding);
    *i += 1;
    Ok(b'%')
}
#[doc = "Decodes one `application/x-www-form-urlencoded` field component (`+` -> `0x20`, `%XX` via O(1) LUT) into `out`, returning bytes written."]
pub fn form_decode_into<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S, strict_percent: bool) -> Result<usize, FE> {
    let mut i = find_form_esc(raw);
    if i == raw.len() {
        out.try_extend_from_slice(raw)?;
        return Ok(raw.len());
    }
    let base = out.len();
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(raw.len())
    {
        let mut w = i;
        if i > 0 {
            dst[..i].copy_from_slice(&raw[..i]);
        }
        while i < raw.len() {
            if raw[i] == b'+' || raw[i] == b'%' {
                match decode_esc_byte(raw, &mut i, strict_percent) {
                    Ok(b) => {
                        dst[w] = b;
                        w += 1;
                    }
                    Err(e) => {
                        out.truncate(base);
                        return Err(e);
                    }
                }
            } else {
                let s = i;
                i = next_form_run(raw, i);
                let run = i - s;
                dst[w..w + run].copy_from_slice(&raw[s..i]);
                w += run;
            }
        }
        out.truncate(base + w);
        return Ok(w);
    }
    if out.is_unbounded() {
        out.reserve(raw.len());
    }
    let (mut written, mut buf, mut w) = (0usize, [0u8; 64], 0usize);
    if i > 0 {
        if i <= buf.len() {
            buf[..i].copy_from_slice(&raw[..i]);
            w = i;
        } else {
            out.try_extend_from_slice(&raw[..i])?;
            written = i;
        }
    }
    while i < raw.len() {
        if raw[i] == b'+' || raw[i] == b'%' {
            if w == buf.len() {
                out.try_extend_from_slice(&buf)?;
                written += w;
                w = 0;
            }
            buf[w] = decode_esc_byte(raw, &mut i, strict_percent)?;
            w += 1;
        } else {
            let s = i;
            i = next_form_run(raw, i);
            let run = i - s;
            if w + run <= buf.len() {
                buf[w..w + run].copy_from_slice(&raw[s..i]);
                w += run;
            } else {
                if w > 0 {
                    out.try_extend_from_slice(&buf[..w])?;
                    written += w;
                    w = 0;
                }
                out.try_extend_from_slice(&raw[s..i])?;
                written += run;
            }
        }
    }
    if w > 0 {
        out.try_extend_from_slice(&buf[..w])?;
        written += w;
    }
    Ok(written)
}
#[doc = "Decodes one `application/x-www-form-urlencoded` field component into `buf`, returning the decoded subslice."]
#[inline]
pub fn form_decode_slice<'b>(raw: &[u8], buf: &'b mut [u8], strict_percent: bool) -> Result<&'b [u8], FE> {
    let n = form_decode_into(raw, &mut SliceSink::new(buf), strict_percent)?;
    Ok(&buf[..n])
}
#[doc = "Zero-allocation iterator over a complete `application/x-www-form-urlencoded` slice yielding raw `(name, value)` pairs per WHATWG URL Standard §5.1."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormIter<'a> {
    rem: &'a [u8],
}
impl<'a> FormIter<'a> {
    #[doc = "Creates a new iterator over raw form bytes `raw`."]
    #[inline(always)]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { rem: raw }
    }
}
impl<'a> core::iter::Iterator for FormIter<'a> {
    type Item = (&'a [u8], &'a [u8]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some((&b'&', rest)) = self.rem.split_first() {
            self.rem = rest;
        }
        if self.rem.is_empty() {
            return None;
        }
        let mut i = find_simd_swar(self.rem, |b| (b == b'&') | (b == b'='), |w| word_has_mask(w, b'&') | word_has_mask(w, b'='));
        while i < self.rem.len() && self.rem[i] != b'&' && self.rem[i] != b'=' {
            i += 1;
        }
        if i >= self.rem.len() {
            let name = self.rem;
            self.rem = b"";
            return Some((name, b""));
        } else if self.rem[i] == b'&' {
            let name = &self.rem[..i];
            self.rem = &self.rem[i + 1..];
            return Some((name, b""));
        }
        let (name, after_eq) = (&self.rem[..i], &self.rem[i + 1..]);
        let (val, next) = match find_byte_simd(after_eq, b'&') {
            Some(amp) => (&after_eq[..amp], &after_eq[amp + 1..]),
            None => (after_eq, b"".as_slice()),
        };
        self.rem = next;
        Some((name, val))
    }
}
impl core::iter::FusedIterator for FormIter<'_> {}
#[inline(always)]
fn check_utf8_buf(ubuf: &mut [u8; 4], ulen: &mut u8, mut data: &[u8]) -> bool {
    if *ulen > 0 {
        let (old, take) = (*ulen as usize, (4 - *ulen as usize).min(data.len()));
        ubuf[old..old + take].copy_from_slice(&data[..take]);
        match core::str::from_utf8(&ubuf[..old + take]) {
            Ok(_) => {
                *ulen = 0;
                data = &data[take..];
            }
            Err(e) if e.valid_up_to() > 0 => {
                *ulen = 0;
                data = &data[e.valid_up_to() - old..];
            }
            Err(e) if e.error_len().is_some() => return false,
            Err(_) => {
                *ulen = (old + take) as u8;
                return true;
            }
        }
    }
    match core::str::from_utf8(data) {
        Ok(_) => true,
        Err(e) if e.error_len().is_some() => false,
        Err(e) => {
            let t = &data[e.valid_up_to()..];
            ubuf[..t.len()].copy_from_slice(t);
            *ulen = t.len() as u8;
            true
        }
    }
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormState {
    Between,
    Name,
    Value,
    Finishing,
    Done,
    Errored,
}
#[doc = "Stack-allocated, zero-allocation streaming pull decoder for `application/x-www-form-urlencoded` bodies."]
#[derive(Clone, Debug)]
pub struct FormDecoder {
    state: FormState,
    latched_err: u8,
    carry_len: u8,
    utf8_len: u8,
    carry: [u8; 2],
    utf8_buf: [u8; 4],
    field_count: usize,
    cur_len: usize,
    total_bytes: u64,
    config: FormConfig,
    scratch: [u8; 64],
}
impl FormDecoder {
    #[doc = "Creates a new streaming form decoder enforcing `config`."]
    #[inline(always)]
    pub const fn new(config: FormConfig) -> Self {
        Self { config, state: FormState::Between, latched_err: 0, carry: [0; 2], carry_len: 0, scratch: [0; 64], utf8_buf: [0; 4], utf8_len: 0, field_count: 0, cur_len: 0, total_bytes: 0 }
    }
    #[doc = "Resets the decoder for reuse while preserving configuration."]
    #[inline]
    pub fn reset(&mut self) {
        (self.state, self.latched_err, self.carry_len, self.utf8_len, self.field_count, self.cur_len, self.total_bytes) = (FormState::Between, 0, 0, 0, 0, 0, 0);
    }
    #[doc = "Returns a copy of the decoder's configuration."]
    #[inline(always)]
    pub const fn config(&self) -> FormConfig {
        self.config
    }
    #[doc = "Returns `true` once [`Self::finish`] has emitted [`FormStep::End`]."]
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, FormState::Done)
    }
    #[doc = "Returns the number of non-empty fields started so far."]
    #[inline(always)]
    pub const fn field_count(&self) -> usize {
        self.field_count
    }
    #[doc = "Returns cumulative wire bytes consumed so far."]
    #[inline(always)]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    #[cold]
    #[inline(never)]
    fn fail(&mut self, err: FE) -> FE {
        (self.state, self.latched_err) = (FormState::Errored, err._to_u8());
        err
    }
    #[cold]
    #[inline(never)]
    fn latched(&self) -> FE {
        FE::_from_u8(self.latched_err).unwrap_or(FE::InvalidPercentEncoding)
    }
    #[inline(always)]
    fn charge_wire(&mut self, n: usize) -> Result<(), FE> {
        let next = self.total_bytes.saturating_add(n as u64);
        if next > self.config.max_total_bytes {
            return Err(self.fail(FE::TotalBytesTooLarge));
        }
        self.total_bytes = next;
        Ok(())
    }
    #[inline(always)]
    fn validate_chunk<const CHECK_NUL: bool, const CHECK_UTF8: bool>(cfg: &FormConfig, cur_len: &mut usize, ubuf: &mut [u8; 4], ulen: &mut u8, data: &[u8], is_name: bool) -> Result<(), FE> {
        let next = cur_len.saturating_add(data.len());
        if next > if is_name { cfg.max_name_bytes } else { cfg.max_value_bytes } {
            return Err(if is_name { FE::NameTooLong } else { FE::ValueTooLong });
        } else if CHECK_NUL && cfg.reject_nul && find_byte_simd(data, 0).is_some() {
            return Err(FE::NullByte);
        } else if CHECK_UTF8 && cfg.require_utf8 && !data.is_empty() && (*ulen != 0 || !data.is_ascii()) && !check_utf8_buf(ubuf, ulen, data) {
            return Err(FE::InvalidUtf8);
        }
        *cur_len = next;
        Ok(())
    }
    #[inline(always)]
    fn emit<'a>(&mut self, data: &'a [u8], consumed: usize, is_name: bool) -> Result<FS<'a>, FE> {
        if let Err(e) = Self::validate_chunk::<false, true>(&self.config, &mut self.cur_len, &mut self.utf8_buf, &mut self.utf8_len, data, is_name) {
            return Err(self.fail(e));
        }
        Ok(if is_name { FS::Name { data, consumed } } else { FS::Value { data, consumed } })
    }
    #[inline(always)]
    fn emit_scratch<'a>(&'a mut self, w: usize, consumed: usize, is_name: bool) -> Result<FS<'a>, FE> {
        if let Err(e) = Self::validate_chunk::<true, true>(&self.config, &mut self.cur_len, &mut self.utf8_buf, &mut self.utf8_len, &self.scratch[..w], is_name) {
            return Err(self.fail(e));
        }
        let data = &self.scratch[..w];
        Ok(if is_name { FS::Name { data, consumed } } else { FS::Value { data, consumed } })
    }
    #[inline(always)]
    fn emit_scratch_checked<'a>(&'a mut self, w: usize, consumed: usize, is_name: bool, has_nul: bool, has_non_ascii: bool) -> Result<FS<'a>, FE> {
        let next = self.cur_len.saturating_add(w);
        if next > if is_name { self.config.max_name_bytes } else { self.config.max_value_bytes } {
            return Err(self.fail(if is_name { FE::NameTooLong } else { FE::ValueTooLong }));
        } else if has_nul && self.config.reject_nul {
            return Err(self.fail(FE::NullByte));
        } else if (has_non_ascii || self.utf8_len != 0) && self.config.require_utf8 && w != 0 && !check_utf8_buf(&mut self.utf8_buf, &mut self.utf8_len, &self.scratch[..w]) {
            return Err(self.fail(FE::InvalidUtf8));
        }
        self.cur_len = next;
        let data = &self.scratch[..w];
        Ok(if is_name { FS::Name { data, consumed } } else { FS::Value { data, consumed } })
    }
    #[inline(always)]
    fn flush_carry<'a>(&'a mut self, consumed: usize, is_name: bool) -> Result<FS<'a>, FE> {
        let n = self.carry_len as usize;
        self.scratch[..n].copy_from_slice(&self.carry[..n]);
        self.carry_len = 0;
        self.emit_scratch(n, consumed, is_name)
    }
    #[doc = "Advances form decoding on `buf`, yielding the next [`FormStep`] and exact wire bytes consumed."]
    pub fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FS<'a>, FE> {
        if matches!(self.state, FormState::Errored) {
            return Err(self.latched());
        } else if matches!(self.state, FormState::Done | FormState::Finishing) {
            return Ok(FS::End { consumed: 0 });
        }
        let mut pos = 0usize;
        loop {
            if pos >= buf.len() {
                return Ok(FS::Incomplete { consumed: pos });
            }
            if matches!(self.state, FormState::Between) {
                let start = pos;
                while pos < buf.len() && buf[pos] == b'&' {
                    pos += 1;
                }
                if pos > start {
                    self.charge_wire(pos - start)?;
                }
                if pos >= buf.len() {
                    return Ok(FS::Incomplete { consumed: pos });
                } else if self.field_count >= self.config.max_fields {
                    return Err(self.fail(FE::TooManyFields));
                }
                (self.field_count, self.cur_len, self.utf8_len, self.carry_len, self.state) = (self.field_count + 1, 0, 0, 0, FormState::Name);
            }
            let is_name = matches!(self.state, FormState::Name);
            if self.carry_len > 0 {
                let b = buf[pos];
                if HEX_LUT[b as usize] == 0xFF {
                    return if self.config.strict_percent { Err(self.fail(FE::InvalidPercentEncoding)) } else { self.flush_carry(pos, is_name) };
                }
                self.charge_wire(1)?;
                pos += 1;
                if self.carry_len == 1 {
                    (self.carry[1], self.carry_len) = (b, 2);
                    continue;
                }
                (self.scratch[0], self.carry_len) = ((HEX_LUT[self.carry[1] as usize] << 4) | HEX_LUT[b as usize], 0);
                return self.emit_scratch(1, pos, is_name);
            }
            let b = buf[pos];
            if b == b'&' || (is_name && b == b'=') {
                if self.config.require_utf8 && self.utf8_len != 0 {
                    return Err(self.fail(FE::InvalidUtf8));
                }
                self.charge_wire(1)?;
                pos += 1;
                (self.cur_len, self.utf8_len) = (0, 0);
                if b == b'&' {
                    self.state = FormState::Between;
                    return Ok(FS::FieldEnd { consumed: pos });
                }
                self.state = FormState::Value;
                continue;
            }
            if b == 0 {
                self.charge_wire(1)?;
                pos += 1;
                let data = &buf[pos - 1..pos];
                if let Err(e) = Self::validate_chunk::<true, true>(&self.config, &mut self.cur_len, &mut self.utf8_buf, &mut self.utf8_len, data, is_name) {
                    return Err(self.fail(e));
                }
                return Ok(if is_name { FS::Name { data, consumed: pos } } else { FS::Value { data, consumed: pos } });
            }
            if is_form_unquoted(b, is_name) {
                let start = pos;
                pos += if is_name {
                    find_simd_swar(
                        &buf[pos..],
                        |c| (c == 0) | (c == b'&') | (c == b'+') | (c == b'%') | (c == b'='),
                        |w| word_has_mask(w, 0) | word_has_mask(w, b'&') | word_has_mask(w, b'+') | word_has_mask(w, b'%') | word_has_mask(w, b'='),
                    )
                } else {
                    find_simd_swar(&buf[pos..], |c| (c == 0) | (c == b'&') | (c == b'+') | (c == b'%'), |w| word_has_mask(w, 0) | word_has_mask(w, b'&') | word_has_mask(w, b'+') | word_has_mask(w, b'%'))
                };
                while pos < buf.len() && is_form_unquoted(buf[pos], is_name) {
                    pos += 1;
                }
                self.charge_wire(pos - start)?;
                return self.emit(&buf[start..pos], pos, is_name);
            }
            let (mut w, esc_start, mut has_nul, mut hi_bits) = (0usize, pos, false, 0u8);
            while pos < buf.len() && w < self.scratch.len() {
                let c = buf[pos];
                if c == b'+' {
                    pos += 1;
                    self.scratch[w] = b' ';
                    w += 1;
                } else if c == b'%' {
                    if pos + 2 < buf.len() {
                        let (hi, lo) = (HEX_LUT[buf[pos + 1] as usize], HEX_LUT[buf[pos + 2] as usize]);
                        if (hi | lo) != 0xFF {
                            let dec = (hi << 4) | lo;
                            pos += 3;
                            self.scratch[w] = dec;
                            w += 1;
                            has_nul |= dec == 0;
                            hi_bits |= dec;
                            continue;
                        } else if self.config.strict_percent {
                            if w > 0 {
                                break;
                            }
                            return Err(self.fail(FE::InvalidPercentEncoding));
                        }
                        pos += 1;
                        self.scratch[w] = b'%';
                        w += 1;
                    } else {
                        if w > 0 {
                            break;
                        }
                        self.charge_wire(pos - esc_start + 1)?;
                        pos += 1;
                        (self.carry[0], self.carry_len) = (b'%', 1);
                        if pos < buf.len() {
                            let nxt = buf[pos];
                            if HEX_LUT[nxt as usize] == 0xFF {
                                return if self.config.strict_percent { Err(self.fail(FE::InvalidPercentEncoding)) } else { self.flush_carry(pos, is_name) };
                            }
                            self.charge_wire(1)?;
                            pos += 1;
                            (self.carry[1], self.carry_len) = (nxt, 2);
                        }
                        return Ok(FS::Incomplete { consumed: pos });
                    }
                } else if is_form_unquoted(c, is_name) {
                    pos += 1;
                    self.scratch[w] = c;
                    w += 1;
                    hi_bits |= c;
                } else {
                    break;
                }
            }
            self.charge_wire(pos - esc_start)?;
            return self.emit_scratch_checked(w, pos, is_name, has_nul, (hi_bits & 0x80) != 0);
        }
    }
    #[doc = "Signals EOF on the form stream; call in a loop until [`FormStep::End`] to flush any final field boundary (or non-strict trailing `%`)."]
    pub fn finish(&mut self) -> Result<FS<'_>, FE> {
        match self.state {
            FormState::Errored => Err(self.latched()),
            FormState::Done => Ok(FS::End { consumed: 0 }),
            FormState::Between | FormState::Finishing => {
                self.state = FormState::Done;
                Ok(FS::End { consumed: 0 })
            }
            FormState::Name | FormState::Value => {
                let is_name = matches!(self.state, FormState::Name);
                if self.carry_len > 0 {
                    return if self.config.strict_percent { Err(self.fail(FE::InvalidPercentEncoding)) } else { self.flush_carry(0, is_name) };
                } else if self.config.require_utf8 && self.utf8_len != 0 {
                    return Err(self.fail(FE::InvalidUtf8));
                }
                self.state = FormState::Finishing;
                Ok(FS::FieldEnd { consumed: 0 })
            }
        }
    }
}
#[inline(always)]
fn find_form_unsafe(s: &[u8]) -> usize {
    let mut i = find_simd_32_16(s, |b| !(((b | 0x20).wrapping_sub(b'a') <= 25) | (b.wrapping_sub(b'0') <= 9) | (b == b'*') | (b == b'-') | (b == b'.') | (b == b'_')));
    while i + 4 <= s.len() && is_form_safe(s[i]) && is_form_safe(s[i + 1]) && is_form_safe(s[i + 2]) && is_form_safe(s[i + 3]) {
        i += 4;
    }
    while i < s.len() && is_form_safe(s[i]) {
        i += 1;
    }
    i
}
#[inline(always)]
fn encode_component_inner<const CHECK: bool, S: ByteSink + ?Sized>(raw: &[u8], first: usize, reject_nul: bool, require_utf8: bool, other_for_nul: &[u8], out: &mut S) -> Result<(), FE> {
    if first == raw.len() {
        return out.try_extend_from_slice(raw).map_err(FE::from);
    }
    let (mut i, mut utf8_ok, mut buf, mut w) = (first, !CHECK || !require_utf8, [0u8; 64], 0usize);
    if first > 0 {
        if first <= buf.len() {
            buf[..first].copy_from_slice(&raw[..first]);
            w = first;
        } else {
            out.try_extend_from_slice(&raw[..first])?;
        }
    }
    macro_rules! flush {
        () => {
            if w > 0 {
                out.try_extend_from_slice(&buf[..w])?;
                w = 0;
            }
        };
    }
    while i < raw.len() {
        let b = raw[i];
        if CHECK {
            if reject_nul && b == 0 {
                return Err(FE::NullByte);
            } else if !utf8_ok && b >= 0x80 {
                if core::str::from_utf8(&raw[i..]).is_err() {
                    if reject_nul && (find_byte_simd(&raw[i..], 0).is_some() || find_byte_simd(other_for_nul, 0).is_some()) {
                        return Err(FE::NullByte);
                    }
                    return Err(FE::InvalidUtf8);
                }
                utf8_ok = true;
            }
        }
        if w + 3 > buf.len() {
            flush!();
        }
        if b == b' ' {
            buf[w] = b'+';
            w += 1;
        } else {
            (buf[w], buf[w + 1], buf[w + 2]) = (b'%', HEX_UPPER[(b >> 4) as usize], HEX_UPPER[(b & 0xF) as usize]);
            w += 3;
        }
        i += 1;
        if i < raw.len() && is_form_safe(raw[i]) {
            let run = 1 + find_form_unsafe(&raw[i + 1..]);
            if w + run <= buf.len() {
                buf[w..w + run].copy_from_slice(&raw[i..i + run]);
                w += run;
            } else {
                flush!();
                out.try_extend_from_slice(&raw[i..i + run])?;
            }
            i += run;
        }
    }
    if w > 0 {
        out.try_extend_from_slice(&buf[..w])?;
    }
    Ok(())
}
#[doc = "Stack-allocated, zero-allocation `application/x-www-form-urlencoded` encoder (WHATWG URL Standard §5.2) targeting any [`ByteSink`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FormEncoder {
    fields_written: usize,
    wire_written: u64,
}
impl FormEncoder {
    #[doc = "Creates a new form encoder."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { fields_written: 0, wire_written: 0 }
    }
    #[doc = "Resets the encoder for a new form payload."]
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.fields_written, self.wire_written) = (0, 0);
    }
    #[doc = "Returns the number of fields written so far."]
    #[inline(always)]
    pub const fn fields_written(&self) -> usize {
        self.fields_written
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }
    #[doc = "Returns the exact WHATWG §5.2 encoded byte length of one field name or value."]
    #[inline]
    pub const fn encoded_len(raw: &[u8]) -> usize {
        let (mut i, mut len) = (0usize, 0usize);
        while i < raw.len() {
            let b = raw[i];
            len += if is_form_safe(b) || b == b' ' { 1 } else { 3 };
            i += 1;
        }
        len
    }
    #[cold]
    #[inline(never)]
    fn scan_overflow_part(raw: &[u8]) -> (u64, bool, bool) {
        let (mut len, mut has_nul, mut hi_bits) = (0u64, false, 0u8);
        for &b in raw {
            len = len.saturating_add(if is_form_safe(b) || b == b' ' { 1 } else { 3 });
            has_nul |= b == 0;
            hi_bits |= b;
        }
        (len, has_nul, (hi_bits & 0x80) != 0)
    }
    #[cold]
    #[inline(never)]
    fn overflow_or_budget(name: &[u8], value: &[u8], base: usize, cfg: &FormConfig, rem_budget: u64) -> FE {
        let ((nlen, nnul, nhi), (vlen, vnul, vhi)) = (Self::scan_overflow_part(name), Self::scan_overflow_part(value));
        if (base as u64).saturating_add(nlen).saturating_add(vlen) > rem_budget {
            if cfg.reject_nul && (nnul || vnul) {
                return FE::NullByte;
            } else if cfg.require_utf8 && ((nhi && core::str::from_utf8(name).is_err()) || (vhi && core::str::from_utf8(value).is_err())) {
                return FE::InvalidUtf8;
            }
            return FE::TotalBytesTooLarge;
        }
        FE::SinkOverflow
    }
    #[inline(always)]
    fn field_inner<const CHECK: bool, S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], cfg: Option<&FormConfig>, out: &mut S) -> Result<usize, FE> {
        let (need_amp, base) = (self.fields_written > 0, usize::from(self.fields_written > 0) + 1);
        let rem_budget = if CHECK && let Some(cfg) = cfg {
            bail_if!(self.fields_written >= cfg.max_fields, FE::TooManyFields);
            bail_if!(name.len() > cfg.max_name_bytes, FE::NameTooLong);
            bail_if!(value.len() > cfg.max_value_bytes, FE::ValueTooLong);
            cfg.max_total_bytes.saturating_sub(self.wire_written)
        } else {
            u64::MAX
        };
        let ((reject_nul, require_utf8), (nf, vf)) = (cfg.map_or((false, false), |c| (c.reject_nul, c.require_utf8)), (find_form_unsafe(name), find_form_unsafe(value)));
        if nf == name.len() && vf == value.len() {
            let total = base.checked_add(name.len()).and_then(|n| n.checked_add(value.len())).ok_or(FE::SinkOverflow)?;
            bail_if!(CHECK && (total as u64) > rem_budget, FE::TotalBytesTooLarge);
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                let mut p = usize::from(need_amp);
                if need_amp {
                    dst[0] = b'&';
                }
                dst[p..p + name.len()].copy_from_slice(name);
                p += name.len();
                dst[p] = b'=';
                dst[p + 1..total].copy_from_slice(value);
                (self.fields_written, self.wire_written) = (self.fields_written + 1, self.wire_written.saturating_add(total as u64));
                return Ok(total);
            }
        }
        let n = write_atomic(out, |out| -> Result<(), FE> {
            if nf == name.len() && vf == value.len() {
                out.reserve(base + name.len() + value.len());
                if need_amp {
                    out.try_push(b'&')?;
                }
                out.try_extend_from_slice(name)?;
                out.try_push(b'=')?;
                out.try_extend_from_slice(value)?;
                return Ok(());
            }
            let (start, est) = (out.len(), base.saturating_add(name.len()).saturating_add(value.len()).saturating_add((name.len() - nf).saturating_add(value.len() - vf).saturating_mul(2).min(4096)));
            out.reserve(if CHECK { est.min(rem_budget.min(usize::MAX as u64) as usize) } else { est });
            if need_amp {
                out.try_push(b'&')?;
            }
            encode_component_inner::<CHECK, _>(name, nf, reject_nul, require_utf8, value, out)?;
            out.try_push(b'=')?;
            encode_component_inner::<CHECK, _>(value, vf, reject_nul, require_utf8, b"", out)?;
            bail_if!(CHECK && ((out.len() - start) as u64) > rem_budget, FE::TotalBytesTooLarge);
            Ok(())
        })
        .map_err(|e| {
            if CHECK
                && e == FE::SinkOverflow
                && let Some(cfg) = cfg
            {
                Self::overflow_or_budget(name, value, base, cfg, rem_budget)
            } else {
                e
            }
        })?;
        (self.fields_written, self.wire_written) = (self.fields_written + 1, self.wire_written.saturating_add(n as u64));
        Ok(n)
    }
    #[doc(hidden)]
    #[inline]
    pub fn field_checked<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], cfg: &FormConfig, out: &mut S) -> Result<usize, FE> {
        self.field_inner::<true, _>(name, value, Some(cfg), out)
    }
    #[doc = "Encodes one `(name, value)` pair atomically into `out` per WHATWG URL Standard §5.2, returning wire bytes written."]
    #[inline]
    pub fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FE> {
        self.field_inner::<false, _>(name, value, None, out)
    }
    #[cfg(feature = "std")]
    #[doc = "Wraps this encoder around `writer` as a streaming [`FormWriter`]."]
    #[inline(always)]
    pub const fn into_writer<W>(self, writer: W) -> FormWriter<W, Self> {
        FormWriter::new(writer, self)
    }
}
#[doc = "Streaming `application/x-www-form-urlencoded` encoder interface shared by [`FormEncoder`] and hardened wrappers (such as `SecureFormEncoder`)."]
pub trait FormStreamEncoder {
    #[doc = "Encodes one `(name, value)` pair atomically into `out` per WHATWG URL Standard §5.2."]
    fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FE>;
    #[doc = "Returns the number of fields written so far."]
    fn fields_written(&self) -> usize;
    #[doc = "Returns total wire bytes written so far."]
    fn wire_written(&self) -> u64;
    #[doc = "Resets the encoder for a new form payload."]
    fn reset(&mut self);
}
impl FormStreamEncoder for FormEncoder {
    #[inline]
    fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FE> {
        FormEncoder::field(self, name, value, out)
    }
    #[inline(always)]
    fn fields_written(&self) -> usize {
        FormEncoder::fields_written(self)
    }
    #[inline(always)]
    fn wire_written(&self) -> u64 {
        FormEncoder::wire_written(self)
    }
    #[inline(always)]
    fn reset(&mut self) {
        FormEncoder::reset(self)
    }
}
#[doc = "Streaming `application/x-www-form-urlencoded` decoder interface shared by [`FormDecoder`] and hardened wrappers (such as `SecureFormDecoder`)."]
pub trait FormStreamDecoder {
    #[doc = "Advances form decoding on `buf`, yielding the next [`FormStep`] and exact wire bytes consumed."]
    fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FormStep<'a>, FE>;
    #[doc = "Signals EOF on the form stream; call until [`FormStep::End`]."]
    fn finish(&mut self) -> Result<FormStep<'_>, FE>;
    #[doc = "Returns the effective [`FormConfig`] limits."]
    fn config(&self) -> FormConfig;
    #[doc = "Returns `true` once [`Self::finish`] has emitted [`FormStep::End`]."]
    fn is_done(&self) -> bool;
}
impl FormStreamDecoder for FormDecoder {
    #[inline]
    fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FormStep<'a>, FE> {
        FormDecoder::step(self, buf)
    }
    #[inline]
    fn finish(&mut self) -> Result<FormStep<'_>, FE> {
        FormDecoder::finish(self)
    }
    #[inline(always)]
    fn config(&self) -> FormConfig {
        FormDecoder::config(self)
    }
    #[inline(always)]
    fn is_done(&self) -> bool {
        FormDecoder::is_done(self)
    }
}
#[cfg(feature = "alloc")]
type FormFieldPair = (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>);
#[cfg(feature = "alloc")]
#[doc = "Collects all `(name, value)` pairs from `input` using any [`FormStreamDecoder`], enforcing `max_total_bytes` on cumulative decoded bytes in addition to all decoder limits."]
pub fn collect_form_bounded<D: FormStreamDecoder>(dec: &mut D, input: &[u8], max_total_bytes: usize) -> Result<alloc::vec::Vec<FormFieldPair>, FE> {
    let (mut fields, mut name, mut value, mut pos, mut total) = (alloc::vec::Vec::new(), alloc::vec::Vec::new(), alloc::vec::Vec::new(), 0usize, 0usize);
    macro_rules! push_data {
        ($dst:expr, $data:expr) => {{
            total = total.saturating_add($data.len());
            bail_if!(total > max_total_bytes, FE::TotalBytesTooLarge);
            $dst.extend_from_slice($data);
        }};
    }
    while pos < input.len() {
        match dec.step(&input[pos..])? {
            FS::Name { data, consumed } => {
                push_data!(name, data);
                pos += consumed;
            }
            FS::Value { data, consumed } => {
                push_data!(value, data);
                pos += consumed;
            }
            FS::FieldEnd { consumed } => {
                fields.push((core::mem::take(&mut name), core::mem::take(&mut value)));
                pos += consumed;
            }
            FS::End { .. } => break,
            FS::Incomplete { consumed } => {
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
        }
    }
    loop {
        match dec.finish()? {
            FS::Name { data, .. } => push_data!(name, data),
            FS::Value { data, .. } => push_data!(value, data),
            FS::FieldEnd { .. } => fields.push((core::mem::take(&mut name), core::mem::take(&mut value))),
            FS::End { .. } | FS::Incomplete { .. } => break,
        }
    }
    Ok(fields)
}
define_io_codec_error!(#[doc = "Error returned by [`FormReader`]."] FormReadError, Form(FE) => "Form decoding or DoS-limit error from the decoder.");
define_io_codec_error!(#[doc = "Error returned by [`FormWriter`]."] FormWriteError, Form(FE) => "Form encoding or policy error from the encoder.");
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming `application/x-www-form-urlencoded` writer over any [`std::io::Write`] and [`FormStreamEncoder`]."]
#[derive(Debug)]
pub struct FormWriter<W, E = FormEncoder> {
    writer: W,
    encoder: E,
}
#[cfg(feature = "std")]
impl<W, E> FormWriter<W, E> {
    #[doc = "Wraps `writer` and `encoder` into a streaming form writer."]
    #[inline(always)]
    pub const fn new(writer: W, encoder: E) -> Self {
        Self { writer, encoder }
    }
    #[doc = "Returns a shared reference to the underlying form encoder."]
    #[inline(always)]
    pub const fn encoder(&self) -> &E {
        &self.encoder
    }
    #[doc = "Returns a mutable reference to the underlying form encoder."]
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
impl<W: std::io::Write, E: FormStreamEncoder> FormWriter<W, E> {
    #[doc = "Encodes and writes one `(name, value)` pair to the underlying writer, returning wire bytes written."]
    #[inline]
    pub fn field(&mut self, name: &[u8], value: &[u8]) -> Result<usize, FormWriteError> {
        crate::io::run_flush_sink(&mut self.writer, |s| self.encoder.field(name, value, s))
    }
    #[doc = "Encodes and writes an iterator of `(name, value)` pairs, returning total wire bytes written."]
    #[inline]
    pub fn fields<'a>(&mut self, iter: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<usize, FormWriteError> {
        let mut total = 0usize;
        for (n, v) in iter {
            total = total.saturating_add(self.field(n, v)?);
        }
        Ok(total)
    }
    #[doc = "Flushes the underlying writer."]
    #[inline]
    pub fn flush(&mut self) -> Result<(), FormWriteError> {
        self.writer.flush().map_err(FormWriteError::Io)
    }
    #[doc = "Returns the number of fields written so far."]
    #[inline(always)]
    pub fn fields_written(&self) -> usize {
        self.encoder.fields_written()
    }
    #[doc = "Returns total wire bytes written so far."]
    #[inline(always)]
    pub fn wire_written(&self) -> u64 {
        self.encoder.wire_written()
    }
}
#[cfg(feature = "std")]
#[doc = "Ergonomic streaming `application/x-www-form-urlencoded` reader over any [`std::io::Read`] and [`FormStreamDecoder`]."]
#[derive(Debug)]
pub struct FormReader<R, D = FormDecoder, const BUF: usize = 4096> {
    reader: R,
    decoder: D,
    buf: crate::io::SpillBuf<BUF>,
    eof: bool,
    finishing: bool,
    done: bool,
}
#[cfg(feature = "std")]
impl<R, D, const BUF: usize> FormReader<R, D, BUF> {
    #[doc = "Wraps `reader` and `decoder` into a streaming form reader."]
    #[inline]
    pub const fn new(reader: R, decoder: D) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::new(), eof: false, finishing: false, done: false }
    }
    #[doc = "Wraps `reader` and `decoder` seeded with leftover `prefill` bytes."]
    #[inline]
    pub fn with_prefill(reader: R, decoder: D, prefill: &[u8]) -> Self {
        Self { reader, decoder, buf: crate::io::SpillBuf::with_prefill(prefill), eof: false, finishing: false, done: false }
    }
    #[doc = "Returns a shared reference to the underlying form decoder."]
    #[inline(always)]
    pub const fn decoder(&self) -> &D {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying form decoder."]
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
impl<R: std::io::Read, D: FormStreamDecoder, const BUF: usize> FormReader<R, D, BUF> {
    #[inline]
    fn refill(&mut self) -> Result<bool, FormReadError> {
        self.buf.refill_state(&mut self.reader, &mut self.eof, BUF.max(64), FormReadError::Io, || FormReadError::Form(FE::TotalBytesTooLarge))
    }
    #[doc = "Reads and decodes the next `(name, value)` form field, or `Ok(None)` at EOF."]
    pub fn next_field(&mut self) -> Result<Option<FormFieldPair>, FormReadError> {
        if self.done {
            return Ok(None);
        }
        let (mut name, mut value) = (alloc::vec::Vec::new(), alloc::vec::Vec::new());
        loop {
            if self.finishing {
                match self.decoder.finish()? {
                    FS::Name { data, .. } => name.extend_from_slice(data),
                    FS::Value { data, .. } => value.extend_from_slice(data),
                    FS::FieldEnd { .. } => return Ok(Some((name, value))),
                    FS::End { .. } | FS::Incomplete { .. } => {
                        self.done = true;
                        return Ok(None);
                    }
                }
                continue;
            }
            self.buf.maybe_reset();
            if self.buf.buffered().is_empty() && !self.refill()? {
                self.finishing = true;
                continue;
            }
            let (consumed, field_end, end, incomplete) = match self.decoder.step(self.buf.buffered())? {
                FS::Name { data, consumed } => {
                    name.extend_from_slice(data);
                    (consumed, false, false, false)
                }
                FS::Value { data, consumed } => {
                    value.extend_from_slice(data);
                    (consumed, false, false, false)
                }
                FS::FieldEnd { consumed } => (consumed, true, false, false),
                FS::End { consumed } => (consumed, false, true, false),
                FS::Incomplete { consumed } => (consumed, false, false, true),
            };
            self.buf.advance(consumed, true);
            if field_end {
                return Ok(Some((name, value)));
            } else if end {
                self.done = true;
                return Ok(None);
            } else if incomplete && self.buf.buffered().is_empty() && !self.refill()? {
                self.finishing = true;
            }
        }
    }
    #[doc = "Collects all remaining `(name, value)` form fields from the stream, enforcing `max_total_bytes` on cumulative decoded bytes."]
    pub fn collect_all(&mut self, max_total_bytes: usize) -> Result<alloc::vec::Vec<FormFieldPair>, FormReadError> {
        let (mut fields, mut total) = (alloc::vec::Vec::new(), 0usize);
        while let Some((n, v)) = self.next_field()? {
            total = total.saturating_add(n.len()).saturating_add(v.len());
            bail_if!(total > max_total_bytes, FormReadError::Form(FE::TotalBytesTooLarge));
            fields.push((n, v));
        }
        Ok(fields)
    }
}
#[cfg(feature = "std")]
impl<R: std::io::Read, D: FormStreamDecoder, const BUF: usize> core::iter::Iterator for FormReader<R, D, BUF> {
    type Item = Result<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>), FormReadError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_field().transpose()
    }
}
