//! Zero-copy, stack-allocated, `no_std` streaming pull & slice `application/x-www-form-urlencoded` codec (WHATWG URL Standard §5).

use marbhttp_header_secure::{bail_if, binary_http::write_atomic, compact_items, doc_struct_enum, ByteSink, SinkOverflow, SliceSink, HEX_LUT};

use crate::find_byte_simd;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const FORM_SAFE_LUT: [bool; 256] = {
    let (mut t, mut i) = ([false; 256], 0usize);
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_');
        i += 1;
    }
    t
};
// 0 = special (&, +, %, NUL), 1 = '=', 2 = plain pass-through
const FORM_CLASS_LUT: [u8; 256] = {
    let (mut t, mut i) = ([2u8; 256], 0usize);
    while i < 256 {
        t[i] = match i as u8 {
            0x00 | b'&' | b'+' | b'%' => 0,
            b'=' => 1,
            _ => 2,
        };
        i += 1;
    }
    t
};

define_body_error!(
    /// Errors returned by `application/x-www-form-urlencoded` decoders and encoders.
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

define_config_builders!(
    /// Limits and validation flags for streaming `application/x-www-form-urlencoded` decoding.
    FormConfig {
        max_fields: usize = 1024 => with_max_fields : "Maximum number of non-empty form fields (default: 1024).",
        max_name_bytes: usize = 4096 => with_max_name_bytes : "Maximum decoded byte length of a single field name (default: 4096).",
        max_value_bytes: usize = 1024 * 1024 => with_max_value_bytes : "Maximum decoded byte length of a single field value (default: 1 MiB).",
        max_total_bytes: u64 = 16 * 1024 * 1024 => with_max_total_bytes : "Maximum cumulative wire bytes across the entire form body (default: 16 MiB).",
        strict_percent: bool = true => with_strict_percent : "Reject malformed or truncated `%XX` escapes (default: `true`).",
        reject_nul: bool = false => with_reject_nul : "Reject decoded NUL (`0x00`) bytes in names and values (default: `false`).",
        require_utf8: bool = false => with_require_utf8 : "Require decoded field names and values to be valid UTF-8 (default: `false`).",
    }
);

doc_struct_enum!(
    /// One explicit-advance pull step from [`FormDecoder::step`] or [`FormDecoder::finish`].
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FormStep<'a> {
        Name => "Decoded slice of the current field's name." { data: &'a [u8] => "Decoded name bytes (zero-copy for unescaped runs).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        Value => "Decoded slice of the current field's value." { data: &'a [u8] => "Decoded value bytes (zero-copy for unescaped runs).", consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        FieldEnd => "End of the current field (`&` separator or EOF)." { consumed: usize => "Number of input wire bytes to advance before the next `step()` call.", }
        End => "End of the form stream after [`FormDecoder::finish`]." { consumed: usize => "Number of input wire bytes consumed (always `0`).", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input wire bytes already consumed before stalling.", }
    }
);

compact_items! {
    type FE = FormError; type FS<'a> = FormStep<'a>;
    impl From<SinkOverflow> for FE { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }

    #[doc = "Decodes one `application/x-www-form-urlencoded` field component (`+` -> `0x20`, `%XX` via O(1) LUT) into `out`, returning bytes written."]
    pub fn form_decode_into<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S, strict_percent: bool) -> Result<usize, FE> {
        let (mut i, mut written) = (0usize, 0usize);
        while i < raw.len() {
            let start = i;
            while i < raw.len() && raw[i] != b'+' && raw[i] != b'%' { i += 1; }
            if i > start { out.try_extend_from_slice(&raw[start..i])?; written += i - start; }
            if i >= raw.len() { break; }
            if raw[i] == b'+' { out.try_push(b' ')?; written += 1; i += 1; continue; }
            if i + 2 < raw.len() {
                let (hi, lo) = (HEX_LUT[raw[i + 1] as usize], HEX_LUT[raw[i + 2] as usize]);
                if hi != 0xFF && lo != 0xFF { out.try_push((hi << 4) | lo)?; written += 1; i += 3; continue; }
            }
            bail_if!(strict_percent, FE::InvalidPercentEncoding);
            out.try_push(b'%')?; written += 1; i += 1;
        }
        Ok(written)
    }

    #[doc = "Decodes one `application/x-www-form-urlencoded` field component into `buf`, returning the decoded subslice."]
    #[inline] pub fn form_decode_slice<'b>(raw: &[u8], buf: &'b mut [u8], strict_percent: bool) -> Result<&'b [u8], FE> {
        let n = form_decode_into(raw, &mut SliceSink::new(buf), strict_percent)?;
        Ok(&buf[..n])
    }

    #[doc = "Zero-allocation iterator over a complete `application/x-www-form-urlencoded` slice yielding raw `(name, value)` pairs per WHATWG URL Standard §5.1."]
    #[derive(Clone, Copy, Debug)] pub struct FormIter<'a> { rem: &'a [u8] }
    impl<'a> FormIter<'a> { #[doc = "Creates a new iterator over raw form bytes `raw`."] #[inline(always)] pub const fn new(raw: &'a [u8]) -> Self { Self { rem: raw } } }
    impl<'a> core::iter::Iterator for FormIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            loop {
                if self.rem.is_empty() { return None; }
                let (seg, next) = match find_byte_simd(self.rem, b'&') { Some(pos) => (&self.rem[..pos], &self.rem[pos + 1..]), None => (self.rem, b"".as_slice()) };
                self.rem = next;
                if seg.is_empty() { continue; }
                return Some(match find_byte_simd(seg, b'=') { Some(eq) => (&seg[..eq], &seg[eq + 1..]), None => (seg, b"".as_slice()) });
            }
        }
    }
    impl core::iter::FusedIterator for FormIter<'_> {}

    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum FormState { Between, Name, Value, Finishing, Done, Errored }

    #[doc = "Stack-allocated, zero-allocation streaming pull decoder for `application/x-www-form-urlencoded` bodies."]
    #[derive(Clone, Debug)] pub struct FormDecoder {
        config: FormConfig, state: FormState, latched_err: u8, carry: [u8; 2], carry_len: u8,
        scratch: [u8; 64], utf8_buf: [u8; 4], utf8_len: u8, field_count: usize, cur_len: usize, total_bytes: u64,
    }
    impl FormDecoder {
        #[doc = "Creates a new streaming form decoder enforcing `config`."] #[inline(always)] pub const fn new(config: FormConfig) -> Self {
            Self { config, state: FormState::Between, latched_err: 0, carry: [0; 2], carry_len: 0, scratch: [0; 64], utf8_buf: [0; 4], utf8_len: 0, field_count: 0, cur_len: 0, total_bytes: 0 }
        }
        #[doc = "Resets the decoder for reuse while preserving configuration."] #[inline] pub fn reset(&mut self) { *self = Self::new(self.config); }
        #[doc = "Returns a copy of the decoder's configuration."] #[inline(always)] pub const fn config(&self) -> FormConfig { self.config }
        #[doc = "Returns `true` once [`Self::finish`] has emitted [`FormStep::End`]."] #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, FormState::Done) }
        #[doc = "Returns the number of non-empty fields started so far."] #[inline(always)] pub const fn field_count(&self) -> usize { self.field_count }
        #[doc = "Returns cumulative wire bytes consumed so far."] #[inline(always)] pub const fn total_bytes(&self) -> u64 { self.total_bytes }

        #[cold] #[inline(never)] fn fail(&mut self, err: FE) -> FE { self.state = FormState::Errored; self.latched_err = err._to_u8(); err }
        #[cold] #[inline(never)] fn latched(&self) -> FE { FE::_from_u8(self.latched_err).unwrap_or(FE::InvalidPercentEncoding) }
        #[inline(always)] fn charge_wire(&mut self, n: usize) -> Result<(), FE> {
            let next = self.total_bytes.saturating_add(n as u64);
            if next > self.config.max_total_bytes { return Err(self.fail(FE::TotalBytesTooLarge)); }
            self.total_bytes = next; Ok(())
        }
        #[inline(always)] fn check_utf8(&mut self, mut data: &[u8]) -> Result<(), FE> {
            if !self.config.require_utf8 || data.is_empty() { return Ok(()); }
            if self.utf8_len > 0 {
                let old = self.utf8_len as usize;
                let take = (4 - old).min(data.len());
                self.utf8_buf[old..old + take].copy_from_slice(&data[..take]);
                let total = old + take;
                match core::str::from_utf8(&self.utf8_buf[..total]) {
                    Ok(_) => { self.utf8_len = 0; data = &data[take..]; }
                    Err(e) if e.valid_up_to() > 0 => { let used = e.valid_up_to() - old; self.utf8_len = 0; data = &data[used..]; }
                    Err(e) if e.error_len().is_some() => return Err(self.fail(FE::InvalidUtf8)),
                    Err(_) => { self.utf8_len = total as u8; return Ok(()); }
                }
            }
            if data.is_empty() { return Ok(()); }
            match core::str::from_utf8(data) {
                Ok(_) => Ok(()),
                Err(e) if e.error_len().is_some() => Err(self.fail(FE::InvalidUtf8)),
                Err(e) => { let tail = &data[e.valid_up_to()..]; self.utf8_buf[..tail.len()].copy_from_slice(tail); self.utf8_len = tail.len() as u8; Ok(()) }
            }
        }
        #[inline(always)] fn check_emitted(&mut self, data: &[u8], is_name: bool) -> Result<(), FE> {
            let cap = if is_name { self.config.max_name_bytes } else { self.config.max_value_bytes };
            let next = self.cur_len.saturating_add(data.len());
            if next > cap { return Err(self.fail(if is_name { FE::NameTooLong } else { FE::ValueTooLong })); }
            if self.config.reject_nul && find_byte_simd(data, 0).is_some() { return Err(self.fail(FE::NullByte)); }
            self.check_utf8(data)?;
            self.cur_len = next; Ok(())
        }
        #[inline(always)] fn emit<'a>(&mut self, data: &'a [u8], consumed: usize, is_name: bool) -> Result<FS<'a>, FE> {
            self.check_emitted(data, is_name)?;
            Ok(if is_name { FS::Name { data, consumed } } else { FS::Value { data, consumed } })
        }
        #[inline(always)] fn flush_carry<'a>(&'a mut self, consumed: usize, is_name: bool) -> Result<FS<'a>, FE> {
            let (n, tmp) = (self.carry_len as usize, self.carry);
            self.scratch[..n].copy_from_slice(&tmp[..n]);
            self.carry_len = 0;
            let cap = if is_name { self.config.max_name_bytes } else { self.config.max_value_bytes };
            let next = self.cur_len.saturating_add(n);
            if next > cap { return Err(self.fail(if is_name { FE::NameTooLong } else { FE::ValueTooLong })); }
            self.check_utf8(&tmp[..n])?;
            self.cur_len = next;
            let slice = &self.scratch[..n];
            Ok(if is_name { FS::Name { data: slice, consumed } } else { FS::Value { data: slice, consumed } })
        }

        #[doc = "Advances form decoding on `buf`, yielding the next [`FormStep`] and exact wire bytes consumed."]
        pub fn step<'a>(&'a mut self, buf: &'a [u8]) -> Result<FS<'a>, FE> {
            if matches!(self.state, FormState::Errored) { return Err(self.latched()); }
            if matches!(self.state, FormState::Done | FormState::Finishing) { return Ok(FS::End { consumed: 0 }); }
            let mut pos = 0usize;
            loop {
                if pos >= buf.len() { return Ok(FS::Incomplete { consumed: pos }); }
                if matches!(self.state, FormState::Between) {
                    let start = pos;
                    while pos < buf.len() && buf[pos] == b'&' { pos += 1; }
                    if pos > start { self.charge_wire(pos - start)?; }
                    if pos >= buf.len() { return Ok(FS::Incomplete { consumed: pos }); }
                    if self.field_count >= self.config.max_fields { return Err(self.fail(FE::TooManyFields)); }
                    (self.field_count, self.cur_len, self.utf8_len, self.carry_len, self.state) = (self.field_count + 1, 0, 0, 0, FormState::Name);
                }
                let is_name = matches!(self.state, FormState::Name);
                if self.carry_len > 0 {
                    let b = buf[pos];
                    if HEX_LUT[b as usize] == 0xFF {
                        if self.config.strict_percent { return Err(self.fail(FE::InvalidPercentEncoding)); }
                        return self.flush_carry(pos, is_name);
                    }
                    self.charge_wire(1)?; pos += 1;
                    if self.carry_len == 1 {
                        (self.carry[1], self.carry_len) = (b, 2);
                        continue;
                    }
                    let decoded = (HEX_LUT[self.carry[1] as usize] << 4) | HEX_LUT[b as usize];
                    self.carry_len = 0;
                    if self.config.reject_nul && decoded == 0 { return Err(self.fail(FE::NullByte)); }
                    self.check_utf8(&[decoded])?;
                    let cap = if is_name { self.config.max_name_bytes } else { self.config.max_value_bytes };
                    if self.cur_len >= cap { return Err(self.fail(if is_name { FE::NameTooLong } else { FE::ValueTooLong })); }
                    (self.cur_len, self.scratch[0]) = (self.cur_len + 1, decoded);
                    let data = &self.scratch[..1];
                    return Ok(if is_name { FS::Name { data, consumed: pos } } else { FS::Value { data, consumed: pos } });
                }
                let b = buf[pos];
                if b == b'&' {
                    if self.config.require_utf8 && self.utf8_len != 0 { return Err(self.fail(FE::InvalidUtf8)); }
                    self.charge_wire(1)?; pos += 1;
                    (self.state, self.cur_len, self.utf8_len) = (FormState::Between, 0, 0);
                    return Ok(FS::FieldEnd { consumed: pos });
                }
                if is_name && b == b'=' {
                    if self.config.require_utf8 && self.utf8_len != 0 { return Err(self.fail(FE::InvalidUtf8)); }
                    self.charge_wire(1)?; pos += 1;
                    (self.state, self.cur_len, self.utf8_len) = (FormState::Value, 0, 0);
                    continue;
                }
                if b == 0 {
                    if self.config.reject_nul { return Err(self.fail(FE::NullByte)); }
                    self.charge_wire(1)?; pos += 1;
                    return self.emit(&buf[pos - 1..pos], pos, is_name);
                }
                let min_cls = if is_name { 2u8 } else { 1u8 };
                if FORM_CLASS_LUT[b as usize] >= min_cls {
                    let start = pos;
                    while pos < buf.len() && FORM_CLASS_LUT[buf[pos] as usize] >= min_cls { pos += 1; }
                    self.charge_wire(pos - start)?;
                    return self.emit(&buf[start..pos], pos, is_name);
                }
                // Decode run of '+' and complete '%XX' into stack scratch buffer (up to 64 bytes).
                let mut w = 0usize;
                while pos < buf.len() && w < self.scratch.len() {
                    let c = buf[pos];
                    if c == b'+' {
                        self.charge_wire(1)?; pos += 1; self.scratch[w] = b' '; w += 1;
                    } else if c == b'%' {
                        if pos + 2 < buf.len() {
                            let (hi, lo) = (HEX_LUT[buf[pos + 1] as usize], HEX_LUT[buf[pos + 2] as usize]);
                            if hi != 0xFF && lo != 0xFF {
                                self.charge_wire(3)?; pos += 3; self.scratch[w] = (hi << 4) | lo; w += 1; continue;
                            }
                            if self.config.strict_percent { return Err(self.fail(FE::InvalidPercentEncoding)); }
                            self.charge_wire(1)?; pos += 1; self.scratch[w] = b'%'; w += 1;
                        } else {
                            if w > 0 { break; }
                            self.charge_wire(1)?; pos += 1; (self.carry[0], self.carry_len) = (b'%', 1);
                            if pos < buf.len() {
                                let nxt = buf[pos];
                                if HEX_LUT[nxt as usize] == 0xFF {
                                    if self.config.strict_percent { return Err(self.fail(FE::InvalidPercentEncoding)); }
                                    return self.flush_carry(pos, is_name);
                                }
                                self.charge_wire(1)?; pos += 1; (self.carry[1], self.carry_len) = (nxt, 2);
                            }
                            return Ok(FS::Incomplete { consumed: pos });
                        }
                    } else { break; }
                }
                let cap = if is_name { self.config.max_name_bytes } else { self.config.max_value_bytes };
                let next_len = self.cur_len.saturating_add(w);
                if next_len > cap { return Err(self.fail(if is_name { FE::NameTooLong } else { FE::ValueTooLong })); }
                if self.config.reject_nul && find_byte_simd(&self.scratch[..w], 0).is_some() { return Err(self.fail(FE::NullByte)); }
                let mut tmp = [0u8; 64];
                tmp[..w].copy_from_slice(&self.scratch[..w]);
                self.check_utf8(&tmp[..w])?;
                self.cur_len = next_len;
                let data = &self.scratch[..w];
                return Ok(if is_name { FS::Name { data, consumed: pos } } else { FS::Value { data, consumed: pos } });
            }
        }

        #[doc = "Signals EOF on the form stream; call in a loop until [`FormStep::End`] to flush any final field boundary (or non-strict trailing `%`)."]
        pub fn finish(&mut self) -> Result<FS<'_>, FE> {
            match self.state {
                FormState::Errored => Err(self.latched()),
                FormState::Done => Ok(FS::End { consumed: 0 }),
                FormState::Between | FormState::Finishing => { self.state = FormState::Done; Ok(FS::End { consumed: 0 }) }
                FormState::Name | FormState::Value => {
                    let is_name = matches!(self.state, FormState::Name);
                    if self.carry_len > 0 {
                        if self.config.strict_percent { return Err(self.fail(FE::InvalidPercentEncoding)); }
                        return self.flush_carry(0, is_name);
                    }
                    if self.config.require_utf8 && self.utf8_len != 0 { return Err(self.fail(FE::InvalidUtf8)); }
                    self.state = FormState::Finishing;
                    Ok(FS::FieldEnd { consumed: 0 })
                }
            }
        }
    }

    #[inline(always)] fn encode_component<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<(), FE> {
        let mut i = 0usize;
        while i < raw.len() {
            let start = i;
            while i < raw.len() && FORM_SAFE_LUT[raw[i] as usize] { i += 1; }
            if i > start { out.try_extend_from_slice(&raw[start..i])?; }
            if i >= raw.len() { break; }
            let b = raw[i];
            if b == b' ' { out.try_push(b'+')?; }
            else { out.try_extend_from_slice(&[b'%', HEX_UPPER[(b >> 4) as usize], HEX_UPPER[(b & 0xF) as usize]])?; }
            i += 1;
        }
        Ok(())
    }

    #[doc = "Stack-allocated, zero-allocation `application/x-www-form-urlencoded` encoder (WHATWG URL Standard §5.2) targeting any [`ByteSink`]."]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct FormEncoder { fields_written: usize, wire_written: u64 }
    impl FormEncoder {
        #[doc = "Creates a new form encoder."] #[inline(always)] pub const fn new() -> Self { Self { fields_written: 0, wire_written: 0 } }
        #[doc = "Resets the encoder for a new form payload."] #[inline(always)] pub fn reset(&mut self) { (self.fields_written, self.wire_written) = (0, 0); }
        #[doc = "Returns the number of fields written so far."] #[inline(always)] pub const fn fields_written(&self) -> usize { self.fields_written }
        #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
        #[doc = "Returns the exact WHATWG §5.2 encoded byte length of one field name or value."]
        #[inline] pub const fn encoded_len(raw: &[u8]) -> usize {
            let (mut i, mut len) = (0usize, 0usize);
            while i < raw.len() {
                let b = raw[i];
                len += if FORM_SAFE_LUT[b as usize] || b == b' ' { 1 } else { 3 };
                i += 1;
            }
            len
        }
        #[doc = "Encodes one `(name, value)` pair atomically into `out` per WHATWG URL Standard §5.2, returning wire bytes written."]
        #[inline] pub fn field<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, FE> {
            let need_amp = self.fields_written > 0;
            let n = write_atomic(out, |out| {
                if need_amp { out.try_push(b'&')?; }
                encode_component(name, out)?;
                out.try_push(b'=')?;
                encode_component(value, out)
            })?;
            (self.fields_written, self.wire_written) = (self.fields_written + 1, self.wire_written.saturating_add(n as u64));
            Ok(n)
        }
    }
}
