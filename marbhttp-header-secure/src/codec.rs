pub use crate::_swar::next_intmap_seed;
#[cfg(feature = "alloc")]
pub use crate::arena::*;
use crate::{bail_if, doc_enum, huffman, impl_error_display, pub_consts, sink::write_atomic, ByteSink, SinkOverflow, SliceSink};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Shared RFC 7541 §5.1 / RFC 9204 §4.1.1 variable-length prefixed integer codec.
///
/// ```
/// use marbhttp_header_secure::{prefixed_int, SliceSink};
/// let mut buf = [0u8; 8];
/// let mut sink = SliceSink::new(&mut buf);
/// prefixed_int::encode_into(1337, 5, 0x20, &mut sink).unwrap();
/// let (val, used) = prefixed_int::decode(sink.as_slice(), 5).unwrap();
/// assert_eq!((val, used), (1337, sink.as_slice().len()));
/// ```
pub mod prefixed_int {
    use crate::{doc_enum, impl_error_display, ByteSink, SinkOverflow};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

    doc_enum! { /// Error returned when decoding a variable-length prefixed integer.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum PrefixedIntError {
        Incomplete => "Input ended before the integer's terminating byte."; Overflow => "Decoded integer exceeded `u64::MAX` or `prefix_bits` was outside `1..=8`."; } }
    impl_error_display!(PrefixedIntError { Incomplete => "incomplete prefixed integer", Overflow => "prefixed integer overflow" });
    #[cold]
    #[inline(never)]
    fn decode_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), PrefixedIntError> {
        let (mut shift, mut pos) = (0u32, 1usize);
        loop {
            let &b = buf.get(pos).ok_or(PrefixedIntError::Incomplete)?;
            pos += 1;
            let chunk = (b & 0x7f) as u64;
            if shift >= 64 || (shift >= 57 && (chunk >> (64 - shift)) != 0) {
                return Err(PrefixedIntError::Overflow);
            }
            val = val.checked_add(chunk << shift).ok_or(PrefixedIntError::Overflow)?;
            if (b & 0x80) == 0 {
                return Ok((val, pos));
            }
            shift += 7;
        }
    }
    #[doc = "Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`."]
    #[inline(always)]
    pub fn decode(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), PrefixedIntError> {
        if prefix_bits == 0 || prefix_bits > 8 {
            return Err(PrefixedIntError::Overflow);
        }
        let (&first, mask) = (buf.first().ok_or(PrefixedIntError::Incomplete)?, ((1u16 << prefix_bits) - 1) as u8);
        let initial = (first & mask) as u64;
        if initial < mask as u64 {
            Ok((initial, 1))
        } else {
            decode_multi(buf, initial)
        }
    }
    #[cold]
    #[inline(never)]
    fn encode_multi_into<S: ByteSink + ?Sized>(first: u8, mut rem: u64, out: &mut S) -> Result<(), SinkOverflow> {
        let (mut tmp, mut n) = ([0u8; 11], 1usize);
        tmp[0] = first;
        while rem >= 128 {
            (tmp[n], rem, n) = (((rem & 0x7f) as u8) | 0x80, rem >> 7, n + 1);
        }
        tmp[n] = rem as u8;
        out.try_extend_from_slice(&tmp[..n + 1])
    }
    #[doc = "Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`."]
    #[inline(always)]
    pub fn encode_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), SinkOverflow> {
        if prefix_bits == 0 || prefix_bits > 8 {
            return Err(SinkOverflow);
        }
        let mask = ((1u16 << prefix_bits) - 1) as u64;
        let hi = first_byte_prefix & !(mask as u8);
        if value < mask {
            out.try_push(hi | (value as u8))
        } else {
            encode_multi_into(hi | (mask as u8), value - mask, out)
        }
    }
    #[doc = "Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`."]
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub fn encode(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) {
        let _ = encode_into(value, prefix_bits, first_byte_prefix, out);
    }
    #[doc = "Returns the encoded byte length of `value` for `prefix_bits` in `1..=8`."]
    #[inline(always)]
    pub const fn encoded_len(value: u64, prefix_bits: u8) -> usize {
        if prefix_bits == 0 || prefix_bits > 8 {
            return 0;
        }
        let mask = ((1u16 << prefix_bits) - 1) as u64;
        if value < mask {
            1
        } else {
            2 + ((63 - ((value - mask) | 1).leading_zeros()) / 7) as usize
        }
    }
}

#[doc = "Per-header HPACK / QPACK indexing policy."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IndexingMode {
    #[doc = "Allow static/dynamic table lookup and incremental indexing."]
    #[default]
    Indexed,
    #[doc = "Encode as literal without updating the dynamic table."]
    WithoutIndexing,
    #[doc = "Encode as literal never-indexed; intermediaries must preserve non-indexing."]
    NeverIndexed,
}
doc_enum! { /// Error returned by shared HPACK / QPACK prefixed-string codecs.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum StringCodecError { Incomplete => "Input ended before the length prefix or string payload completed."; IntegerOverflow => "Length prefix overflowed `u64` or `usize`.";
    TooLarge => "Decoded string exceeded the caller-supplied maximum byte length."; InvalidHuffman => "Huffman payload contained an invalid code, EOS symbol, or invalid padding."; } }
pub_consts! { "RFC 7541 §4.1 / RFC 9204 §3.2.1 per-entry dynamic table overhead in bytes." => DYNAMIC_ENTRY_OVERHEAD: usize = 32; }
#[cfg(feature = "alloc")]
pub_consts! {
"Inline byte buffer capacity for [`FieldBlock`] (plus 32-byte padding = 544 bytes total)." => FIELD_BLOCK_INLINE_BUF: usize = 512;
"Padding tail in [`FieldBlock`]'s inline buffer for branchless 16/32-byte padded copies." => FIELD_BLOCK_INLINE_PAD: usize = 32;
"Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed valid lowercase non-underscore `tchar`." => PROV_VALID_NAME: u8 = 1 << 0;
"Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value is guaranteed control-free with no leading/trailing OWS." => PROV_VALID_VALUE: u8 = 1 << 1;
"Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header." => PROV_NON_FORBIDDEN: u8 = 1 << 2;
"Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value consists exclusively of strict RFC 3986 `pchar` bytes." => PROV_VALID_PCHAR: u8 = 1 << 3;
"Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: header had the never-indexed flag set." => PROV_NEVER_INDEXED: u8 = 1 << 4; "Inline header span capacity for [`FieldBlock`]." => FIELD_BLOCK_INLINE_HDRS: usize = 24; }
impl From<prefixed_int::PrefixedIntError> for StringCodecError {
    #[inline(always)]
    fn from(e: prefixed_int::PrefixedIntError) -> Self {
        match e {
            prefixed_int::PrefixedIntError::Incomplete => Self::Incomplete,
            prefixed_int::PrefixedIntError::Overflow => Self::IntegerOverflow,
        }
    }
}
impl From<huffman::HuffmanError> for StringCodecError {
    #[inline(always)]
    fn from(e: huffman::HuffmanError) -> Self {
        match e {
            huffman::HuffmanError::InvalidCode => Self::InvalidHuffman,
            huffman::HuffmanError::OutputTooLarge => Self::TooLarge,
        }
    }
}
impl_error_display!(StringCodecError { Incomplete => "incomplete prefixed string", IntegerOverflow => "prefixed string integer overflow", TooLarge => "prefixed string exceeds maximum length", InvalidHuffman => "invalid Huffman string encoding" });
#[inline(never)]
fn try_huff_stack_mid(input: &[u8], prefix_bits: u8, max_1b: usize, prefix_h: u8, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
    let mut buf = [0u8; 256];
    try_huff_buf(input, &mut buf, prefix_bits, max_1b, prefix_h, out)
}
#[cold]
#[inline(never)]
fn encode_string_prefixed_long_huff(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
    let max_huff = input.len() - 1;
    let max_int_len = prefixed_int::encoded_len(max_huff as u64, prefix_bits);
    if max_int_len == 0 {
        return Err(SinkOverflow);
    }
    let start = out.len();
    if out.is_unbounded() && input.len() <= 240 {
        return try_huff_stack_mid(input, prefix_bits, ((1u16 << prefix_bits) - 1) as usize, first_byte_prefix | h_bit_mask, out);
    }
    if let Some(dst) = max_int_len.checked_add(max_huff).and_then(|n| out.try_claim_slice(n)) {
        if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut dst[max_int_len..]) {
            let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
            prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut dst[..int_len]))?;
            if int_len < max_int_len {
                dst.copy_within(max_int_len..max_int_len + hlen, int_len);
            }
            out.truncate(start + int_len + hlen);
            return Ok(true);
        }
        out.truncate(start);
        return Ok(false);
    }
    let hlen = huffman::huffman_encoded_len(input);
    if hlen < input.len() {
        out.reserve(prefixed_int::encoded_len(hlen as u64, prefix_bits) + hlen);
        write_atomic(out, |o| {
            prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, o)?;
            huffman::huffman_encode_into(input, o)
        })?;
        return Ok(true);
    }
    Ok(false)
}
#[inline(always)]
fn try_huff_buf(input: &[u8], buf: &mut [u8], prefix_bits: u8, max_1b: usize, prefix_h: u8, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
    const HDR_PAD: usize = 8;
    let Some(hlen) = huffman::huffman_encode_into_slice_padded(input, &mut buf[HDR_PAD..], input.len() - 1) else { return Ok(false) };
    let start = if hlen < max_1b {
        buf[HDR_PAD - 1] = prefix_h | (hlen as u8);
        HDR_PAD - 1
    } else {
        let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
        let s = HDR_PAD - int_len;
        prefixed_int::encode_into(hlen as u64, prefix_bits, prefix_h, &mut SliceSink::new(&mut buf[s..HDR_PAD]))?;
        s
    };
    out.try_extend_from_slice(&buf[start..HDR_PAD + hlen])?;
    Ok(true)
}
#[inline(always)]
fn write_short_literal<S: ByteSink + ?Sized>(input: &[u8], first_byte_prefix: u8, max_1b: usize, out: &mut S) -> Result<(), SinkOverflow> {
    let mut buf = [0u8; 32];
    buf[0] = (first_byte_prefix & !(max_1b as u8)) | (input.len() as u8);
    if !input.is_empty() {
        copy_short_inline(&mut buf[1..1 + input.len()], input);
    }
    out.try_extend_from_slice(&buf[..1 + input.len()])
}
#[inline(never)]
fn encode_string_prefixed_dyn(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
    let (max_1b, ph) = (((1u16 << prefix_bits) - 1) as usize, first_byte_prefix | h_bit_mask);
    if use_huffman
        && input.len() > 2
        && if input.len() <= 48 {
            let mut buf = [0u8; 64];
            try_huff_buf(input, &mut buf, prefix_bits, max_1b, ph, out)?
        } else if input.len() <= 124 {
            let mut buf = [0u8; 144];
            try_huff_buf(input, &mut buf, prefix_bits, max_1b, ph, out)?
        } else {
            encode_string_prefixed_long_huff(input, prefix_bits, h_bit_mask, first_byte_prefix, out)?
        }
    {
        return Ok(());
    }
    if input.len() < max_1b && input.len() <= 31 {
        return write_short_literal(input, first_byte_prefix, max_1b, out);
    }
    let int_len = prefixed_int::encoded_len(input.len() as u64, prefix_bits);
    let total = int_len + input.len();
    if let Some(dst) = out.try_claim_slice(total) {
        if int_len == 1 {
            dst[0] = (first_byte_prefix & !(max_1b as u8)) | (input.len() as u8);
        } else {
            prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, &mut SliceSink::new(&mut dst[..int_len]))?;
        }
        if !input.is_empty() {
            dst[int_len..].copy_from_slice(input);
        }
        return Ok(());
    }
    out.reserve(total);
    write_atomic(out, |o| {
        prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, o)?;
        o.try_extend_from_slice(input)
    })?;
    Ok(())
}
#[doc = "Encodes `input` as an RFC 7541/9204 prefixed string (optionally Huffman-compressed when shorter) into any [`ByteSink`]."]
#[inline(always)]
pub fn encode_string_prefixed<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    if prefix_bits == 0 || prefix_bits > 8 {
        return Err(SinkOverflow);
    }
    let max_1b = ((1u16 << prefix_bits) - 1) as usize;
    if !use_huffman && input.len() < max_1b && input.len() <= 31 {
        return write_short_literal(input, first_byte_prefix, max_1b, out);
    }
    encode_string_prefixed_dyn(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, &mut crate::sink::DynSinkRef(out))
}
#[cold]
#[inline(never)]
#[cfg(feature = "alloc")]
fn encode_string_prefixed_vec_long(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
    let len = input.len();
    if use_huffman && len > 2 {
        let max_huff = len - 1;
        let max_int_len = prefixed_int::encoded_len(max_huff as u64, prefix_bits);
        let start = out.len();
        out.resize(start + max_int_len + max_huff, 0);
        if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut out[start + max_int_len..]) {
            let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
            let _ = prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut out[start..start + int_len]));
            if int_len < max_int_len {
                out.copy_within(start + max_int_len..start + max_int_len + hlen, start + int_len);
            }
            out.truncate(start + int_len + hlen);
            return;
        }
        out.truncate(start);
    }
    let int_len = prefixed_int::encoded_len(len as u64, prefix_bits);
    out.reserve(int_len + len);
    prefixed_int::encode(len as u64, prefix_bits, first_byte_prefix, out);
    out.extend_from_slice(input);
}
#[doc = "Encodes an RFC 7541/9204 prefixed string directly into `Vec<u8>` in a single pass."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_string_prefixed_vec(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
    if prefix_bits == 0 || prefix_bits > 8 {
        return;
    }
    let (max_1b, len) = (((1u16 << prefix_bits) - 1) as usize, input.len());
    let hi_raw = first_byte_prefix & !(max_1b as u8);
    if use_huffman && len > 2 {
        let max_huff = len - 1;
        if max_huff < max_1b {
            let start = out.len();
            out.resize(start + 1 + len, 0);
            if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut out[start + 1..start + 1 + max_huff]) {
                out[start] = ((first_byte_prefix | h_bit_mask) & !(max_1b as u8)) | (hlen as u8);
                out.truncate(start + 1 + hlen);
                return;
            }
            if len < max_1b {
                out[start] = hi_raw | (len as u8);
                out[start + 1..start + 1 + len].copy_from_slice(input);
                return;
            }
            out.truncate(start);
        } else {
            encode_string_prefixed_vec_long(input, prefix_bits, h_bit_mask, first_byte_prefix, true, out);
            return;
        }
    }
    if len < max_1b {
        out.reserve(1 + len);
        out.push(hi_raw | (len as u8));
        out.extend_from_slice(input);
    } else {
        encode_string_prefixed_vec_long(input, prefix_bits, h_bit_mask, first_byte_prefix, false, out);
    }
}
#[doc = "Encodes a short RFC 7541/9204 prefixed string into a fixed stack slice `buf` at `*pos`, returning `false` if it does not fit."]
#[doc(hidden)]
#[inline(never)]
pub fn push_str_slice(buf: &mut [u8], pos: &mut usize, input: &[u8], (mask, h_bit, pfx): (usize, u8, u8), use_huff: bool) -> bool {
    let len = input.len();
    let hdr_len = 1 + usize::from(len >= mask);
    if len >= mask + 128 || *pos + hdr_len + len > buf.len() {
        return false;
    }
    let p = *pos;
    if use_huff
        && len > 1
        && let Some(hl) = huffman::huffman_encode_into_slice(input, &mut buf[p + hdr_len..p + hdr_len - 1 + len])
    {
        if hl < mask {
            if hdr_len == 2 {
                buf.copy_within(p + 2..p + 2 + hl, p + 1);
            }
            (buf[p], *pos) = (pfx | h_bit | (hl as u8), p + 1 + hl);
        } else {
            (buf[p], buf[p + 1], *pos) = (pfx | h_bit | (mask as u8), (hl - mask) as u8, p + 2 + hl);
        }
        return true;
    }
    if hdr_len == 1 {
        buf[p] = pfx | (len as u8);
    } else {
        (buf[p], buf[p + 1]) = (pfx | (mask as u8), (len - mask) as u8);
    }
    buf[p + hdr_len..p + hdr_len + len].copy_from_slice(input);
    *pos = p + hdr_len + len;
    true
}
#[doc = "Stack-backed staging buffer implementing [`ByteSink`] that spills to a heap `Vec<u8>` only when exceeding `N` bytes."]
#[doc(hidden)]
#[cfg(feature = "alloc")]
pub struct StageBufN<const N: usize> {
    stack: [u8; N],
    pos: usize,
    spilled: Vec<u8>,
}
#[doc = "Default 256-byte stack-backed [`StageBufN`] staging buffer."]
#[doc(hidden)]
#[cfg(feature = "alloc")]
pub type StageBuf = StageBufN<256>;
#[cfg(feature = "alloc")]
impl<const N: usize> StageBufN<N> {
    #[doc = "Creates a new [`StageBuf`] with `reserve` leading bytes reserved for a later prefix."]
    #[inline(always)]
    pub fn new(reserve: usize) -> Self {
        if reserve <= N {
            Self { stack: [0u8; N], pos: reserve, spilled: Vec::new() }
        } else {
            Self { stack: [0u8; N], pos: 0, spilled: alloc::vec![0u8; reserve] }
        }
    }
    #[cold]
    #[inline(never)]
    fn spill(&mut self, extra: usize) {
        self.spilled.reserve(self.pos + extra);
        self.spilled.extend_from_slice(&self.stack[..self.pos]);
    }
    #[doc = "Returns `true` if the staged bytes still reside in the inline stack buffer."]
    #[inline(always)]
    pub fn is_inline(&self) -> bool {
        self.spilled.is_empty()
    }
    #[doc = "Returns mutable access to the inline stack buffer and current write cursor if not yet spilled."]
    #[inline(always)]
    pub fn inline_slice_mut(&mut self) -> Option<(&mut [u8; N], usize)> {
        self.spilled.is_empty().then_some((&mut self.stack, self.pos))
    }
    #[doc = "Returns the staged bytes starting at `start`."]
    #[inline(always)]
    pub fn payload_from(&self, start: usize) -> &[u8] {
        if self.spilled.is_empty() {
            &self.stack[start..self.pos]
        } else {
            &self.spilled[start..]
        }
    }
    #[doc = "Appends a single byte to the staging buffer."]
    #[inline(always)]
    pub fn push_byte(&mut self, b: u8) {
        if self.spilled.is_empty() && self.pos < N {
            self.stack[self.pos] = b;
            self.pos += 1;
        } else {
            let _ = self.try_push(b);
        }
    }
    #[doc = "Appends an RFC 7541/9204 prefixed integer to the staging buffer."]
    #[inline(always)]
    pub fn push_prefixed_int(&mut self, val: u64, prefix_bits: u8, prefix: u8) {
        let max1 = (1u64 << prefix_bits) - 1;
        if val < max1 {
            self.push_byte(prefix | (val as u8));
        } else {
            let _ = prefixed_int::encode_into(val, prefix_bits, prefix, self);
        }
    }
    #[doc = "Appends an RFC 7541/9204 prefixed string to the staging buffer."]
    #[inline(always)]
    pub fn push_str_prefixed(&mut self, s: &[u8], (pb, h, p): (u8, u8, u8), use_huff: bool) {
        let mask = ((1u16 << pb) - 1) as usize;
        if self.spilled.is_empty() && push_str_slice(&mut self.stack, &mut self.pos, s, (mask, h, p), use_huff) {
            return;
        }
        let _ = encode_string_prefixed(s, pb, h, p, use_huff, self);
    }
}
#[cfg(feature = "alloc")]
impl<const N: usize> ByteSink for StageBufN<N> {
    #[inline(always)]
    fn len(&self) -> usize {
        if self.spilled.is_empty() {
            self.pos
        } else {
            self.spilled.len()
        }
    }
    #[inline(never)]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        if self.spilled.is_empty() && self.pos < N {
            self.stack[self.pos] = b;
            self.pos += 1;
        } else {
            if self.spilled.is_empty() {
                self.spill(64);
            }
            self.spilled.push(b);
        }
        Ok(())
    }
    #[inline(never)]
    fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), SinkOverflow> {
        if self.spilled.is_empty() && self.pos + s.len() <= N {
            self.stack[self.pos..self.pos + s.len()].copy_from_slice(s);
            self.pos += s.len();
        } else {
            if self.spilled.is_empty() {
                self.spill(s.len());
            }
            self.spilled.extend_from_slice(s);
        }
        Ok(())
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        if self.spilled.is_empty() {
            self.pos = self.pos.min(len);
        } else {
            self.spilled.truncate(len);
        }
    }
}
#[doc = "Splits an RFC 7541/9204 prefixed string from `buf`, returning `(payload, bytes_consumed, is_huffman)`."]
#[doc(hidden)]
#[inline(always)]
pub fn split_prefixed_string(buf: &[u8], prefix_bits: u8, h_bit_mask: u8) -> Result<(&[u8], usize, bool), StringCodecError> {
    bail_if!(prefix_bits == 0 || prefix_bits > 8, StringCodecError::IntegerOverflow);
    let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
    let (is_huff, mask) = ((first & h_bit_mask) != 0, ((1u16 << prefix_bits) - 1) as u8);
    let low = first & mask;
    let (len, int_len) = if low < mask {
        let end = 1 + (low as usize);
        bail_if!(buf.len() < end, StringCodecError::Incomplete);
        return Ok((&buf[1..end], end, is_huff));
    } else if buf.len() >= 2 && buf[1] < 0x80 {
        ((mask as usize) + (buf[1] as usize), 2)
    } else {
        let (len_u64, n) = prefixed_int::decode(buf, prefix_bits)?;
        (usize::try_from(len_u64).map_err(|_| StringCodecError::TooLarge)?, n)
    };
    let end = int_len.checked_add(len).ok_or(StringCodecError::TooLarge)?;
    bail_if!(buf.len() < end, StringCodecError::Incomplete);
    Ok((&buf[int_len..end], end, is_huff))
}
#[doc = "Decodes an RFC 7541/9204 prefixed string from `buf` into any [`ByteSink`], enforcing `max_out_len` and returning bytes consumed."]
#[inline]
pub fn decode_string_prefixed_into<S: ByteSink + ?Sized>(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut S, max_out_len: usize) -> Result<usize, StringCodecError> {
    let (raw, end, is_huff) = split_prefixed_string(buf, prefix_bits, h_bit_mask)?;
    if is_huff {
        huffman::huffman_decode_into(raw, out, max_out_len)?;
    } else {
        bail_if!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge);
        out.try_extend_from_slice(raw).map_err(|_| StringCodecError::TooLarge)?;
    }
    Ok(end)
}
#[doc = "Decodes an RFC 7541/9204 prefixed string from `buf` into `out`, enforcing `max_out_len` and returning bytes consumed."]
#[cfg(feature = "alloc")]
#[inline]
pub fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, StringCodecError> {
    let (raw, end, is_huff) = split_prefixed_string(buf, prefix_bits, h_bit_mask)?;
    if is_huff {
        huffman::huffman_decode(raw, out, max_out_len)?;
    } else {
        bail_if!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge);
        out.extend_from_slice(raw);
    }
    Ok(end)
}
/// Error returned while iterating a 16-bit big-endian length-prefixed RFC 8336 / RFC 9412 `ORIGIN` frame payload.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OriginPayloadError {
    /// Payload ended mid-length prefix or before the declared origin bytes completed.
    Truncated,
}
impl_error_display!(OriginPayloadError { Truncated => "truncated ORIGIN frame payload" });
/// Zero-copy iterator over 16-bit big-endian length-prefixed origin entries in an RFC 8336 / RFC 9412 `ORIGIN` frame payload.
#[derive(Clone, Copy, Debug)]
pub struct OriginPayloadIter<'a> {
    rest: &'a [u8],
}
impl<'a> OriginPayloadIter<'a> {
    /// Creates a new [`OriginPayloadIter`] over `payload`.
    #[inline(always)]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rest: payload }
    }
    /// Returns the remaining unparsed bytes of the payload.
    #[inline(always)]
    pub const fn remaining(&self) -> &'a [u8] {
        self.rest
    }
}
impl<'a> Iterator for OriginPayloadIter<'a> {
    type Item = Result<&'a [u8], OriginPayloadError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some((&hdr, tail)) = self.rest.split_first_chunk::<2>() else {
            self.rest = b"";
            return Some(Err(OriginPayloadError::Truncated));
        };
        let len = u16::from_be_bytes(hdr) as usize;
        let Some((origin, next)) = tail.split_at_checked(len) else {
            self.rest = b"";
            return Some(Err(OriginPayloadError::Truncated));
        };
        self.rest = next;
        Some(Ok(origin))
    }
}
impl core::iter::FusedIterator for OriginPayloadIter<'_> {}
#[doc = "Fast non-cryptographic 64-bit hash over a byte slice for HPACK/QPACK lookup tables."]
#[inline(always)]
pub const fn fast_hash_slice(s: &[u8]) -> u64 {
    let len = s.len();
    let w = if len >= 8 {
        let o = len - 8;
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) ^ u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]).rotate_left(17)
    } else if len >= 4 {
        let o = len - 4;
        (u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64) ^ ((u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]) as u64) << 32)
    } else if len > 0 {
        (s[0] as u64) | ((s[len - 1] as u64) << 8)
    } else {
        0
    };
    let h = (w ^ (len as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ (h >> 32)
}
#[doc = "Fast non-cryptographic 64-bit hash over a `(name, value)` pair for HPACK/QPACK exact lookup tables."]
#[inline(always)]
pub const fn fast_hash_pair(name: &[u8], value: &[u8]) -> u64 {
    let (nl, vl) = (name.len(), value.len());
    let mut h = (nl as u64) | ((vl as u64) << 16);
    if nl > 0 {
        h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40);
    }
    if vl > 0 {
        h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56);
        if vl >= 4 {
            h ^= u32::from_le_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64;
        }
    }
    let m = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    m ^ (m >> 32)
}
#[cold]
#[inline(never)]
fn eq_diff_swar_cold(a: &[u8], b: &[u8]) -> u64 {
    u64::from(a != b)
}
#[inline(always)]
fn xor32_into(acc: &mut [u8; 32], a: &[u8; 32], b: &[u8; 32]) {
    for i in 0..32 {
        acc[i] |= a[i] ^ b[i];
    }
}
#[doc = "Dual-accumulator 64-byte/iteration byte-slice equality check for slices of length `> 32`."]
#[doc(hidden)]
#[inline(never)]
pub fn eq_bytes_gt32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.len() <= 64 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<32>(), b.first_chunk::<32>(), a.last_chunk::<32>(), b.last_chunk::<32>()) else {
            return false;
        };
        return core::array::from_fn::<u8, 32, _>(|i| (fa[i] ^ fb[i]) | (la[i] ^ lb[i])) == [0u8; 32];
    }
    let (Some(la), Some(lb)) = (a.last_chunk::<64>(), b.last_chunk::<64>()) else {
        return false;
    };
    let ((la32, _), (lb32, _)) = (la.as_chunks::<32>(), lb.as_chunks::<32>());
    let mut acc0: [u8; 32] = core::array::from_fn(|i| la32[0][i] ^ lb32[0][i]);
    let mut acc1: [u8; 32] = core::array::from_fn(|i| la32[1][i] ^ lb32[1][i]);
    for (x, y) in a.as_chunks::<64>().0.iter().zip(b.as_chunks::<64>().0) {
        let ((x32, _), (y32, _)) = (x.as_chunks::<32>(), y.as_chunks::<32>());
        xor32_into(&mut acc0, &x32[0], &y32[0]);
        xor32_into(&mut acc1, &x32[1], &y32[1]);
    }
    for i in 0..32 {
        acc0[i] |= acc1[i];
    }
    acc0 == [0u8; 32]
}
#[doc = "SWAR-accelerated byte-slice difference accumulator for equal-length slices (returns `0` iff equal)."]
#[doc(hidden)]
#[inline(always)]
pub fn eq_diff_eqlen<const LONG_INLINE: bool>(a: &[u8], b: &[u8]) -> u64 {
    let n = a.len();
    if n >= 8 {
        if n <= 16 {
            let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) else {
                return 1;
            };
            return (u64::from_ne_bytes(a0) ^ u64::from_ne_bytes(b0)) | (u64::from_ne_bytes(a1) ^ u64::from_ne_bytes(b1));
        }
        if LONG_INLINE {
            if n <= 32 {
                let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<16>(), b.first_chunk::<16>(), a.last_chunk::<16>(), b.last_chunk::<16>()) else {
                    return 1;
                };
                let d = (u128::from_ne_bytes(a0) ^ u128::from_ne_bytes(b0)) | (u128::from_ne_bytes(a1) ^ u128::from_ne_bytes(b1));
                return (d as u64) | ((d >> 64) as u64);
            }
            if n <= 64 {
                let (Some(a0), Some(b0), Some(a1), Some(b1)) = (a.first_chunk::<32>(), b.first_chunk::<32>(), a.last_chunk::<32>(), b.last_chunk::<32>()) else {
                    return 1;
                };
                let (Some(&a00), Some(&b00), Some(&a01), Some(&b01)) = (a0.first_chunk::<16>(), b0.first_chunk::<16>(), a0.last_chunk::<16>(), b0.last_chunk::<16>()) else {
                    return 1;
                };
                let (Some(&a10), Some(&b10), Some(&a11), Some(&b11)) = (a1.first_chunk::<16>(), b1.first_chunk::<16>(), a1.last_chunk::<16>(), b1.last_chunk::<16>()) else {
                    return 1;
                };
                let d = (u128::from_ne_bytes(a00) ^ u128::from_ne_bytes(b00))
                    | (u128::from_ne_bytes(a01) ^ u128::from_ne_bytes(b01))
                    | (u128::from_ne_bytes(a10) ^ u128::from_ne_bytes(b10))
                    | (u128::from_ne_bytes(a11) ^ u128::from_ne_bytes(b11));
                return (d as u64) | ((d >> 64) as u64);
            }
            return u64::from(!eq_bytes_gt32(a, b));
        }
        return eq_diff_swar_cold(a, b);
    }
    if n >= 4 {
        let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
            return 1;
        };
        return ((u32::from_ne_bytes(a0) ^ u32::from_ne_bytes(b0)) | (u32::from_ne_bytes(a1) ^ u32::from_ne_bytes(b1))) as u64;
    }
    if !LONG_INLINE {
        return eq_diff_swar_cold(a, b);
    }
    if b.len() != n {
        return 1;
    }
    let (Some(&a0), Some(&b0), Some(&am), Some(&bm), Some(&ae), Some(&be)) = (a.first(), b.first(), a.get(n >> 1), b.get(n >> 1), a.last(), b.last()) else {
        return u64::from(n != 0);
    };
    ((a0 ^ b0) | (am ^ bm) | (ae ^ be)) as u64
}
#[doc = "SWAR-accelerated byte-slice equality check for equal-length slices."]
#[doc(hidden)]
#[inline(always)]
pub fn eq_bytes_eqlen(a: &[u8], b: &[u8]) -> bool {
    eq_diff_eqlen::<true>(a, b) == 0
}
#[doc = "SWAR-accelerated byte-slice equality check."]
#[doc(hidden)]
#[inline(always)]
pub fn eq_bytes_swar(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    if len <= 32 {
        return eq_diff_eqlen::<true>(a, b) == 0;
    }
    eq_bytes_gt32(a, b)
}
#[cold]
#[inline(never)]
fn copy_long_cold(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len <= 64 {
        dst[..32].copy_from_slice(&src[..32]);
        dst[len - 32..len].copy_from_slice(&src[len - 32..len]);
    } else {
        dst[..len].copy_from_slice(src);
    }
}
#[doc = "Copies `src` into `dst` using branchless overlapping short copies for lengths up to 32 bytes."]
#[doc(hidden)]
#[inline(always)]
pub fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len <= 16 {
        if len >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        } else if len >= 4 {
            dst[..4].copy_from_slice(&src[..4]);
            dst[len - 4..len].copy_from_slice(&src[len - 4..len]);
        } else if len > 0 {
            (dst[0], dst[len >> 1], dst[len - 1]) = (src[0], src[len >> 1], src[len - 1]);
        }
    } else if len <= 32 {
        dst[..16].copy_from_slice(&src[..16]);
        dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
    } else {
        copy_long_cold(dst, src);
    }
}
#[doc = "Copies `len` bytes from `src[src_off..]` into `dst[dst_off..]` using padded 32-byte chunks when both buffers have 32-byte tail padding."]
#[inline(always)]
pub fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
    if len <= 32 {
        dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
    } else if len <= 64 {
        dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
        dst[dst_off + len - 32..dst_off + len].copy_from_slice(&src[src_off + len - 32..src_off + len]);
    } else {
        copy_long_cold(&mut dst[dst_off..dst_off + len], &src[src_off..src_off + len]);
    }
}
#[doc = "Reads a native-endian `u32` from the start of `s`, returning `0` if `s.len() < 4`."]
#[doc(hidden)]
#[inline(always)]
pub fn read_u32_ne(s: &[u8]) -> u32 {
    s.first_chunk::<4>().map_or(0, |&b| u32::from_ne_bytes(b))
}
#[doc = "Reads a native-endian `u64` from the start of `s`, returning `0` if `s.len() < 8`."]
#[doc(hidden)]
#[inline(always)]
pub fn read_u64_ne(s: &[u8]) -> u64 {
    s.first_chunk::<8>().map_or(0, |&b| u64::from_ne_bytes(b))
}
#[doc = "Fast non-cryptographic 64-bit wire signature for HPACK/QPACK section cache admission."]
#[doc(hidden)]
#[inline(always)]
pub fn wire_sig64(b: &[u8]) -> u64 {
    let len = b.len();
    let (w0, w1, wm) = if len >= 8 {
        (read_u64_ne(b), read_u64_ne(&b[len - 8..]), read_u32_ne(&b[len >> 1..]) as u64)
    } else if len >= 4 {
        (read_u32_ne(b) as u64, read_u32_ne(&b[len - 4..]) as u64, b[len >> 1] as u64)
    } else if len > 0 {
        (b[0] as u64, b[len - 1] as u64, b[len >> 1] as u64)
    } else {
        (0, 0, 0)
    };
    let h = (w0 ^ w1.rotate_left(17) ^ (wm << 23) ^ ((len as u64) << 48)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h ^ (h >> 32)) | 1
}
#[doc = "Copies `len` bytes from `src` into `dst` in 32-byte padded strides."]
#[doc(hidden)]
#[inline(always)]
pub fn copy_padded_32(dst: &mut [u8], src: &[u8], len: usize) {
    let mut i = 0usize;
    while i < len {
        dst[i..i + 32].copy_from_slice(&src[i..i + 32]);
        i += 32;
    }
}
#[doc = "Expands a 4-bit header provenance mask into 4 16-bit lane bits at bit 0 of each lane."]
#[doc(hidden)]
#[inline(always)]
pub const fn pack_prov(flags: u8) -> u64 {
    ((flags & 0x0F) as u64).wrapping_mul(0x0000_2000_4000_8001) & 0x0001_0001_0001_0001
}
#[doc = "Unpacks a 4x16-bit provenance word into [`crate::binary_http::ValidationProvenance`]."]
#[doc(hidden)]
#[inline(always)]
pub const fn unpack_prov16(prov: u64) -> crate::binary_http::ValidationProvenance {
    crate::binary_http::ValidationProvenance { valid_name: prov & 0xffff, valid_value: (prov >> 16) & 0xffff, non_forbidden: (prov >> 32) & 0xffff, valid_pchar: prov >> 48 }
}

/// Shared RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) codec.
///
/// ```
/// use marbhttp_header_secure::varint::{decode_varint_minimal, encode_varint};
/// let mut buf = [0u8; 8];
/// let n = encode_varint(15_293, &mut buf).unwrap();
/// assert_eq!(decode_varint_minimal(&buf[..n]).unwrap(), (15_293, n));
/// ```
pub mod varint {
    use crate::{bail_if, doc_err_enum, pub_consts, ByteSink, SinkOverflow};

    pub_consts! { "Maximum representable QUIC variable-length integer (`2^62 - 1`)." => MAX_VARINT: u64 = (1u64 << 62) - 1; "Maximum value representable in a 1-byte QUIC VarInt (`2^6 - 1 = 63`)." => MAX_VARINT_1B: u64 = 63;
    "Maximum value representable in a 2-byte QUIC VarInt (`2^14 - 1 = 16_383`)." => MAX_VARINT_2B: u64 = 16_383; "Maximum value representable in a 4-byte QUIC VarInt (`2^30 - 1 = 1_073_741_823`)." => MAX_VARINT_4B: u64 = 1_073_741_823; }
    doc_err_enum! { /// Error returned when encoding or decoding a QUIC variable-length integer.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum VarIntError { Incomplete => "Input ended before the variable-length integer completed.", "incomplete QUIC variable-length integer";
        Overflow => "Integer value exceeded `2^62 - 1`.", "QUIC variable-length integer overflow"; NonMinimal => "Variable-length integer did not use minimal-length encoding.", "non-minimal QUIC variable-length integer encoding";
        BufferTooSmall => "Destination buffer was too small for the encoded integer.", "destination buffer too small for QUIC variable-length integer"; } }
    impl From<SinkOverflow> for VarIntError {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::BufferTooSmall
        }
    }
    #[doc = "Returns the encoded byte length (`1`, `2`, `4`, or `8`) for `v`, or `None` if `v > MAX_VARINT`."]
    #[inline(always)]
    pub const fn varint_len(v: u64) -> Option<usize> {
        if v > MAX_VARINT {
            return None;
        }
        Some(1usize << ((v > MAX_VARINT_1B) as u32 + (v > MAX_VARINT_2B) as u32 + (v > MAX_VARINT_4B) as u32))
    }
    #[doc = "Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`."]
    #[inline(always)]
    pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), VarIntError> {
        let &first = buf.first().ok_or(VarIntError::Incomplete)?;
        match first >> 6 {
            0 => Ok((first as u64, 1)),
            1 => Ok(((u16::from_be_bytes(*buf.first_chunk::<2>().ok_or(VarIntError::Incomplete)?) & 0x3fff) as u64, 2)),
            2 => Ok(((u32::from_be_bytes(*buf.first_chunk::<4>().ok_or(VarIntError::Incomplete)?) & 0x3fff_ffff) as u64, 4)),
            _ => Ok((u64::from_be_bytes(*buf.first_chunk::<8>().ok_or(VarIntError::Incomplete)?) & MAX_VARINT, 8)),
        }
    }
    #[doc = "Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding."]
    #[inline]
    pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), VarIntError> {
        let (val, len) = decode_varint(buf)?;
        bail_if!(len != varint_len(val).ok_or(VarIntError::Overflow)?, VarIntError::NonMinimal);
        Ok((val, len))
    }
    #[doc = "Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`, returning bytes written."]
    #[inline(always)]
    pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, VarIntError> {
        if v <= MAX_VARINT_1B {
            *out.first_mut().ok_or(VarIntError::BufferTooSmall)? = v as u8;
            Ok(1)
        } else if v <= MAX_VARINT_2B {
            *out.first_chunk_mut::<2>().ok_or(VarIntError::BufferTooSmall)? = ((v as u16) | 0x4000).to_be_bytes();
            Ok(2)
        } else if v <= MAX_VARINT_4B {
            *out.first_chunk_mut::<4>().ok_or(VarIntError::BufferTooSmall)? = ((v as u32) | 0x8000_0000).to_be_bytes();
            Ok(4)
        } else if v <= MAX_VARINT {
            *out.first_chunk_mut::<8>().ok_or(VarIntError::BufferTooSmall)? = (v | 0xc000_0000_0000_0000).to_be_bytes();
            Ok(8)
        } else {
            Err(VarIntError::Overflow)
        }
    }
    #[doc = "Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to any [`ByteSink`]."]
    #[inline(always)]
    pub fn encode_varint_into<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, VarIntError> {
        if v <= MAX_VARINT_1B {
            out.try_push(v as u8)?;
            return Ok(1);
        }
        let mut tmp = [0u8; 8];
        let n = encode_varint(v, &mut tmp)?;
        out.try_extend_from_slice(&tmp[..n])?;
        Ok(n)
    }
}

/// Shared RFC 9297 §3.2 HTTP Capsule (`Type` VarInt + `Length` VarInt + `Value`) framing helpers.
///
/// ```
/// use marbhttp_header_secure::{capsule::{decode_raw_capsule, encode_raw_capsule_parts, CAPSULE_TYPE_DATAGRAM}, SliceSink};
/// let mut buf = [0u8; 32];
/// let mut sink = SliceSink::new(&mut buf);
/// encode_raw_capsule_parts(CAPSULE_TYPE_DATAGRAM, b"", b"ping", &mut sink).unwrap();
/// let (ty, payload, used) = decode_raw_capsule(sink.as_slice(), 64).unwrap();
/// assert_eq!((ty, payload, used), (CAPSULE_TYPE_DATAGRAM, b"ping".as_slice(), sink.as_slice().len()));
/// ```
pub mod capsule {
    use super::varint::{decode_varint, encode_varint, VarIntError};
    use crate::{bail_if, doc_err_enum, pub_consts, sink::write_atomic, ByteSink, SinkOverflow};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

    pub_consts! { "RFC 9297 §3.5 `DATAGRAM` HTTP Capsule type identifier (`0x00`)." => CAPSULE_TYPE_DATAGRAM: u64 = 0x00; }
    /// Generic RFC 9297 §3.2 HTTP Capsule (`DATAGRAM` or extension `Unknown`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Capsule<'a> {
        /// RFC 9297 §3.5 `DATAGRAM` capsule (`type = 0x00`).
        Datagram {
            /// Raw datagram payload bytes.
            payload: &'a [u8],
        },
        /// Unrecognized or protocol-extension capsule type.
        Unknown {
            /// Wire VarInt capsule type identifier.
            capsule_type: u64,
            /// Raw capsule value bytes.
            value: &'a [u8],
        },
    }
    impl<'a> Capsule<'a> {
        /// Constructs a generic [`Capsule`] from a raw `(capsule_type, value)` pair.
        #[inline(always)]
        pub const fn from_raw(capsule_type: u64, value: &'a [u8]) -> Self {
            if capsule_type == CAPSULE_TYPE_DATAGRAM {
                Self::Datagram { payload: value }
            } else {
                Self::Unknown { capsule_type, value }
            }
        }
        /// Returns the wire VarInt capsule type identifier.
        #[inline(always)]
        pub const fn capsule_type(&self) -> u64 {
            match *self {
                Self::Datagram { .. } => CAPSULE_TYPE_DATAGRAM,
                Self::Unknown { capsule_type, .. } => capsule_type,
            }
        }
        /// Returns the borrowed capsule payload/value slice.
        #[inline(always)]
        pub const fn payload(&self) -> &'a [u8] {
            match *self {
                Self::Datagram { payload } => payload,
                Self::Unknown { value, .. } => value,
            }
        }
        /// Returns `true` if this capsule has an unrecognized type.
        #[inline(always)]
        pub const fn is_unknown(&self) -> bool {
            matches!(self, Self::Unknown { .. })
        }
    }
    /// Decodes a single generic RFC 9297 §3.2 [`Capsule`] from `buf`, returning `(capsule, bytes_consumed)`.
    #[inline]
    pub fn decode_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(Capsule<'_>, usize), CapsuleCodecError> {
        let (ty, value, total) = decode_raw_capsule(buf, max_capsule_len)?;
        Ok((Capsule::from_raw(ty, value), total))
    }
    /// Encodes a generic RFC 9297 §3.2 [`Capsule`] directly into any [`ByteSink`].
    #[inline(always)]
    pub fn encode_capsule<S: ByteSink + ?Sized>(capsule: &Capsule<'_>, out: &mut S) -> Result<usize, CapsuleCodecError> {
        encode_raw_capsule_parts(capsule.capsule_type(), &[], capsule.payload(), out)
    }
    doc_err_enum! { /// Error returned when framing or reassembling an RFC 9297 HTTP Capsule.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum CapsuleCodecError { Incomplete => "Input ended before the capsule header or payload completed.", "incomplete HTTP capsule";
        TooLarge => "Capsule payload length exceeded the configured maximum or `usize::MAX`.", "HTTP capsule exceeds configured maximum length"; VarIntOverflow => "Capsule type or payload length exceeded `2^62 - 1`.", "HTTP capsule varint overflow";
        BufferTooSmall => "Destination buffer was too small for the encoded capsule.", "destination buffer too small for HTTP capsule"; } }
    impl From<VarIntError> for CapsuleCodecError {
        #[inline(always)]
        fn from(e: VarIntError) -> Self {
            match e {
                VarIntError::Incomplete => Self::Incomplete,
                VarIntError::Overflow | VarIntError::NonMinimal => Self::VarIntOverflow,
                VarIntError::BufferTooSmall => Self::BufferTooSmall,
            }
        }
    }
    impl From<SinkOverflow> for CapsuleCodecError {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::BufferTooSmall
        }
    }
    #[doc = "Decodes a raw RFC 9297 §3.2 HTTP Capsule (`Type` VarInt + `Length` VarInt + `Value`) from `buf`, returning `(capsule_type, value, bytes_consumed)`."]
    #[inline]
    pub fn decode_raw_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(u64, &[u8], usize), CapsuleCodecError> {
        if buf.len() >= 2 && (buf[0] | buf[1]) < 0x40 {
            let (ty, plen) = (buf[0] as u64, buf[1] as usize);
            bail_if!(plen > max_capsule_len, CapsuleCodecError::TooLarge);
            let total = 2 + plen;
            bail_if!(buf.len() < total, CapsuleCodecError::Incomplete);
            return Ok((ty, &buf[2..total], total));
        }
        let ((ty, n1), (length, n2)) = {
            let (t, a) = decode_varint(buf)?;
            ((t, a), decode_varint(&buf[a..])?)
        };
        let plen = usize::try_from(length).map_err(|_| CapsuleCodecError::TooLarge)?;
        bail_if!(plen > max_capsule_len, CapsuleCodecError::TooLarge);
        let hdr_len = n1 + n2;
        let total = hdr_len.checked_add(plen).ok_or(CapsuleCodecError::TooLarge)?;
        bail_if!(buf.len() < total, CapsuleCodecError::Incomplete);
        Ok((ty, &buf[hdr_len..total], total))
    }
    #[doc = "Encodes an RFC 9297 §3.2 capsule header (`Type` VarInt + `Length` VarInt) into a 16-byte stack buffer, returning header length (`2..=16`)."]
    #[inline]
    pub fn encode_raw_capsule_header(capsule_type: u64, payload_len: u64, dst: &mut [u8; 16]) -> Result<usize, CapsuleCodecError> {
        let n1 = encode_varint(capsule_type, dst)?;
        Ok(n1 + encode_varint(payload_len, &mut dst[n1..])?)
    }
    #[inline(never)]
    fn encode_raw_capsule_parts_dyn(capsule_type: u64, prefix: &[u8], payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, CapsuleCodecError> {
        let mut hdr = [0u8; 16];
        let total_len = (prefix.len() as u64).checked_add(payload.len() as u64).ok_or(CapsuleCodecError::VarIntOverflow)?;
        let hdr_len = encode_raw_capsule_header(capsule_type, total_len, &mut hdr)?;
        if out.is_unbounded() {
            out.reserve(hdr_len.saturating_add(prefix.len()).saturating_add(payload.len()));
        }
        write_atomic(out, |o| -> Result<(), CapsuleCodecError> {
            o.try_extend_from_slice(&hdr[..hdr_len])?;
            if !prefix.is_empty() {
                o.try_extend_from_slice(prefix)?;
            }
            if !payload.is_empty() {
                o.try_extend_from_slice(payload)?;
            }
            Ok(())
        })
    }
    #[doc = "Encodes an RFC 9297 §3.2 capsule header plus optional `prefix` and `payload` slices atomically into any [`ByteSink`]."]
    #[inline(always)]
    pub fn encode_raw_capsule_parts<S: ByteSink + ?Sized>(capsule_type: u64, prefix: &[u8], payload: &[u8], out: &mut S) -> Result<usize, CapsuleCodecError> {
        if capsule_type <= 63 && prefix.is_empty() && payload.len() <= 62 {
            let mut buf = [0u8; 64];
            let plen = payload.len();
            (buf[0], buf[1]) = (capsule_type as u8, plen as u8);
            if plen > 0 {
                buf[2..2 + plen].copy_from_slice(payload);
            }
            out.try_extend_from_slice(&buf[..2 + plen])?;
            return Ok(2 + plen);
        }
        encode_raw_capsule_parts_dyn(capsule_type, prefix, payload, &mut crate::sink::DynSinkRef(out))
    }
    #[doc = "Bounded streaming RFC 9297 §3.2 HTTP Capsule reassembler shared by HTTP/2 and HTTP/3."]
    #[cfg(feature = "alloc")]
    #[derive(Clone, Debug)]
    pub struct RawCapsuleReader {
        max_capsule_len: usize,
        hdr_buf: [u8; 16],
        hdr_len: u8,
        parsed: Option<(u64, usize)>,
        payload: Vec<u8>,
    }
    #[cfg(feature = "alloc")]
    impl RawCapsuleReader {
        #[doc = "Creates a new [`RawCapsuleReader`] enforcing `max_capsule_len` bytes per capsule payload."]
        #[inline]
        pub const fn new(max_capsule_len: usize) -> Self {
            Self { max_capsule_len, hdr_buf: [0; 16], hdr_len: 0, parsed: None, payload: Vec::new() }
        }
        #[doc = "Returns the configured maximum capsule payload length in bytes."]
        #[inline]
        pub const fn max_capsule_len(&self) -> usize {
            self.max_capsule_len
        }
        #[doc = "Updates the maximum capsule payload length in bytes."]
        #[inline]
        pub fn set_max_capsule_len(&mut self, max_capsule_len: usize) {
            self.max_capsule_len = max_capsule_len;
        }
        #[doc = "Returns `true` if no partial capsule header or payload bytes are currently buffered."]
        #[inline]
        pub const fn is_empty(&self) -> bool {
            self.hdr_len == 0 && self.parsed.is_none()
        }
        #[doc = "Returns the number of partial capsule bytes currently buffered awaiting completion."]
        #[inline]
        pub fn buffered_len(&self) -> usize {
            self.hdr_len as usize + self.payload.len()
        }
        #[doc = "Verifies that no truncated trailing capsule bytes remain at stream end."]
        #[inline]
        pub const fn finish(&self) -> Result<(), CapsuleCodecError> {
            if self.is_empty() {
                Ok(())
            } else {
                Err(CapsuleCodecError::Incomplete)
            }
        }
        #[doc = "Verifies that no truncated trailing capsule bytes remain at stream end, mapping any error via `map_err`."]
        #[inline]
        pub fn finish_or<E>(&self, map_err: impl FnOnce(CapsuleCodecError) -> E) -> Result<(), E> {
            self.finish().map_err(map_err)
        }
        #[doc = "Feeds an incremental stream `DATA` slice, parsing each raw `(capsule_type, payload)` via `parse` and forwarding the parsed capsule to `on_capsule`."]
        #[inline]
        pub fn feed_parsed<C, E>(&mut self, chunk: &[u8], map_err: impl Fn(CapsuleCodecError) -> E, mut parse: impl FnMut(u64, &[u8]) -> Result<C, E>, mut on_capsule: impl FnMut(C) -> Result<(), E>) -> Result<usize, E> {
            self.feed(chunk, map_err, |ty, payload| {
                let parsed = parse(ty, payload)?;
                on_capsule(parsed)
            })
        }
        #[doc = "Resets all buffered partial capsule state."]
        #[inline]
        pub fn clear(&mut self) {
            (self.hdr_len, self.parsed) = (0, None);
            self.payload.clear();
        }
        #[doc = "Feeds an incremental stream `DATA` slice, invoking `on_capsule` for each complete `(capsule_type, payload)` pair."]
        pub fn feed<E>(&mut self, mut chunk: &[u8], map_err: impl Fn(CapsuleCodecError) -> E, mut on_capsule: impl FnMut(u64, &[u8]) -> Result<(), E>) -> Result<usize, E> {
            let mut count = 0usize;
            let dec2 = |b: &[u8]| -> Option<(u64, u64, usize)> {
                let (t, n1) = decode_varint(b).ok()?;
                let (l, n2) = decode_varint(&b[n1..]).ok()?;
                Some((t, l, n1 + n2))
            };
            while !chunk.is_empty() {
                if let Some((ty, plen)) = self.parsed {
                    if plen > self.max_capsule_len {
                        return Err(map_err(CapsuleCodecError::TooLarge));
                    }
                    let take = (plen - self.payload.len()).min(chunk.len());
                    self.payload.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if self.payload.len() == plen {
                        self.parsed = None;
                        let res = on_capsule(ty, &self.payload);
                        self.payload.clear();
                        res?;
                        count += 1;
                    }
                    continue;
                }
                let (ty, length) = if self.hdr_len == 0 {
                    if chunk.len() >= 2 && (chunk[0] | chunk[1]) < 0x40 {
                        let (ty, l) = (chunk[0] as u64, chunk[1] as u64);
                        chunk = &chunk[2..];
                        (ty, l)
                    } else {
                        let Some((ty, l, n)) = dec2(chunk) else {
                            self.hdr_buf[..chunk.len()].copy_from_slice(chunk);
                            self.hdr_len = chunk.len() as u8;
                            break;
                        };
                        chunk = &chunk[n..];
                        (ty, l)
                    }
                } else {
                    let (prev, take) = (self.hdr_len as usize, (16 - self.hdr_len as usize).min(chunk.len()));
                    self.hdr_buf[prev..prev + take].copy_from_slice(&chunk[..take]);
                    let avail = prev + take;
                    let Some((ty, l, n)) = dec2(&self.hdr_buf[..avail]) else {
                        self.hdr_len = avail as u8;
                        break;
                    };
                    chunk = &chunk[n - prev..];
                    self.hdr_len = 0;
                    (ty, l)
                };
                let Ok(plen) = usize::try_from(length) else {
                    return Err(map_err(CapsuleCodecError::TooLarge));
                };
                if plen > self.max_capsule_len {
                    return Err(map_err(CapsuleCodecError::TooLarge));
                }
                if chunk.len() >= plen {
                    on_capsule(ty, &chunk[..plen])?;
                    count += 1;
                    chunk = &chunk[plen..];
                } else {
                    self.payload.clear();
                    self.payload.extend_from_slice(chunk);
                    self.parsed = Some((ty, plen));
                    break;
                }
            }
            Ok(count)
        }
    }
}
