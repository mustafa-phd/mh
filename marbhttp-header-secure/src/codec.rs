#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec, vec::Vec};

#[cfg(feature = "alloc")]
use crate::{bail_if, binary_http::ValidationProvenance, Header, Span};
use crate::{binary_http::write_atomic, compact_items, huffman, ByteSink, SinkOverflow, SliceSink};

/// Shared RFC 7541 §5.1 / RFC 9204 §4.1.1 variable-length prefixed integer codec.
pub mod prefixed_int {
    use crate::{compact_items, ByteSink, SinkOverflow};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;
    compact_items! {
        /// Error returned when decoding a variable-length prefixed integer.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum PrefixedIntError {
            /// Input ended before the integer's terminating byte.
            Incomplete,
            /// Decoded integer exceeded `u64::MAX` or `prefix_bits` was outside `1..=8`.
            Overflow,
        }
        impl core::fmt::Display for PrefixedIntError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { Self::Incomplete => "incomplete prefixed integer", Self::Overflow => "prefixed integer overflow" }) } }
        impl core::error::Error for PrefixedIntError {}
        #[cold] #[inline(never)] fn decode_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), PrefixedIntError> {
            let (mut shift, mut pos) = (0u32, 1usize);
            loop {
                let &b = buf.get(pos).ok_or(PrefixedIntError::Incomplete)?;
                pos += 1;
                let chunk = (b & 0x7f) as u64;
                if shift >= 64 || (shift >= 57 && (chunk >> (64 - shift)) != 0) { return Err(PrefixedIntError::Overflow); }
                val = val.checked_add(chunk << shift).ok_or(PrefixedIntError::Overflow)?;
                if (b & 0x80) == 0 { return Ok((val, pos)); }
                shift += 7;
            }
        }
        /// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
        #[inline(always)] pub fn decode(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), PrefixedIntError> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(PrefixedIntError::Overflow); }
            let &first = buf.first().ok_or(PrefixedIntError::Incomplete)?;
            let mask = ((1u16 << prefix_bits) - 1) as u8;
            let initial = (first & mask) as u64;
            if initial < mask as u64 { Ok((initial, 1)) } else { decode_multi(buf, initial) }
        }
        #[cold] #[inline(never)] fn encode_multi_into<S: ByteSink + ?Sized>(first: u8, mut rem: u64, out: &mut S) -> Result<(), SinkOverflow> {
            let (mut tmp, mut n) = ([0u8; 11], 1usize);
            tmp[0] = first;
            while rem >= 128 { (tmp[n], rem, n) = (((rem & 0x7f) as u8) | 0x80, rem >> 7, n + 1); }
            tmp[n] = rem as u8;
            out.try_extend_from_slice(&tmp[..n + 1])
        }
        /// Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`.
        #[inline(always)] pub fn encode_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), SinkOverflow> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(SinkOverflow); }
            let mask = ((1u16 << prefix_bits) - 1) as u64;
            let hi = first_byte_prefix & !(mask as u8);
            if value < mask { return out.try_push(hi | (value as u8)); }
            encode_multi_into(hi | (mask as u8), value - mask, out)
        }
        /// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`.
        #[cfg(feature = "alloc")] #[inline(always)] pub fn encode(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { let _ = encode_into(value, prefix_bits, first_byte_prefix, out); }
        /// Returns the encoded byte length of `value` for `prefix_bits` in `1..=8`.
        #[inline(always)] pub const fn encoded_len(value: u64, prefix_bits: u8) -> usize {
            if prefix_bits == 0 || prefix_bits > 8 { return 0; }
            let mask = ((1u16 << prefix_bits) - 1) as u64;
            if value < mask { return 1; }
            let (mut rem, mut len) = (value - mask, 2usize);
            while rem >= 128 { (rem, len) = (rem >> 7, len + 1); }
            len
        }
    }
}

compact_items! {
    /// Per-header HPACK / QPACK indexing policy.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum IndexingMode {
        /// Allow static/dynamic table lookup and incremental indexing.
        #[default] Indexed,
        /// Encode as literal without updating the dynamic table.
        WithoutIndexing,
        /// Encode as literal never-indexed; intermediaries must preserve non-indexing.
        NeverIndexed,
    }
    /// Error returned by shared HPACK / QPACK prefixed-string codecs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StringCodecError {
        /// Input ended before the length prefix or string payload completed.
        Incomplete,
        /// Length prefix overflowed `u64` or `usize`.
        IntegerOverflow,
        /// Decoded string exceeded the caller-supplied maximum byte length.
        TooLarge,
        /// Huffman payload contained an invalid code, EOS symbol, or invalid padding.
        InvalidHuffman,
    }
    impl From<prefixed_int::PrefixedIntError> for StringCodecError {
        #[inline(always)] fn from(e: prefixed_int::PrefixedIntError) -> Self { match e { prefixed_int::PrefixedIntError::Incomplete => Self::Incomplete, prefixed_int::PrefixedIntError::Overflow => Self::IntegerOverflow } }
    }
    impl From<huffman::HuffmanError> for StringCodecError {
        #[inline(always)] fn from(e: huffman::HuffmanError) -> Self { match e { huffman::HuffmanError::InvalidCode => Self::InvalidHuffman, huffman::HuffmanError::OutputTooLarge => Self::TooLarge } }
    }
    impl core::fmt::Display for StringCodecError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(match *self { Self::Incomplete => "incomplete prefixed string", Self::IntegerOverflow => "prefixed string integer overflow", Self::TooLarge => "prefixed string exceeds maximum length", Self::InvalidHuffman => "invalid Huffman string encoding" })
        }
    }
    impl core::error::Error for StringCodecError {}
    #[cold] #[inline(never)] fn encode_string_prefixed_long_huff<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, out: &mut S) -> Result<bool, SinkOverflow> {
        let max_huff = input.len() - 1;
        let max_int_len = prefixed_int::encoded_len(max_huff as u64, prefix_bits);
        if max_int_len == 0 { return Err(SinkOverflow); }
        let start = out.len();
        if !out.prefers_extend() {
            if let Some(dst) = max_int_len.checked_add(max_huff).and_then(|n| out.try_claim_slice(n)) {
                if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut dst[max_int_len..]) {
                    let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
                    prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut dst[..int_len]))?;
                    if int_len < max_int_len { dst.copy_within(max_int_len..max_int_len + hlen, int_len); }
                    out.truncate(start + int_len + hlen);
                    return Ok(true);
                }
                out.truncate(start);
                return Ok(false);
            }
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
    /// Encodes `input` as an RFC 7541/9204 prefixed string (optionally Huffman-compressed when shorter) into any [`ByteSink`].
    #[inline] pub fn encode_string_prefixed<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
        macro_rules! try_huff {
            ($n:expr) => {{
                let mut buf = [0u8; $n];
                if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut buf[..input.len() - 1]) {
                    out.reserve(prefixed_int::encoded_len(hlen as u64, prefix_bits) + hlen);
                    write_atomic(out, |o| { prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, o)?; o.try_extend_from_slice(&buf[..hlen]) })?;
                    return Ok(());
                }
            }};
        }
        if use_huffman && input.len() > 1 {
            if input.len() <= 32 { try_huff!(32); }
            else if input.len() <= 128 { try_huff!(128); }
            else if encode_string_prefixed_long_huff(input, prefix_bits, h_bit_mask, first_byte_prefix, out)? { return Ok(()); }
        }
        out.reserve(prefixed_int::encoded_len(input.len() as u64, prefix_bits) + input.len());
        write_atomic(out, |o| { prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, o)?; o.try_extend_from_slice(input) })?;
        Ok(())
    }
    #[cfg(feature = "alloc")]
    #[inline(never)] fn encode_string_prefixed_vec_stack<const N: usize>(input: &[u8], prefix_h: u8, prefix_raw: u8, out: &mut Vec<u8>) {
        let mut tmp = [0u8; N];
        if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut tmp[1..input.len()]) {
            tmp[0] = prefix_h | (hlen as u8);
            let start = out.len();
            out.extend_from_slice(&tmp);
            out.truncate(start + 1 + hlen);
            return;
        }
        out.reserve(1 + input.len());
        out.push(prefix_raw | (input.len() as u8));
        out.extend_from_slice(input);
    }
    /// Encodes an RFC 7541/9204 prefixed string directly into `Vec<u8>` in a single pass.
    #[cfg(feature = "alloc")]
    #[inline] pub fn encode_string_prefixed_vec(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
        if use_huffman && input.len() > 1 && input.len() < ((1u16 << prefix_bits) - 1) as usize && input.len() <= 127 {
            let (ph, pr) = (first_byte_prefix | h_bit_mask, first_byte_prefix);
            if input.len() <= 32 { encode_string_prefixed_vec_stack::<32>(input, ph, pr, out); }
            else if input.len() <= 64 { encode_string_prefixed_vec_stack::<64>(input, ph, pr, out); }
            else { encode_string_prefixed_vec_stack::<128>(input, ph, pr, out); }
            return;
        }
        let _ = encode_string_prefixed(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, out);
    }
    #[cfg(feature = "alloc")]
    #[inline(always)] fn split_prefixed_string(buf: &[u8], prefix_bits: u8, h_bit_mask: u8) -> Result<(&[u8], usize, bool), StringCodecError> {
        let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
        let (is_huff, mask) = ((first & h_bit_mask) != 0, if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 });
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
    /// Decodes an RFC 7541/9204 prefixed string from `buf` into `out`, enforcing `max_out_len` and returning bytes consumed.
    #[cfg(feature = "alloc")]
    #[inline] pub fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, StringCodecError> {
        let (raw, end, is_huff) = split_prefixed_string(buf, prefix_bits, h_bit_mask)?;
        if is_huff { huffman::huffman_decode(raw, out, max_out_len)?; }
        else { bail_if!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge); out.extend_from_slice(raw); }
        Ok(end)
    }
    /// Fast non-cryptographic 64-bit hash over a byte slice for HPACK/QPACK lookup tables.
    #[inline(always)] pub const fn fast_hash_slice(s: &[u8]) -> u64 {
        let len = s.len();
        let w = if len >= 8 {
            let o = len - 8;
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) ^ u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]])
        } else if len >= 4 {
            let o = len - 4;
            (u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64) ^ ((u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]) as u64) << 32)
        } else if len > 0 { (s[0] as u64) | ((s[len - 1] as u64) << 8) } else { 0 };
        let h = (w ^ (len as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^ (h >> 32)
    }
    /// Fast non-cryptographic 64-bit hash over a `(name, value)` pair for HPACK/QPACK exact lookup tables.
    #[inline(always)] pub const fn fast_hash_pair(name: &[u8], value: &[u8]) -> u64 {
        let (nl, vl) = (name.len(), value.len());
        let mut h = (nl as u64) | ((vl as u64) << 16);
        if nl > 0 { h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40); }
        if vl > 0 {
            h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56);
            if vl >= 4 { h ^= u32::from_le_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64; }
        }
        let m = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        m ^ (m >> 32)
    }
    /// RFC 7541 §4.1 / RFC 9204 §3.2.1 per-entry dynamic table overhead in bytes.
    pub const DYNAMIC_ENTRY_OVERHEAD: usize = 32;
    /// Inline byte buffer capacity for [`FieldBlock`] (plus 32-byte padding = 544 bytes total).
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_BUF: usize = 512;
    /// Padding tail in [`FieldBlock`]'s inline buffer for branchless 16/32-byte padded copies.
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_PAD: usize = 32;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed valid lowercase non-underscore `tchar`.
    #[cfg(feature = "alloc")] pub const PROV_VALID_NAME: u8 = 1 << 0;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value is guaranteed control-free with no leading/trailing OWS.
    #[cfg(feature = "alloc")] pub const PROV_VALID_VALUE: u8 = 1 << 1;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header.
    #[cfg(feature = "alloc")] pub const PROV_NON_FORBIDDEN: u8 = 1 << 2;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value consists exclusively of strict RFC 3986 `pchar` bytes.
    #[cfg(feature = "alloc")] pub const PROV_VALID_PCHAR: u8 = 1 << 3;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: header had the never-indexed flag set.
    #[cfg(feature = "alloc")] pub const PROV_NEVER_INDEXED: u8 = 1 << 4;
    /// Inline header span capacity for [`FieldBlock`].
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_HDRS: usize = 24;
    #[cold] #[inline(never)] fn copy_long_cold(dst: &mut [u8], src: &[u8]) {
        let len = src.len();
        if len <= 64 { dst[..32].copy_from_slice(&src[..32]); dst[len - 32..len].copy_from_slice(&src[len - 32..len]); }
        else { dst[..len].copy_from_slice(src); }
    }
    /// Copies `src` into `dst[..src.len()]` using inline fixed-width overlapping copies for `<= 32` bytes,
    /// avoiding `memcpy@PLT` calls and caller-saved register clobbers in hot loops.
    #[inline(always)] pub(crate) fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
        let len = src.len();
        if len <= 16 {
            if len >= 8 { dst[..8].copy_from_slice(&src[..8]); dst[len - 8..len].copy_from_slice(&src[len - 8..len]); }
            else if len >= 4 { dst[..4].copy_from_slice(&src[..4]); dst[len - 4..len].copy_from_slice(&src[len - 4..len]); }
            else if len > 0 { (dst[0], dst[len >> 1], dst[len - 1]) = (src[0], src[len >> 1], src[len - 1]); }
        } else if len <= 32 { dst[..16].copy_from_slice(&src[..16]); dst[len - 16..len].copy_from_slice(&src[len - 16..len]); }
        else { copy_long_cold(dst, src); }
    }
    /// Copies `len` bytes from `src[src_off..]` into `dst[dst_off..]` using padded 32-byte chunks when both buffers have 32-byte tail padding.
    #[inline(always)] pub fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
        if len <= 32 {
            let a = *src[src_off..src_off + 32].first_chunk::<32>().unwrap();
            dst[dst_off..dst_off + 32].copy_from_slice(&a);
        } else if len <= 64 {
            let a = *src[src_off..src_off + 32].first_chunk::<32>().unwrap();
            let b = *src[src_off + len - 32..src_off + len].first_chunk::<32>().unwrap();
            dst[dst_off..dst_off + 32].copy_from_slice(&a);
            dst[dst_off + len - 32..dst_off + len].copy_from_slice(&b);
        } else {
            copy_long_cold(&mut dst[dst_off..dst_off + len], &src[src_off..src_off + len]);
        }
    }
}

#[cfg(feature = "alloc")]
compact_items! {
    const PROV_PACK: [u64; 16] = {
        let (mut t, mut f) = ([0u64; 16], 0usize);
        while f < 16 {
            t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48);
            f += 1;
        }
        t
    };
    /// Mutable references to the inline storage of a [`FieldBlock`] when unspilled.
    pub struct FieldBlockInlineParts<'a> {
        /// Inline backing byte buffer (including 32-byte tail padding).
        pub buf: &'a mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
        /// Current used byte length in `buf`.
        pub buf_len: &'a mut usize,
        /// Inline decoded [`Header`] span array.
        pub headers: &'a mut [Header; FIELD_BLOCK_INLINE_HDRS],
        /// Current used header count in `headers`.
        pub hdr_len: &'a mut usize,
        /// Packed 4x16 provenance bitmask for headers `0..16`.
        pub prov_packed: &'a mut u64,
    }
    /// Decoded header block with inline scratch storage (512B buffer + 24 headers) and heap spill.
    #[derive(Clone, Debug)]
    pub struct FieldBlock {
        inline_buf: [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
        inline_buf_len: usize,
        heap_buf: Vec<u8>,
        inline_headers: [Header; FIELD_BLOCK_INLINE_HDRS],
        inline_hdr_len: usize,
        heap_headers: Vec<Header>,
        inline_prov_packed: u64,
        static_name_mask: u64,
        static_val_mask: u64,
        non_forbidden_mask: u64,
        pchar_val_mask: u64,
        never_indexed_mask: u64,
        never_indexed_extra: Vec<u64>,
        last_clean_val: Span,
    }
    const CLEAN_SPAN_NONE: Span = Span { off: u32::MAX, len: u32::MAX };
    impl Default for FieldBlock { #[inline] fn default() -> Self { Self::new() } }
    impl FieldBlock {
        /// Creates an empty [`FieldBlock`] backed purely by inline storage (zero heap allocations).
        #[inline] pub const fn new() -> Self {
            Self {
                inline_buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], inline_buf_len: 0, heap_buf: Vec::new(),
                inline_headers: [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; FIELD_BLOCK_INLINE_HDRS],
                inline_hdr_len: 0, heap_headers: Vec::new(), inline_prov_packed: 0, static_name_mask: 0, static_val_mask: 0, non_forbidden_mask: 0, pchar_val_mask: 0, never_indexed_mask: 0,
                never_indexed_extra: Vec::new(), last_clean_val: CLEAN_SPAN_NONE,
            }
        }
        /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
        #[inline] pub fn clear(&mut self) {
            let had_hi = self.inline_hdr_len > 16 || !self.heap_headers.is_empty();
            (self.inline_buf_len, self.inline_hdr_len, self.inline_prov_packed, self.never_indexed_mask, self.last_clean_val) = (0, 0, 0, 0, CLEAN_SPAN_NONE);
            if had_hi { (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask) = (0, 0, 0, 0); }
            if !self.heap_buf.is_empty() { self.heap_buf.clear(); }
            if !self.heap_headers.is_empty() { self.heap_headers.clear(); }
            if !self.never_indexed_extra.is_empty() { self.never_indexed_extra.clear(); }
        }
        /// Returns the contiguous backing byte buffer.
        #[inline(always)] pub fn buffer(&self) -> &[u8] { if self.heap_buf.is_empty() { &self.inline_buf[..self.inline_buf_len] } else { &self.heap_buf } }
        /// Returns the decoded [`Header`] span slice.
        #[inline(always)] pub fn headers(&self) -> &[Header] { if self.heap_headers.is_empty() { &self.inline_headers[..self.inline_hdr_len] } else { &self.heap_headers } }
        /// Returns the number of decoded headers.
        #[inline(always)] pub fn len(&self) -> usize { if self.heap_headers.is_empty() { self.inline_hdr_len } else { self.heap_headers.len() } }
        /// Returns `true` if no headers are stored.
        #[inline(always)] pub fn is_empty(&self) -> bool { self.len() == 0 }
        /// Returns static-table provenance bitmasks `(static_name_mask, static_val_mask)`.
        #[inline(always)] pub const fn static_masks(&self) -> (u64, u64) {
            let p = self.inline_prov_packed;
            (self.static_name_mask | (p & 0xFFFF), self.static_val_mask | ((p >> 16) & 0xFFFF))
        }
        /// Returns full per-header validation provenance bitmasks.
        #[inline(always)] pub const fn validation_provenance(&self) -> ValidationProvenance {
            let p = self.inline_prov_packed;
            ValidationProvenance {
                valid_name: self.static_name_mask | (p & 0xFFFF),
                valid_value: self.static_val_mask | ((p >> 16) & 0xFFFF),
                non_forbidden: self.non_forbidden_mask | ((p >> 32) & 0xFFFF),
                valid_pchar: self.pchar_val_mask | (p >> 48),
            }
        }
        /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
        #[inline] pub fn is_never_indexed(&self, index: usize) -> bool {
            if index >= self.len() { false } else if index < 64 { (self.never_indexed_mask & (1u64 << index)) != 0 }
            else { self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0) }
        }
        /// Returns `(name, value)` byte slices for header `index`.
        #[inline] pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> { let h = self.headers().get(index)?; let buf = self.buffer(); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
            let buf = self.buffer();
            self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
        }
        #[cold] #[inline(never)] fn spill_buf(&mut self, extra: usize) { self.heap_buf.reserve(self.inline_buf_len + extra); self.heap_buf.extend_from_slice(&self.inline_buf[..self.inline_buf_len]); }
        #[cold] #[inline(never)] fn spill_headers(&mut self) { self.heap_headers.reserve(FIELD_BLOCK_INLINE_HDRS * 2); self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]); }
        #[cold] #[inline(never)] fn mark_never_indexed_extra(&mut self, idx: usize) {
            let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
            if self.never_indexed_extra.len() <= word { self.never_indexed_extra.resize(word + 1, 0); }
            self.never_indexed_extra[word] |= 1u64 << bit;
        }
        #[cold] #[inline(never)] fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
            if self.heap_buf.is_empty() { self.spill_buf(bytes.len()); }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(bytes);
            Span { off: start as u32, len: bytes.len() as u32 }
        }
        /// Appends raw bytes to the backing buffer, spilling to heap only if inline capacity is exceeded.
        #[inline(always)] pub fn append_bytes(&mut self, bytes: &[u8]) -> Span {
            let len = bytes.len();
            if self.heap_buf.is_empty() {
                let start = self.inline_buf_len;
                if start + len <= FIELD_BLOCK_INLINE_BUF {
                    if len <= 32 { copy_short_inline(&mut self.inline_buf[start..start + len], bytes); } else { self.inline_buf[start..start + len].copy_from_slice(bytes); }
                    self.inline_buf_len = start + len;
                    return Span { off: start as u32, len: len as u32 };
                }
            }
            self.append_bytes_heap(bytes)
        }
        /// Appends `len` bytes from a 32-byte tail-padded buffer using branchless [`copy_short_padded`].
        #[inline(always)] pub fn append_bytes_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize) -> Span {
            if self.heap_buf.is_empty() {
                let start = self.inline_buf_len;
                if start + len <= FIELD_BLOCK_INLINE_BUF {
                    copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                    self.inline_buf_len = start + len;
                    return Span { off: start as u32, len: len as u32 };
                }
            }
            self.append_bytes_heap(&src_padded[src_off..src_off + len])
        }
        #[cold] #[inline(never)] fn set_prov_masks_hi(&mut self, i: usize, flags: u8) {
            (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask, self.never_indexed_mask) = (
                self.static_name_mask | (u64::from((flags & 1) != 0) << i), self.static_val_mask | (u64::from((flags & 2) != 0) << i),
                self.non_forbidden_mask | (u64::from((flags & 4) != 0) << i), self.pchar_val_mask | (u64::from((flags & 8) != 0) << i),
                self.never_indexed_mask | (u64::from((flags & 16) != 0) << i),
            );
        }
        #[inline(always)] fn set_prov_flags(&mut self, i: usize, flags: u8) {
            if i < 16 {
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                self.never_indexed_mask |= (((flags as u64) & 16) >> 4) << i;
            } else {
                self.set_prov_masks_hi(i, flags);
            }
        }
        #[inline(always)] fn commit_inline_pair(&mut self, start: usize, len: usize, name_len: usize, i: usize, flags: u8) {
            (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
            self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: (len - name_len) as u32 } };
            self.set_prov_flags(i, flags);
        }
        #[cold] #[inline(never)] fn push_span_header_slow(&mut self, hdr: Header, flags: u8) {
            let idx = if self.heap_headers.is_empty() { let i = self.inline_hdr_len; self.spill_headers(); self.heap_headers.push(hdr); i } else { let i = self.heap_headers.len(); self.heap_headers.push(hdr); i };
            if idx < 64 { self.set_prov_flags(idx, flags); }
            else if (flags & 16) != 0 { self.mark_never_indexed_extra(idx); }
        }
        /// Appends a pre-built [`Header`] span and updates provenance/never-indexed bitmasks from packed `PROV_*` `flags`.
        #[inline(always)] pub fn push_span_header_flags(&mut self, hdr: Header, flags: u8) {
            let i = self.inline_hdr_len;
            if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                (self.inline_headers[i], self.inline_hdr_len) = (hdr, i + 1);
                self.set_prov_flags(i, flags);
                return;
            }
            self.push_span_header_slow(hdr, flags);
        }
        /// Appends a pre-built [`Header`] span and updates full provenance and never-indexed bitmasks.
        #[inline(always)] pub fn push_span_header_provenance(&mut self, hdr: Header, static_name: bool, static_val: bool, non_forbidden: bool, valid_pchar: bool, never_indexed: bool) {
            let flags = u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(non_forbidden) << 2) | (u8::from(valid_pchar) << 3) | (u8::from(never_indexed) << 4);
            self.push_span_header_flags(hdr, flags);
        }
        /// Appends a pre-built [`Header`] span and updates static/never-indexed provenance masks.
        #[inline(always)] pub fn push_span_header(&mut self, hdr: Header, static_name: bool, static_val: bool, never_indexed: bool) {
            let clean_val = static_val || { let c = hdr.value == self.last_clean_val; self.last_clean_val = CLEAN_SPAN_NONE; c };
            self.push_span_header_provenance(hdr, static_name, clean_val, false, false, never_indexed);
        }
        /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
        #[inline(always)] pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
            let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
            self.push_span_header(Header { name: ns, value: vs }, static_name, static_val, never_indexed);
        }
        /// Appends a `(name, value)` pair with default (non-static, indexable) flags.
        #[inline] pub fn push(&mut self, name: &[u8], value: &[u8]) { self.push_with_flags(name, value, false, false, false); }
        #[cold] #[inline(never)] fn push_packed_pair_slow(&mut self, pair: &[u8], name_len: usize, flags: u8) {
            let (val_len, start) = (pair.len() - name_len, self.append_bytes(pair).off);
            self.push_span_header_flags(Header { name: Span { off: start, len: name_len as u32 }, value: Span { off: start + name_len as u32, len: val_len as u32 } }, flags);
        }
        /// Returns mutable references to inline storage when neither buffer nor header list has spilled to heap.
        #[inline(always)] pub fn inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 {
                Some(FieldBlockInlineParts {
                    buf: &mut self.inline_buf,
                    buf_len: &mut self.inline_buf_len,
                    headers: &mut self.inline_headers,
                    hdr_len: &mut self.inline_hdr_len,
                    prov_packed: &mut self.inline_prov_packed,
                })
            } else {
                None
            }
        }
        /// Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer for an indexed header (never `never_indexed`).
        #[inline(always)] pub fn push_packed_pair_indexed(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let (i, start) = (self.inline_hdr_len, self.inline_buf_len);
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 && start + len <= FIELD_BLOCK_INLINE_BUF && i < 16 {
                copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
                self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: (len - name_len) as u32 } };
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                return;
            }
            self.push_packed_pair_padded(src_padded, src_off, len, name_len, flags);
        }
        /// Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer using branchless [`copy_short_padded`].
        #[inline(always)] pub fn push_packed_pair_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let (i, start) = (self.inline_hdr_len, self.inline_buf_len);
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 && start + len <= FIELD_BLOCK_INLINE_BUF && i < FIELD_BLOCK_INLINE_HDRS {
                copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                self.commit_inline_pair(start, len, name_len, i, flags);
                return;
            }
            self.push_packed_pair_slow(&src_padded[src_off..src_off + len], name_len, flags);
        }
        /// Appends a contiguous `pair` (`name || value`) split at `name_len` with provenance flags.
        #[inline(always)] pub fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool, never_indexed: bool) {
            let (len, i, start) = (pair.len(), self.inline_hdr_len, self.inline_buf_len);
            let flags = u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(never_indexed) << 4);
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 && start + len <= FIELD_BLOCK_INLINE_BUF && i < FIELD_BLOCK_INLINE_HDRS {
                copy_short_inline(&mut self.inline_buf[start..start + len], pair);
                self.commit_inline_pair(start, len, name_len, i, flags);
                return;
            }
            self.push_packed_pair_slow(pair, name_len, flags);
        }
        /// Appends `(name, val_prefix || value)` directly into the backing buffer.
        #[inline] pub fn push_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            let vs = if val_prefix.is_empty() { self.append_bytes(value) } else { let (p, v) = (self.append_bytes(val_prefix), self.append_bytes(value)); Span { off: p.off, len: p.len + v.len } };
            let hdr = Header { name: ns, value: vs };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        /// Appends `(name.to_ascii_lowercase(), value)` directly into the backing buffer.
        #[inline] pub fn push_lower_name(&mut self, name: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            if self.heap_buf.is_empty() { self.inline_buf[ns.as_range()].make_ascii_lowercase(); } else { self.heap_buf[ns.as_range()].make_ascii_lowercase(); }
            let hdr = Header { name: ns, value: self.append_bytes(value) };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        #[inline(always)] fn decode_huffman_inline(&mut self, raw: &[u8], max_add: usize, bound: usize) -> Result<Option<(Span, u8)>, StringCodecError> {
            let start = self.inline_buf_len;
            if self.heap_buf.is_empty() && start.saturating_add(bound) <= FIELD_BLOCK_INLINE_BUF {
                let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
                let res = huffman::huffman_decode_fast_u64(raw, &mut self.inline_buf[start..]);
                if res != u64::MAX {
                    let n = (res >> 8) as usize;
                    if n <= cap {
                        self.inline_buf_len = start + n;
                        return Ok(Some((Span { off: start as u32, len: n as u32 }, res as u8)));
                    }
                }
                let (n, flags) = huffman::huffman_decode_slice_fallback(raw, &mut self.inline_buf[start..start + cap])?;
                self.inline_buf_len = start + n;
                return Ok(Some((Span { off: start as u32, len: n as u32 }, flags)));
            }
            Ok(None)
        }
        #[cold] #[inline(never)] fn decode_huffman_slow(&mut self, raw: &[u8], max_add: usize) -> Result<(Span, u8), StringCodecError> {
            let max_possible = raw.len().saturating_mul(8) / 5;
            if let Some(res) = self.decode_huffman_inline(raw, max_add, max_possible.min(max_add))? { return Ok(res); }
            if self.heap_buf.is_empty() { self.spill_buf(max_possible.min(max_add)); }
            let start = self.heap_buf.len();
            huffman::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
            Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, 0))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed, huffman_flags)`.
        #[inline(always)] pub fn decode_string_with_flags<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), StringCodecError> {
            let (raw, end, is_huff) = split_prefixed_string(buf, PREFIX_BITS, H_BIT_MASK)?;
            if !is_huff { bail_if!(raw.len() > max_add, StringCodecError::TooLarge); return Ok((self.append_bytes(raw), end, 0)); }
            let start = self.inline_buf_len;
            if self.heap_buf.is_empty() && raw.len() <= ((FIELD_BLOCK_INLINE_BUF - start) >> 1) {
                let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
                let res = huffman::huffman_decode_fast_u64(raw, &mut self.inline_buf[start..]);
                if res != u64::MAX {
                    let n = (res >> 8) as usize;
                    if n <= cap {
                        self.inline_buf_len = start + n;
                        return Ok((Span { off: start as u32, len: n as u32 }, end, res as u8));
                    }
                }
                let (n, flags) = huffman::huffman_decode_slice_fallback(raw, &mut self.inline_buf[start..start + cap])?;
                self.inline_buf_len = start + n;
                return Ok((Span { off: start as u32, len: n as u32 }, end, flags));
            }
            let (span, flags) = self.decode_huffman_slow(raw, max_add)?;
            Ok((span, end, flags))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed)`.
        #[inline(always)] pub fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), StringCodecError> {
            let (sp, end, flags) = self.decode_string_with_flags::<PREFIX_BITS, H_BIT_MASK>(buf, max_add)?;
            if (flags & huffman::HUFF_FLAG_CLEAN_VALUE) != 0 { self.last_clean_val = sp; }
            Ok((sp, end))
        }
    }
    /// Entry metadata stored inside [`DynamicArena`]'s power-of-2 ring buffer.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ArenaEntry<M: Copy + Default> {
        /// Byte offset into the flat arena buffer.
        pub off: u32,
        /// Name length in bytes.
        pub name_len: u32,
        /// Value length in bytes.
        pub val_len: u32,
        /// Protocol-specific metadata (e.g., HPACK `static_idx: u8` or QPACK `ref_count: u32`).
        pub meta: M,
    }
    impl<M: Copy + Default> ArenaEntry<M> {
        /// Returns the RFC 7541/9204 entry size (`name_len + val_len + 32`).
        #[inline(always)] pub const fn size(self) -> usize { (self.name_len as usize) + (self.val_len as usize) + DYNAMIC_ENTRY_OVERHEAD }
    }
    /// Shared flat-arena FIFO ring buffer for HPACK and QPACK dynamic tables with 32-byte readable tail padding.
    #[derive(Clone, Debug)]
    pub struct DynamicArena<M: Copy + Default = u32> { buf: Vec<u8>, data_len: usize, entries: Vec<ArenaEntry<M>>, head: usize, count: usize, size: usize, capacity: usize, inserted: u64, dropped: u64 }
    impl<M: Copy + Default> DynamicArena<M> {
        /// Creates an empty [`DynamicArena`] with `capacity` bytes.
        #[inline] pub const fn new(capacity: usize) -> Self { Self { buf: Vec::new(), data_len: 0, entries: Vec::new(), head: 0, count: 0, size: 0, capacity, inserted: 0, dropped: 0 } }
        /// Returns the current byte size of resident entries (including 32-byte RFC overhead each).
        #[inline(always)] pub const fn size(&self) -> usize { self.size }
        /// Returns the active capacity in bytes.
        #[inline(always)] pub const fn capacity(&self) -> usize { self.capacity }
        /// Returns the number of resident entries.
        #[inline(always)] pub const fn len(&self) -> usize { self.count }
        /// Returns `true` if no entries are resident.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.count == 0 }
        /// Returns the total number of entries ever inserted.
        #[inline(always)] pub const fn insert_count(&self) -> u64 { self.inserted }
        /// Returns the total number of entries evicted.
        #[inline(always)] pub const fn dropped_count(&self) -> u64 { self.dropped }
        /// Returns the active backing byte arena (excluding readable tail padding).
        #[inline(always)] pub fn buffer(&self) -> &[u8] { &self.buf[..self.data_len] }
        /// Returns the full backing byte arena including 32 bytes of readable tail padding.
        #[inline(always)] pub fn padded_buffer(&self) -> &[u8] { if self.data_len == 0 { &[0u8; FIELD_BLOCK_INLINE_PAD] } else { &self.buf[..self.data_len + FIELD_BLOCK_INLINE_PAD] } }
        /// Returns raw ring-buffer parts `(entries, padded_buffer, head, count)` for hoisted tight-loop lookups.
        #[inline(always)] pub fn ring_parts(&self) -> (&[ArenaEntry<M>], &[u8], usize, usize) {
            (&self.entries, self.padded_buffer(), self.head, self.count)
        }
        /// Updates `capacity` and evicts oldest entries until `size <= new_capacity`.
        #[inline] pub fn set_capacity(&mut self, new_capacity: usize) { self.capacity = new_capacity; self.evict_to(new_capacity); }
        /// Clears all resident entries while keeping `capacity` and monotonic `inserted` count.
        #[inline] pub fn clear(&mut self) { self.dropped += self.count as u64; (self.count, self.head, self.size, self.data_len) = (0, 0, 0, 0); }
        /// Looks up metadata by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline(always)] pub fn get_newest_meta(&self, newest_idx: usize) -> Option<ArenaEntry<M>> { if newest_idx >= self.count { return None; } Some(self.entries[self.head.wrapping_add(self.count - 1 - newest_idx) & (self.entries.len() - 1)]) }
        /// Looks up `(name, value)` by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline] pub fn get_newest(&self, newest_idx: usize) -> Option<(&[u8], &[u8])> { let e = self.get_newest_meta(newest_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); let kv = self.buffer().get(s..s + nl + e.val_len as usize)?; Some((&kv[..nl], &kv[nl..])) }
        /// Looks up contiguous `(name_and_value, name_len, meta)` by newest-first index.
        #[inline(always)] pub fn get_newest_packed(&self, newest_idx: usize) -> Option<(&[u8], usize, M)> { let e = self.get_newest_meta(newest_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); Some((&self.buf[s..s + nl + e.val_len as usize], nl, e.meta)) }
        /// Looks up metadata by oldest-first relative index (`0` = oldest resident entry).
        #[inline(always)] pub fn get_oldest_meta(&self, oldest_idx: usize) -> Option<ArenaEntry<M>> { if oldest_idx >= self.count { return None; } Some(self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)]) }
        /// Looks up metadata by monotonic absolute index (`dropped_count <= abs_idx < insert_count`, QPACK style).
        #[inline(always)] pub fn get_absolute_meta(&self, abs_idx: u64) -> Option<ArenaEntry<M>> { self.get_oldest_meta(usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?) }
        /// Looks up mutable metadata by monotonic absolute index (e.g. for QPACK `ref_count`).
        #[inline(always)] pub fn meta_mut_absolute(&mut self, abs_idx: u64) -> Option<&mut M> { let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?; if rel >= self.count { return None; } let slot = self.head.wrapping_add(rel) & (self.entries.len() - 1); Some(&mut self.entries[slot].meta) }
        /// Looks up `(name, value)` by monotonic absolute index.
        #[inline] pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { let e = self.get_absolute_meta(abs_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); let kv = self.buffer().get(s..s + nl + e.val_len as usize)?; Some((&kv[..nl], &kv[nl..])) }
        /// Looks up contiguous `(name_and_value, name_len, val_len)` by monotonic absolute index.
        #[inline(always)] pub fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> { let e = self.get_absolute_meta(abs_idx)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((&self.buf[s..s + nl + vl], nl, vl)) }
        /// Iterates resident [`ArenaEntry`] items from oldest to newest.
        #[inline] pub fn iter_oldest_to_newest(&self) -> impl Iterator<Item = ArenaEntry<M>> + '_ { let mask = self.entries.len().wrapping_sub(1); (0..self.count).map(move |i| self.entries[self.head.wrapping_add(i) & mask]) }
        #[cold] #[inline(never)] fn grow_entries(&mut self) {
            let mut next = vec![ArenaEntry::<M>::default(); (self.entries.len() * 2).max(16)];
            if self.count > 0 {
                let tail = self.entries.len() - self.head;
                if tail >= self.count { next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]); }
                else { next[..tail].copy_from_slice(&self.entries[self.head..]); next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]); }
            }
            (self.entries, self.head) = (next, 0);
        }
        #[cold] #[inline(never)] fn ensure_buf_len(&mut self, needed: usize) {
            let target = if self.buf.is_empty() { needed.max(self.capacity.min(512) + FIELD_BLOCK_INLINE_PAD) } else { needed.max(self.buf.len().saturating_mul(2)) };
            self.buf.resize(target, 0);
        }
        #[cold] #[inline(never)] fn compact(&mut self, dead: usize) {
            self.buf.copy_within(dead..self.data_len, 0);
            self.data_len -= dead;
            let mask = self.entries.len() - 1;
            for i in 0..self.count { self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32; }
        }
        fn evict_entries_to(&mut self, limit: usize) {
            let mask = self.entries.len().wrapping_sub(1);
            while self.size > limit && self.count > 0 {
                let old = self.entries[self.head];
                (self.head, self.count, self.size, self.dropped) = (self.head.wrapping_add(1) & mask, self.count - 1, self.size - old.size(), self.dropped + 1);
            }
        }
        /// Evicts oldest entries until `self.size <= limit`, resetting the arena write cursor if empty.
        pub fn evict_to(&mut self, limit: usize) { self.evict_entries_to(limit); if self.count == 0 { self.data_len = 0; self.head = 0; } }
        #[inline] fn push_entry(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize, meta: M) -> u64 {
            if self.count == self.entries.len() { self.grow_entries(); }
            let slot = self.head.wrapping_add(self.count) & (self.entries.len() - 1);
            self.entries[slot] = ArenaEntry { off, name_len: name_len as u32, val_len: val_len as u32, meta };
            let abs = self.inserted;
            (self.count, self.size, self.inserted) = (self.count + 1, self.size + entry_size, abs + 1);
            abs
        }
        /// Inserts `(name, value)` with `meta`, evicting oldest entries as needed.
        #[inline] pub fn insert(&mut self, name: &[u8], value: &[u8], meta: M, clear_on_oversize: bool) -> Option<u64> {
            let entry_size = name.len().saturating_add(value.len()).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity { if clear_on_oversize { self.clear(); } return None; }
            if self.size + entry_size > self.capacity { self.evict_to(self.capacity - entry_size); }
            if self.count > 0 { let dead = self.entries[self.head].off as usize; if dead >= self.capacity && dead > 0 { self.compact(dead); } }
            let off = self.data_len;
            let add = name.len() + value.len();
            if u32::try_from(off).is_err() || u32::try_from(name.len()).is_err() || u32::try_from(value.len()).is_err() { return None; }
            let needed = off + add + FIELD_BLOCK_INLINE_PAD;
            if needed > self.buf.len() { self.ensure_buf_len(needed); }
            copy_short_inline(&mut self.buf[off..off + name.len()], name);
            copy_short_inline(&mut self.buf[off + name.len()..off + add], value);
            self.data_len = off + add;
            Some(self.push_entry(off as u32, name.len(), value.len(), entry_size, meta))
        }
        /// Inserts a new entry copying name (and optionally value) from an existing resident entry at encoder-relative index `rel_idx`.
        pub fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>, meta: M) -> Option<u64> {
            let src = self.get_absolute_meta(self.inserted.checked_sub(rel_idx.checked_add(1)?)?)?;
            let (name_len, val_len) = (src.name_len as usize, override_val.map_or(src.val_len as usize, <[u8]>::len));
            let entry_size = name_len.saturating_add(val_len).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() { return None; }
            let (src_start, dst_off) = (src.off as usize, self.data_len);
            let add = name_len + val_len;
            let needed = dst_off + add + FIELD_BLOCK_INLINE_PAD;
            if needed > self.buf.len() { self.ensure_buf_len(needed); }
            self.buf.copy_within(src_start..src_start + name_len, dst_off);
            match override_val {
                Some(v) => copy_short_inline(&mut self.buf[dst_off + name_len..dst_off + add], v),
                None => self.buf.copy_within(src_start + name_len..src_start + add, dst_off + name_len),
            }
            self.data_len = dst_off + add;
            self.evict_entries_to(self.capacity - entry_size);
            let new_off = if self.count == 0 {
                self.buf.copy_within(dst_off..self.data_len, 0);
                (self.data_len, self.head) = (add, 0);
                0
            } else {
                let dead = self.entries[self.head].off as usize;
                if dead >= self.capacity && dead > 0 { self.compact(dead); dst_off - dead } else { dst_off }
            };
            Some(self.push_entry(u32::try_from(new_off).ok()?, name_len, val_len, entry_size, meta))
        }
    }
    /// Shared 2-way set-associative O(1) hash index for HPACK and QPACK dynamic tables.
    #[derive(Clone, Debug)]
    pub struct TwoWayIndex { buckets: Vec<[u64; 2]>, bucket_count: usize }
    impl TwoWayIndex {
        /// Creates an empty, lazily allocated [`TwoWayIndex`] with `bucket_count` (must be a power of 2).
        #[inline] pub const fn new(bucket_count: usize) -> Self { Self { buckets: Vec::new(), bucket_count } }
        /// Returns `true` if no entries have been indexed yet.
        #[inline(always)] pub fn is_empty(&self) -> bool { self.buckets.is_empty() }
        /// Clears all indexed tags while retaining allocation.
        #[inline] pub fn clear(&mut self) { self.buckets.fill([0, 0]); }
        /// Inserts `tag` (non-zero, e.g. `abs_idx + 1`) into the 2-way bucket selected by `hash`.
        #[inline(always)] pub fn insert(&mut self, hash: usize, tag: u64) { if self.buckets.is_empty() { self.buckets.resize(self.bucket_count, [0, 0]); } let b = hash & (self.bucket_count - 1); self.buckets[b] = [tag, self.buckets[b][0]]; }
        /// Returns the 2 candidate tags `[newest, older]` for `hash` (or `[0, 0]` if empty).
        #[inline(always)] pub fn get(&self, hash: usize) -> [u64; 2] { if self.buckets.is_empty() { [0, 0] } else { self.buckets[hash & (self.bucket_count - 1)] } }
    }
    const INTMAP_EMPTY: u64 = u64::MAX;
    static INTMAP_SEED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[inline(always)] const fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    #[cold] #[inline(never)] fn next_intmap_seed() -> u64 {
        use core::sync::atomic::Ordering;
        let prev = INTMAP_SEED.load(Ordering::Relaxed);
        if prev == 0 {
            let entropy = 0x243f_6a88_85a3_08d3u64 ^ ((&prev as *const u64 as usize) as u64);
            #[cfg(feature = "std")]
            let entropy = {
                use core::hash::{BuildHasher, Hasher};
                let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                h.write_u64(entropy);
                entropy ^ h.finish()
            };
            let _ = INTMAP_SEED.compare_exchange(0, splitmix64(entropy) | 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        let cur = INTMAP_SEED.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        splitmix64(cur) | 1
    }
    /// Lazily allocated O(1) open-addressed integer map keyed by `u64` (per-instance keyed hashing, cache-line-compact key array, backward-shift deletion, zero tombstones).
    #[derive(Clone, Debug)]
    pub struct IntMap<V> { keys: Vec<u64>, vals: Vec<Option<V>>, max_val: Option<Box<V>>, len: usize, seed: u64 }
    impl<V> Default for IntMap<V> { #[inline] fn default() -> Self { Self::new() } }
    impl<V> IntMap<V> {
        /// Creates an empty, lazily allocated [`IntMap`] (zero heap allocation until first insert; keyed per instance on first allocation).
        #[inline(always)] pub const fn new() -> Self { Self { keys: Vec::new(), vals: Vec::new(), max_val: None, len: 0, seed: 0 } }
        /// Creates an empty, lazily allocated [`IntMap`] with an explicit deterministic `seed`.
        #[inline(always)] pub const fn with_seed(seed: u64) -> Self { Self { keys: Vec::new(), vals: Vec::new(), max_val: None, len: 0, seed: splitmix64(seed) | 1 } }
        /// Returns the number of entries stored in this map.
        #[inline(always)] pub const fn len(&self) -> usize { self.len }
        /// Returns `true` if this map contains no entries.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.len == 0 }
        /// Returns the allocated hash-table slot capacity.
        #[inline(always)] pub fn capacity(&self) -> usize { self.keys.len() }
        /// Clears all entries while retaining backing slot capacity.
        #[inline] pub fn clear(&mut self) {
            if self.len > 0 {
                for (k, v) in self.keys.iter_mut().zip(&mut self.vals) {
                    if *k != INTMAP_EMPTY { (*k, *v) = (INTMAP_EMPTY, None); }
                }
                self.max_val = None;
                self.len = 0;
            }
        }
        #[inline(always)] const fn bucket(key: u64, seed: u64, mask: usize) -> usize {
            let r = ((key ^ seed) as u128).wrapping_mul(seed as u128);
            (((r as u64) ^ ((r >> 64) as u64)) as usize) & mask
        }
        #[cold] #[inline(never)] fn get_max(&self) -> Option<&V> { self.max_val.as_deref() }
        #[cold] #[inline(never)] fn get_mut_max(&mut self) -> Option<&mut V> { self.max_val.as_deref_mut() }
        #[cold] #[inline(never)] fn insert_max(&mut self, value: V) -> Option<V> {
            match &mut self.max_val { Some(b) => Some(core::mem::replace(b, value)), None => { self.max_val = Some(Box::new(value)); self.len += 1; None } }
        }
        #[cold] #[inline(never)] fn remove_max(&mut self) -> Option<V> {
            let prev = self.max_val.take().map(|b| *b);
            if prev.is_some() { self.len -= 1; }
            prev
        }
        #[inline(always)] fn find_slot(&self, key: u64) -> Option<usize> {
            let keys = self.keys.as_slice();
            if keys.is_empty() { return None; }
            let mask = keys.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            loop {
                let k = keys[i];
                if k == key { return Some(i); }
                if k == INTMAP_EMPTY { return None; }
                i = (i + 1) & mask;
            }
        }
        /// Returns a shared reference to the value for `key`, if present.
        #[inline(always)] pub fn get(&self, key: u64) -> Option<&V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_max(); }
            self.find_slot(key).and_then(|i| self.vals.get(i)?.as_ref())
        }
        /// Returns `true` if `key` is present in this map.
        #[inline(always)] pub fn contains_key(&self, key: u64) -> bool {
            if self.len == 0 { return false; }
            if key == INTMAP_EMPTY { return self.max_val.is_some(); }
            self.find_slot(key).is_some()
        }
        /// Returns a mutable reference to the value for `key`, if present.
        #[inline(always)] pub fn get_mut(&mut self, key: u64) -> Option<&mut V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_mut_max(); }
            let i = self.find_slot(key)?;
            self.vals.get_mut(i)?.as_mut()
        }
        #[cold] #[inline(never)] fn grow(&mut self) {
            if self.seed == 0 { self.seed = next_intmap_seed(); }
            let new_cap = (self.keys.len() * 2).max(16);
            let mut next_keys = vec![INTMAP_EMPTY; new_cap];
            let mut next_vals: Vec<Option<V>> = Vec::with_capacity(new_cap);
            next_vals.resize_with(new_cap, || None);
            let (mask, seed) = (new_cap - 1, self.seed);
            for (k, v) in self.keys.drain(..).zip(self.vals.drain(..)) {
                if k != INTMAP_EMPTY {
                    let mut i = Self::bucket(k, seed, mask);
                    while next_keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
                    (next_keys[i], next_vals[i]) = (k, v);
                }
            }
            (self.keys, self.vals) = (next_keys, next_vals);
        }
        #[inline(always)] fn find_or_prepare_slot(&mut self, key: u64) -> (usize, bool) {
            if !self.keys.is_empty() {
                let mask = self.keys.len() - 1;
                let mut i = Self::bucket(key, self.seed, mask);
                loop {
                    let k = self.keys[i];
                    if k == key { return (i, true); }
                    if k == INTMAP_EMPTY {
                        if (self.len + 1) * 4 <= self.keys.len() * 3 { return (i, false); }
                        break;
                    }
                    i = (i + 1) & mask;
                }
            }
            self.grow();
            let mask = self.keys.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            while self.keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
            (i, false)
        }
        /// Inserts `(key, value)`, returning the previous value if `key` was already present.
        #[inline] pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
            if key == INTMAP_EMPTY { return self.insert_max(value); }
            let (i, existed) = self.find_or_prepare_slot(key);
            if existed { return self.vals[i].replace(value); }
            (self.keys[i], self.vals[i], self.len) = (key, Some(value), self.len + 1);
            None
        }
        /// Returns a mutable reference to the entry for `key`, inserting `f()` if absent.
        #[inline] pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: u64, f: F) -> &mut V {
            if key == INTMAP_EMPTY {
                if self.max_val.is_none() { self.max_val = Some(Box::new(f())); self.len += 1; }
                return self.max_val.as_deref_mut().unwrap();
            }
            let (i, existed) = self.find_or_prepare_slot(key);
            if !existed { (self.keys[i], self.vals[i], self.len) = (key, Some(f()), self.len + 1); }
            self.vals[i].as_mut().unwrap()
        }
        /// Removes `key` using backward-shift deletion (zero tombstones), returning its value if present.
        #[inline] pub fn remove(&mut self, key: u64) -> Option<V> {
            if key == INTMAP_EMPTY { return self.remove_max(); }
            let i = self.find_slot(key)?;
            let (removed, mask, seed) = (self.vals[i].take(), self.keys.len() - 1, self.seed);
            (self.keys[i], self.len) = (INTMAP_EMPTY, self.len - 1);
            let (mut hole, mut cur) = (i, (i + 1) & mask);
            while self.keys[cur] != INTMAP_EMPTY {
                let k = self.keys[cur];
                let home = Self::bucket(k, seed, mask);
                if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
                    (self.keys[hole], self.vals[hole], self.keys[cur]) = (k, self.vals[cur].take(), INTMAP_EMPTY);
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            removed
        }
        /// Visits every `(key, &mut value)` entry in arbitrary order.
        #[inline] pub fn for_each_mut(&mut self, mut f: impl FnMut(u64, &mut V)) {
            let _ = self.try_for_each_mut::<core::convert::Infallible>(|k, v| { f(k, v); Ok(()) });
        }
        /// Fallibly visits every `(key, &mut value)` entry in arbitrary order.
        #[inline] pub fn try_for_each_mut<E>(&mut self, mut f: impl FnMut(u64, &mut V) -> Result<(), E>) -> Result<(), E> {
            if let Some(v) = self.max_val.as_deref_mut() { f(INTMAP_EMPTY, v)?; }
            for (&k, v) in self.keys.iter().zip(&mut self.vals) {
                if k != INTMAP_EMPTY { if let Some(val) = v.as_mut() { f(k, val)?; } }
            }
            Ok(())
        }
    }
    /// Lazily allocated O(1) open-addressed integer set keyed by `u64`.
    #[derive(Clone, Debug, Default)]
    pub struct IntSet { inner: IntMap<()> }
    impl IntSet {
        /// Creates an empty [`IntSet`].
        #[inline(always)] pub const fn new() -> Self { Self { inner: IntMap::new() } }
        /// Creates an empty [`IntSet`] with an explicit deterministic `seed`.
        #[inline(always)] pub const fn with_seed(seed: u64) -> Self { Self { inner: IntMap::with_seed(seed) } }
        /// Returns the number of keys in this set.
        #[inline(always)] pub const fn len(&self) -> usize { self.inner.len() }
        /// Returns `true` if this set is empty.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.inner.is_empty() }
        /// Returns `true` if `key` is in this set.
        #[inline(always)] pub fn contains(&self, key: u64) -> bool { self.inner.contains_key(key) }
        /// Inserts `key`, returning `true` if it was newly added.
        #[inline] pub fn insert(&mut self, key: u64) -> bool { self.inner.insert(key, ()).is_none() }
        /// Removes `key`, returning `true` if it was present.
        #[inline] pub fn remove(&mut self, key: u64) -> bool { self.inner.remove(key).is_some() }
    }
}
