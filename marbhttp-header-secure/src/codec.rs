pub use crate::_swar::next_intmap_seed;
#[cfg(feature = "alloc")]
pub use crate::arena::*;
use crate::{bail_if, compact_items, doc_enum, huffman, impl_error_display, pub_consts, sink::write_atomic, ByteSink, SinkOverflow, SliceSink};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Shared RFC 7541 §5.1 / RFC 9204 §4.1.1 variable-length prefixed integer codec.
pub mod prefixed_int {
    use crate::{compact_items, doc_enum, impl_error_display, ByteSink, SinkOverflow};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;
    compact_items! {
        doc_enum! { /// Error returned when decoding a variable-length prefixed integer.
            #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum PrefixedIntError {
                Incomplete => "Input ended before the integer's terminating byte."; Overflow => "Decoded integer exceeded `u64::MAX` or `prefix_bits` was outside `1..=8`.";
            } }
        impl_error_display!(PrefixedIntError { Incomplete => "incomplete prefixed integer", Overflow => "prefixed integer overflow" });
        #[cold] #[inline(never)] fn decode_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), PrefixedIntError> {
            let (mut shift, mut pos) = (0u32, 1usize); loop {
                let &b = buf.get(pos).ok_or(PrefixedIntError::Incomplete)?; pos += 1; let chunk = (b & 0x7f) as u64;
                if shift >= 64 || (shift >= 57 && (chunk >> (64 - shift)) != 0) { return Err(PrefixedIntError::Overflow); }
                val = val.checked_add(chunk << shift).ok_or(PrefixedIntError::Overflow)?; if (b & 0x80) == 0 { return Ok((val, pos)); } shift += 7; } }
        #[doc = "Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`."] #[inline(always)] pub fn decode(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), PrefixedIntError> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(PrefixedIntError::Overflow); }
            let (&first, mask) = (buf.first().ok_or(PrefixedIntError::Incomplete)?, ((1u16 << prefix_bits) - 1) as u8); let initial = (first & mask) as u64;
            if initial < mask as u64 { Ok((initial, 1)) } else { decode_multi(buf, initial) } }
        #[cold] #[inline(never)] fn encode_multi_into<S: ByteSink + ?Sized>(first: u8, mut rem: u64, out: &mut S) -> Result<(), SinkOverflow> {
            let (mut tmp, mut n) = ([0u8; 11], 1usize); tmp[0] = first; while rem >= 128 { (tmp[n], rem, n) = (((rem & 0x7f) as u8) | 0x80, rem >> 7, n + 1); } tmp[n] = rem as u8; out.try_extend_from_slice(&tmp[..n + 1]) }
        #[doc = "Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`."] #[inline(always)] pub fn encode_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), SinkOverflow> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(SinkOverflow); } let mask = ((1u16 << prefix_bits) - 1) as u64; let hi = first_byte_prefix & !(mask as u8);
            if value < mask { out.try_push(hi | (value as u8)) } else { encode_multi_into(hi | (mask as u8), value - mask, out) } }
        #[doc = "Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`."] #[cfg(feature = "alloc")] #[inline(always)] pub fn encode(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { let _ = encode_into(value, prefix_bits, first_byte_prefix, out); }
        #[doc = "Returns the encoded byte length of `value` for `prefix_bits` in `1..=8`."] #[inline(always)] pub const fn encoded_len(value: u64, prefix_bits: u8) -> usize {
            if prefix_bits == 0 || prefix_bits > 8 { return 0; } let mask = ((1u16 << prefix_bits) - 1) as u64;
            if value < mask { 1 } else { 2 + ((63 - ((value - mask) | 1).leading_zeros()) / 7) as usize } }
    }
}
compact_items! {
    #[doc = "Per-header HPACK / QPACK indexing policy."] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum IndexingMode { #[doc = "Allow static/dynamic table lookup and incremental indexing."] #[default] Indexed, #[doc = "Encode as literal without updating the dynamic table."] WithoutIndexing, #[doc = "Encode as literal never-indexed; intermediaries must preserve non-indexing."] NeverIndexed }
    doc_enum! { /// Error returned by shared HPACK / QPACK prefixed-string codecs.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum StringCodecError {
            Incomplete => "Input ended before the length prefix or string payload completed."; IntegerOverflow => "Length prefix overflowed `u64` or `usize`.";
            TooLarge => "Decoded string exceeded the caller-supplied maximum byte length."; InvalidHuffman => "Huffman payload contained an invalid code, EOS symbol, or invalid padding.";
        } }
    pub_consts! { "RFC 7541 §4.1 / RFC 9204 §3.2.1 per-entry dynamic table overhead in bytes." => DYNAMIC_ENTRY_OVERHEAD: usize = 32; }
    #[cfg(feature = "alloc")] pub_consts! {
        "Inline byte buffer capacity for [`FieldBlock`] (plus 32-byte padding = 544 bytes total)." => FIELD_BLOCK_INLINE_BUF: usize = 512;
        "Padding tail in [`FieldBlock`]'s inline buffer for branchless 16/32-byte padded copies." => FIELD_BLOCK_INLINE_PAD: usize = 32;
        "Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed valid lowercase non-underscore `tchar`." => PROV_VALID_NAME: u8 = 1 << 0;
        "Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value is guaranteed control-free with no leading/trailing OWS." => PROV_VALID_VALUE: u8 = 1 << 1;
        "Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header." => PROV_NON_FORBIDDEN: u8 = 1 << 2;
        "Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value consists exclusively of strict RFC 3986 `pchar` bytes." => PROV_VALID_PCHAR: u8 = 1 << 3;
        "Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: header had the never-indexed flag set." => PROV_NEVER_INDEXED: u8 = 1 << 4;
        "Inline header span capacity for [`FieldBlock`]." => FIELD_BLOCK_INLINE_HDRS: usize = 24; }
    impl From<prefixed_int::PrefixedIntError> for StringCodecError { #[inline(always)] fn from(e: prefixed_int::PrefixedIntError) -> Self { match e { prefixed_int::PrefixedIntError::Incomplete => Self::Incomplete, prefixed_int::PrefixedIntError::Overflow => Self::IntegerOverflow } } }
    impl From<huffman::HuffmanError> for StringCodecError { #[inline(always)] fn from(e: huffman::HuffmanError) -> Self { match e { huffman::HuffmanError::InvalidCode => Self::InvalidHuffman, huffman::HuffmanError::OutputTooLarge => Self::TooLarge } } }
    impl_error_display!(StringCodecError { Incomplete => "incomplete prefixed string", IntegerOverflow => "prefixed string integer overflow", TooLarge => "prefixed string exceeds maximum length", InvalidHuffman => "invalid Huffman string encoding" });
    #[inline(never)] fn try_huff_stack_mid<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, max_1b: usize, prefix_h: u8, out: &mut S) -> Result<bool, SinkOverflow> {
        let mut buf = [0u8; 528]; try_huff_buf(input, &mut buf, prefix_bits, max_1b, prefix_h, out) }
    #[cold] #[inline(never)] fn encode_string_prefixed_long_huff<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, out: &mut S) -> Result<bool, SinkOverflow> {
        let max_huff = input.len() - 1; let max_int_len = prefixed_int::encoded_len(max_huff as u64, prefix_bits); if max_int_len == 0 { return Err(SinkOverflow); }
        let start = out.len();
        if !out.is_unbounded() {
            if let Some(dst) = max_int_len.checked_add(max_huff).and_then(|n| n.checked_add(8)).and_then(|n| out.try_claim_slice(n)) {
                if let Some(hlen) = huffman::huffman_encode_into_slice_padded(input, &mut dst[max_int_len..], max_huff) {
                    let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
                    prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut dst[..int_len]))?;
                    if int_len < max_int_len { dst.copy_within(max_int_len..max_int_len + hlen, int_len); }
                    out.truncate(start + int_len + hlen); return Ok(true);
                } out.truncate(start); return Ok(false);
            }
        } else if input.len() <= 504 {
            return try_huff_stack_mid(input, prefix_bits, ((1u16 << prefix_bits) - 1) as usize, first_byte_prefix | h_bit_mask, out);
        }
        if let Some(dst) = max_int_len.checked_add(max_huff).and_then(|n| out.try_claim_slice(n)) {
            if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut dst[max_int_len..]) {
                let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
                prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut dst[..int_len]))?;
                if int_len < max_int_len { dst.copy_within(max_int_len..max_int_len + hlen, int_len); } out.truncate(start + int_len + hlen); return Ok(true);
            } out.truncate(start); return Ok(false);
        } let hlen = huffman::huffman_encoded_len(input); if hlen < input.len() {
            out.reserve(prefixed_int::encoded_len(hlen as u64, prefix_bits) + hlen);
            write_atomic(out, |o| { prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, o)?; huffman::huffman_encode_into(input, o) })?;
            return Ok(true);
        } Ok(false) }
    #[inline(always)] fn try_huff_buf<S: ByteSink + ?Sized>(input: &[u8], buf: &mut [u8], prefix_bits: u8, max_1b: usize, prefix_h: u8, out: &mut S) -> Result<bool, SinkOverflow> {
        const HDR_PAD: usize = 11;
        let Some(hlen) = huffman::huffman_encode_into_slice_padded(input, &mut buf[HDR_PAD..], input.len() - 1) else { return Ok(false) };
        if hlen < max_1b { buf[HDR_PAD - 1] = prefix_h | (hlen as u8); out.try_extend_from_slice(&buf[HDR_PAD - 1..HDR_PAD + hlen])?; }
        else {
            let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
            let start = HDR_PAD - int_len;
            prefixed_int::encode_into(hlen as u64, prefix_bits, prefix_h, &mut SliceSink::new(&mut buf[start..HDR_PAD]))?;
            out.try_extend_from_slice(&buf[start..HDR_PAD + hlen])?;
        }
        Ok(true) }
    #[doc = "Encodes `input` as an RFC 7541/9204 prefixed string (optionally Huffman-compressed when shorter) into any [`ByteSink`]."] #[inline] pub fn encode_string_prefixed<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
        if prefix_bits == 0 || prefix_bits > 8 { return Err(SinkOverflow); } let (max_1b, ph) = (((1u16 << prefix_bits) - 1) as usize, first_byte_prefix | h_bit_mask);
        if use_huffman && input.len() > 2 && if input.len() <= 124 { let mut buf = [0u8; 144]; try_huff_buf(input, &mut buf, prefix_bits, max_1b, ph, out)? } else { encode_string_prefixed_long_huff(input, prefix_bits, h_bit_mask, first_byte_prefix, out)? } { return Ok(()); }
        let int_len = prefixed_int::encoded_len(input.len() as u64, prefix_bits);
        if input.len() <= 116 {
            let mut lit = [0u8; 128];
            prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, &mut SliceSink::new(&mut lit[..int_len]))?;
            lit[int_len..int_len + input.len()].copy_from_slice(input);
            return out.try_extend_from_slice(&lit[..int_len + input.len()]);
        }
        out.reserve(int_len + input.len()); write_atomic(out, |o| { prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, o)?; o.try_extend_from_slice(input) })?; Ok(()) }
    #[doc = "Encodes an RFC 7541/9204 prefixed string directly into `Vec<u8>` in a single pass."] #[cfg(feature = "alloc")] #[inline] pub fn encode_string_prefixed_vec(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) { let _ = encode_string_prefixed(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, out); }
    #[doc = "Splits an RFC 7541/9204 prefixed string from `buf`, returning `(payload, bytes_consumed, is_huffman)`."] #[doc(hidden)] #[inline(always)] pub fn split_prefixed_string(buf: &[u8], prefix_bits: u8, h_bit_mask: u8) -> Result<(&[u8], usize, bool), StringCodecError> {
        bail_if!(prefix_bits == 0 || prefix_bits > 8, StringCodecError::IntegerOverflow); let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
        let (is_huff, mask) = ((first & h_bit_mask) != 0, ((1u16 << prefix_bits) - 1) as u8); let low = first & mask; let (len, int_len) = if low < mask {
            let end = 1 + (low as usize); bail_if!(buf.len() < end, StringCodecError::Incomplete); return Ok((&buf[1..end], end, is_huff));
        } else if buf.len() >= 2 && buf[1] < 0x80 { ((mask as usize) + (buf[1] as usize), 2) }
        else { let (len_u64, n) = prefixed_int::decode(buf, prefix_bits)?; (usize::try_from(len_u64).map_err(|_| StringCodecError::TooLarge)?, n) };
        let end = int_len.checked_add(len).ok_or(StringCodecError::TooLarge)?;
        bail_if!(buf.len() < end, StringCodecError::Incomplete); Ok((&buf[int_len..end], end, is_huff)) }
    #[doc = "Decodes an RFC 7541/9204 prefixed string from `buf` into `out`, enforcing `max_out_len` and returning bytes consumed."] #[cfg(feature = "alloc")] #[inline] pub fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, StringCodecError> {
        let (raw, end, is_huff) = split_prefixed_string(buf, prefix_bits, h_bit_mask)?;
        if is_huff { huffman::huffman_decode(raw, out, max_out_len)?; } else { bail_if!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge); out.extend_from_slice(raw); }
        Ok(end) }
    #[doc = "Fast non-cryptographic 64-bit hash over a byte slice for HPACK/QPACK lookup tables."] #[inline(always)] pub const fn fast_hash_slice(s: &[u8]) -> u64 {
        let len = s.len();
        let w = if len >= 8 { let o = len - 8; u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) ^ u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]) }
            else if len >= 4 { let o = len - 4; (u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64) ^ ((u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]) as u64) << 32) }
            else if len > 0 { (s[0] as u64) | ((s[len - 1] as u64) << 8) } else { 0 };
        let h = (w ^ (len as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15); h ^ (h >> 32) }
    #[doc = "Fast non-cryptographic 64-bit hash over a `(name, value)` pair for HPACK/QPACK exact lookup tables."] #[inline(always)] pub const fn fast_hash_pair(name: &[u8], value: &[u8]) -> u64 {
        let (nl, vl) = (name.len(), value.len()); let mut h = (nl as u64) | ((vl as u64) << 16);
        if nl > 0 { h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40); }
        if vl > 0 { h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56); if vl >= 4 { h ^= u32::from_le_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64; } }
        let m = h.wrapping_mul(0x9e37_79b9_7f4a_7c15); m ^ (m >> 32) }
    #[doc = "SWAR-accelerated byte-slice equality check for equal-length slices."] #[doc(hidden)] #[inline(always)] pub fn eq_bytes_swar(a: &[u8], b: &[u8]) -> bool {
        let len = a.len(); if len != b.len() { return false; }
        #[inline(always)] fn xor4(x: &[u8; 4], y: &[u8; 4]) -> u32 { u32::from_ne_bytes(*x) ^ u32::from_ne_bytes(*y) }
        #[inline(always)] fn xor8(x: &[u8; 8], y: &[u8; 8]) -> u64 { u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y) }
        if len >= 32 {
            let (Some(la), Some(lb)) = (a.last_chunk::<32>(), b.last_chunk::<32>()) else { return false }; let mut acc = [0u64; 4];
            let ((la8, _), (lb8, _)) = (la.as_chunks::<8>(), lb.as_chunks::<8>());
            for i in 0..4 { acc[i] = xor8(&la8[i], &lb8[i]); }
            let ((ca, _), (cb, _)) = (a.as_chunks::<32>(), b.as_chunks::<32>());
            for (x, y) in ca.iter().zip(cb) { let ((x8, _), (y8, _)) = (x.as_chunks::<8>(), y.as_chunks::<8>()); for i in 0..4 { acc[i] |= xor8(&x8[i], &y8[i]); } }
            (acc[0] | acc[1] | acc[2] | acc[3]) == 0
        } else if len >= 8 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) else { return false };
            let mut d = xor8(fa, fb) | xor8(la, lb);
            if len > 16 && let (Some(ma), Some(mb), Some(ra), Some(rb)) = (a[8..].first_chunk::<8>(), b[8..].first_chunk::<8>(), a[len - 16..].first_chunk::<8>(), b[len - 16..].first_chunk::<8>()) {
                d |= xor8(ma, mb) | xor8(ra, rb);
            }
            d == 0
        } else if len >= 4 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else { return false };
            (xor4(fa, fb) | xor4(la, lb)) == 0
        }
        else { len == 0 || ((a[0] ^ b[0]) | (a[len >> 1] ^ b[len >> 1]) | (a[len - 1] ^ b[len - 1])) == 0 } }
    #[cold] #[inline(never)] fn copy_long_cold(dst: &mut [u8], src: &[u8]) {
        let len = src.len();
        if len <= 64 { dst[..32].copy_from_slice(&src[..32]); dst[len - 32..len].copy_from_slice(&src[len - 32..len]); } else { dst[..len].copy_from_slice(src); } }
    #[doc = "Copies `src` into `dst` using branchless overlapping short copies for lengths up to 32 bytes."] #[doc(hidden)] #[inline(always)] pub fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
        let len = src.len(); if len <= 16 {
            if len >= 8 { dst[..8].copy_from_slice(&src[..8]); dst[len - 8..len].copy_from_slice(&src[len - 8..len]); }
            else if len >= 4 { dst[..4].copy_from_slice(&src[..4]); dst[len - 4..len].copy_from_slice(&src[len - 4..len]); }
            else if len > 0 { (dst[0], dst[len >> 1], dst[len - 1]) = (src[0], src[len >> 1], src[len - 1]); }
        } else if len <= 32 { dst[..16].copy_from_slice(&src[..16]); dst[len - 16..len].copy_from_slice(&src[len - 16..len]); } else { copy_long_cold(dst, src); } }
    #[doc = "Copies `len` bytes from `src[src_off..]` into `dst[dst_off..]` using padded 32-byte chunks when both buffers have 32-byte tail padding."] #[inline(always)] pub fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
        if len <= 32 { dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]); } else if len <= 64 {
            dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
            dst[dst_off + len - 32..dst_off + len].copy_from_slice(&src[src_off + len - 32..src_off + len]);
        } else { copy_long_cold(&mut dst[dst_off..dst_off + len], &src[src_off..src_off + len]); } }
    #[doc = "Reads a native-endian `u32` from the start of `s`, returning `0` if `s.len() < 4`."] #[doc(hidden)] #[inline(always)] pub fn read_u32_ne(s: &[u8]) -> u32 {
        s.first_chunk::<4>().map_or(0, |&b| u32::from_ne_bytes(b)) }
    #[doc = "Reads a native-endian `u64` from the start of `s`, returning `0` if `s.len() < 8`."] #[doc(hidden)] #[inline(always)] pub fn read_u64_ne(s: &[u8]) -> u64 {
        s.first_chunk::<8>().map_or(0, |&b| u64::from_ne_bytes(b)) }
    #[doc = "Fast non-cryptographic 64-bit wire signature for HPACK/QPACK section cache admission."] #[doc(hidden)] #[inline(always)] pub fn wire_sig64(b: &[u8]) -> u64 {
        let len = b.len();
        let (w0, w1, wm) = if len >= 8 { (read_u64_ne(b), read_u64_ne(&b[len - 8..]), read_u32_ne(&b[len >> 1..]) as u64) }
            else if len >= 4 { (read_u32_ne(b) as u64, read_u32_ne(&b[len - 4..]) as u64, b[len >> 1] as u64) }
            else if len > 0 { (b[0] as u64, b[len - 1] as u64, b[len >> 1] as u64) } else { (0, 0, 0) };
        let h = (w0 ^ w1.rotate_left(17) ^ (wm << 23) ^ ((len as u64) << 48)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h ^ (h >> 32)) | 1 }
    #[doc = "Copies `len` bytes from `src` into `dst` in 32-byte padded strides."] #[doc(hidden)] #[inline(always)] pub fn copy_padded_32(dst: &mut [u8], src: &[u8], len: usize) {
        let mut i = 0usize; while i < len { dst[i..i + 32].copy_from_slice(&src[i..i + 32]); i += 32; } }
    #[doc = "Expands a 4-bit header provenance mask into 4 16-bit lane bits at bit 0 of each lane."] #[doc(hidden)] #[inline(always)] pub const fn pack_prov(flags: u8) -> u64 {
        ((flags & 0x0F) as u64).wrapping_mul(0x0000_2000_4000_8001) & 0x0001_0001_0001_0001 }
    #[doc = "Unpacks a 4x16-bit provenance word into [`crate::binary_http::ValidationProvenance`]."] #[doc(hidden)] #[inline(always)] pub const fn unpack_prov16(prov: u64) -> crate::binary_http::ValidationProvenance {
        crate::binary_http::ValidationProvenance { valid_name: prov & 0xffff, valid_value: (prov >> 16) & 0xffff, non_forbidden: (prov >> 32) & 0xffff, valid_pchar: prov >> 48 } }
}
