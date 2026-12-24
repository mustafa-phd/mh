//! Alloc-backed HPACK/QPACK scratch (`FieldBlock`), dynamic table arena (`DynamicArena`, `TwoWayIndex`), and DoS-resistant `IntMap`/`IntSet`.

use alloc::{boxed::Box, vec, vec::Vec};

use crate::{
    bail_if,
    binary_http::ValidationProvenance,
    codec::{copy_short_inline, copy_short_padded, split_prefixed_string, StringCodecError, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD},
    compact_items, huffman, impl_default, Header, Span,
};

const PROV_PACK: [u64; 16] = {
    let (mut t, mut f) = ([0u64; 16], 0usize);
    while f < 16 {
        t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48);
        f += 1;
    }
    t
};
const CLEAN_SPAN_NONE: Span = Span { off: u32::MAX, len: u32::MAX };
const INTMAP_EMPTY: u64 = u64::MAX;
static INTMAP_SEED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl_default!(FieldBlock => Self::new());

compact_items! {
    /// Mutable references to the inline storage of a [`FieldBlock`] when unspilled.
    pub struct FieldBlockInlineParts<'a> {
        #[doc = "Inline backing byte buffer (including 32-byte tail padding)."] pub buf: &'a mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
        #[doc = "Current used byte length in `buf`."] pub buf_len: &'a mut usize,
        #[doc = "Inline decoded [`Header`] span array."] pub headers: &'a mut [Header; FIELD_BLOCK_INLINE_HDRS],
        #[doc = "Current used header count in `headers`."] pub hdr_len: &'a mut usize,
        #[doc = "Packed 4x16 provenance bitmask for headers `0..16`."] pub prov_packed: &'a mut u64,
    }
    /// Entry metadata stored inside [`DynamicArena`]'s power-of-2 ring buffer.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ArenaEntry<M: Copy + Default> {
        #[doc = "Byte offset into the flat arena buffer."] pub off: u32,
        #[doc = "Name length in bytes."] pub name_len: u32,
        #[doc = "Value length in bytes."] pub val_len: u32,
        #[doc = "Protocol-specific metadata (e.g., HPACK `static_idx: u8` or QPACK `ref_count: u32`)."] pub meta: M,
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
    impl FieldBlock {
        /// Creates an empty [`FieldBlock`] backed purely by inline storage (zero heap allocations).
        #[inline]
        pub const fn new() -> Self {
            Self {
                inline_buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
                inline_buf_len: 0,
                heap_buf: Vec::new(),
                inline_headers: [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; FIELD_BLOCK_INLINE_HDRS],
                inline_hdr_len: 0,
                heap_headers: Vec::new(),
                inline_prov_packed: 0,
                static_name_mask: 0,
                static_val_mask: 0,
                non_forbidden_mask: 0,
                pchar_val_mask: 0,
                never_indexed_mask: 0,
                never_indexed_extra: Vec::new(),
                last_clean_val: CLEAN_SPAN_NONE,
            }
        }
        /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
        #[inline]
        pub fn clear(&mut self) {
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
        #[inline(always)] pub const fn static_masks(&self) -> (u64, u64) { let p = self.inline_prov_packed; (self.static_name_mask | (p & 0xFFFF), self.static_val_mask | ((p >> 16) & 0xFFFF)) }
        /// Returns full per-header validation provenance bitmasks.
        #[inline(always)]
        pub const fn validation_provenance(&self) -> ValidationProvenance {
            let p = self.inline_prov_packed;
            ValidationProvenance { valid_name: self.static_name_mask | (p & 0xFFFF), valid_value: self.static_val_mask | ((p >> 16) & 0xFFFF), non_forbidden: self.non_forbidden_mask | ((p >> 32) & 0xFFFF), valid_pchar: self.pchar_val_mask | (p >> 48) }
        }
        /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
        #[inline]
        pub fn is_never_indexed(&self, index: usize) -> bool {
            if index >= self.len() { false }
            else if index < 64 { (self.never_indexed_mask & (1u64 << index)) != 0 }
            else { self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0) }
        }
        /// Returns `(name, value)` byte slices for header `index`.
        #[inline] pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(index)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        #[cold]
        #[inline(never)]
        fn spill_buf(&mut self, extra: usize) { self.heap_buf.reserve(self.inline_buf_len + extra); self.heap_buf.extend_from_slice(&self.inline_buf[..self.inline_buf_len]); }
        #[cold]
        #[inline(never)]
        fn spill_headers(&mut self) { self.heap_headers.reserve(FIELD_BLOCK_INLINE_HDRS * 2); self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]); }
        #[cold]
        #[inline(never)]
        fn mark_never_indexed_extra(&mut self, idx: usize) {
            let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
            if self.never_indexed_extra.len() <= word { self.never_indexed_extra.resize(word + 1, 0); }
            self.never_indexed_extra[word] |= 1u64 << bit;
        }
        #[cold]
        #[inline(never)]
        fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
            if self.heap_buf.is_empty() { self.spill_buf(bytes.len()); }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(bytes);
            Span { off: start as u32, len: bytes.len() as u32 }
        }
        /// Appends raw bytes to the backing buffer, spilling to heap only if inline capacity is exceeded.
        #[inline(always)]
        pub fn append_bytes(&mut self, bytes: &[u8]) -> Span {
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
        #[inline(always)]
        pub fn append_bytes_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize) -> Span {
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
        #[cold]
        #[inline(never)]
        fn set_prov_masks_hi(&mut self, i: usize, flags: u8) {
            (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask, self.never_indexed_mask) = (
                self.static_name_mask | (u64::from((flags & 1) != 0) << i),
                self.static_val_mask | (u64::from((flags & 2) != 0) << i),
                self.non_forbidden_mask | (u64::from((flags & 4) != 0) << i),
                self.pchar_val_mask | (u64::from((flags & 8) != 0) << i),
                self.never_indexed_mask | (u64::from((flags & 16) != 0) << i),
            );
        }
        #[inline(always)]
        fn set_prov_flags(&mut self, i: usize, flags: u8) {
            if i < 16 {
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                self.never_indexed_mask |= (((flags as u64) & 16) >> 4) << i;
            } else {
                self.set_prov_masks_hi(i, flags);
            }
        }
        #[inline(always)]
        fn commit_inline_pair(&mut self, start: usize, len: usize, name_len: usize, i: usize, flags: u8) {
            (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
            self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: (len - name_len) as u32 } };
            self.set_prov_flags(i, flags);
        }
        #[cold]
        #[inline(never)]
        fn push_span_header_slow(&mut self, hdr: Header, flags: u8) {
            if self.heap_headers.is_empty() { self.spill_headers(); }
            let idx = self.heap_headers.len();
            self.heap_headers.push(hdr);
            if idx < 64 { self.set_prov_flags(idx, flags); } else if (flags & 16) != 0 { self.mark_never_indexed_extra(idx); }
        }
        /// Appends a pre-built [`Header`] span and updates provenance/never-indexed bitmasks from packed `PROV_*` `flags`.
        #[inline(always)]
        pub fn push_span_header_flags(&mut self, hdr: Header, flags: u8) {
            let i = self.inline_hdr_len;
            if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                (self.inline_headers[i], self.inline_hdr_len) = (hdr, i + 1);
                self.set_prov_flags(i, flags);
                return;
            }
            self.push_span_header_slow(hdr, flags);
        }
        /// Appends a pre-built [`Header`] span and updates full provenance and never-indexed bitmasks.
        #[inline(always)]
        pub fn push_span_header_provenance(&mut self, hdr: Header, static_name: bool, static_val: bool, non_forbidden: bool, valid_pchar: bool, never_indexed: bool) {
            self.push_span_header_flags(hdr, u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(non_forbidden) << 2) | (u8::from(valid_pchar) << 3) | (u8::from(never_indexed) << 4));
        }
        /// Appends a pre-built [`Header`] span and updates static/never-indexed provenance masks.
        #[inline(always)]
        pub fn push_span_header(&mut self, hdr: Header, static_name: bool, static_val: bool, never_indexed: bool) {
            let clean_val = static_val || { let c = hdr.value == self.last_clean_val; self.last_clean_val = CLEAN_SPAN_NONE; c };
            self.push_span_header_provenance(hdr, static_name, clean_val, false, false, never_indexed);
        }
        /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
        #[inline(always)]
        pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
            let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
            self.push_span_header(Header { name: ns, value: vs }, static_name, static_val, never_indexed);
        }
        #[cold]
        #[inline(never)]
        fn push_slow(&mut self, name: &[u8], value: &[u8]) {
            let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
            let hdr = Header { name: ns, value: vs };
            let i = self.inline_hdr_len;
            if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                (self.inline_headers[i], self.inline_hdr_len) = (hdr, i + 1);
            } else {
                if self.heap_headers.is_empty() { self.spill_headers(); }
                self.heap_headers.push(hdr);
            }
        }
        /// Appends a `(name, value)` pair with default (non-static, indexable) flags.
        #[inline]
        pub fn push(&mut self, name: &[u8], value: &[u8]) {
            let (nl, vl, start, i) = (name.len(), value.len(), self.inline_buf_len, self.inline_hdr_len);
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 && let Some(total) = nl.checked_add(vl) && start + total <= FIELD_BLOCK_INLINE_BUF && i < FIELD_BLOCK_INLINE_HDRS {
                let voff = start + nl;
                if nl <= 32 { copy_short_inline(&mut self.inline_buf[start..voff], name); } else { self.inline_buf[start..voff].copy_from_slice(name); }
                if vl <= 32 { copy_short_inline(&mut self.inline_buf[voff..start + total], value); } else { self.inline_buf[voff..start + total].copy_from_slice(value); }
                (self.inline_buf_len, self.inline_hdr_len) = (start + total, i + 1);
                self.inline_headers[i] = Header { name: Span { off: start as u32, len: nl as u32 }, value: Span { off: voff as u32, len: vl as u32 } };
                return;
            }
            self.push_slow(name, value);
        }
        #[cold]
        #[inline(never)]
        fn push_packed_pair_slow(&mut self, pair: &[u8], name_len: usize, flags: u8) {
            let (val_len, start) = (pair.len() - name_len, self.append_bytes(pair).off);
            self.push_span_header_flags(Header { name: Span { off: start, len: name_len as u32 }, value: Span { off: start + name_len as u32, len: val_len as u32 } }, flags);
        }
        /// Returns mutable references to inline storage when neither buffer nor header list has spilled to heap.
        #[inline(always)]
        pub fn inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
            ((self.heap_buf.len() | self.heap_headers.len()) == 0).then_some(FieldBlockInlineParts {
                buf: &mut self.inline_buf, buf_len: &mut self.inline_buf_len, headers: &mut self.inline_headers, hdr_len: &mut self.inline_hdr_len, prov_packed: &mut self.inline_prov_packed,
            })
        }
        /// Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer for an indexed header (never `never_indexed`).
        #[inline(always)]
        pub fn push_packed_pair_indexed(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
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
        #[inline(always)]
        pub fn push_packed_pair_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let (i, start) = (self.inline_hdr_len, self.inline_buf_len);
            if (self.heap_buf.len() | self.heap_headers.len()) == 0 && start + len <= FIELD_BLOCK_INLINE_BUF && i < FIELD_BLOCK_INLINE_HDRS {
                copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                self.commit_inline_pair(start, len, name_len, i, flags);
                return;
            }
            self.push_packed_pair_slow(&src_padded[src_off..src_off + len], name_len, flags);
        }
        /// Appends a contiguous `pair` (`name || value`) split at `name_len` with provenance flags.
        #[inline(always)]
        pub fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool, never_indexed: bool) {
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
        #[inline]
        pub fn push_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            let vs = if val_prefix.is_empty() { self.append_bytes(value) } else { let (p, v) = (self.append_bytes(val_prefix), self.append_bytes(value)); Span { off: p.off, len: p.len + v.len } };
            let hdr = Header { name: ns, value: vs };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        /// Appends `(name.to_ascii_lowercase(), value)` directly into the backing buffer.
        #[inline]
        pub fn push_lower_name(&mut self, name: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            if self.heap_buf.is_empty() { self.inline_buf[ns.as_range()].make_ascii_lowercase(); } else { self.heap_buf[ns.as_range()].make_ascii_lowercase(); }
            let hdr = Header { name: ns, value: self.append_bytes(value) };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        #[inline(always)]
        fn decode_huffman_inline_at(&mut self, raw: &[u8], start: usize, max_add: usize) -> Result<(Span, u8), StringCodecError> {
            let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
            let res = huffman::huffman_decode_fast_u64(raw, &mut self.inline_buf[start..]);
            if res != u64::MAX {
                let n = (res >> 8) as usize;
                if n <= cap {
                    self.inline_buf_len = start + n;
                    return Ok((Span { off: start as u32, len: n as u32 }, res as u8));
                }
            }
            let (n, flags) = huffman::huffman_decode_slice_fallback(raw, &mut self.inline_buf[start..start + cap])?;
            self.inline_buf_len = start + n;
            Ok((Span { off: start as u32, len: n as u32 }, flags))
        }
        #[cold]
        #[inline(never)]
        fn decode_huffman_slow(&mut self, raw: &[u8], max_add: usize) -> Result<(Span, u8), StringCodecError> {
            let max_possible = raw.len().saturating_mul(8) / 5;
            let start = self.inline_buf_len;
            if self.heap_buf.is_empty() && start.saturating_add(max_possible.min(max_add)) <= FIELD_BLOCK_INLINE_BUF {
                return self.decode_huffman_inline_at(raw, start, max_add);
            }
            if self.heap_buf.is_empty() { self.spill_buf(max_possible.min(max_add)); }
            let start = self.heap_buf.len();
            huffman::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
            Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, 0))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed, huffman_flags)`.
        #[inline(always)]
        pub fn decode_string_with_flags<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), StringCodecError> {
            let (raw, end, is_huff) = split_prefixed_string(buf, PREFIX_BITS, H_BIT_MASK)?;
            if !is_huff {
                bail_if!(raw.len() > max_add, StringCodecError::TooLarge);
                return Ok((self.append_bytes(raw), end, 0));
            }
            let start = self.inline_buf_len;
            if self.heap_buf.is_empty() && raw.len() <= ((FIELD_BLOCK_INLINE_BUF - start) >> 1) {
                let (sp, flags) = self.decode_huffman_inline_at(raw, start, max_add)?;
                return Ok((sp, end, flags));
            }
            let (span, flags) = self.decode_huffman_slow(raw, max_add)?;
            Ok((span, end, flags))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed)`.
        #[inline(always)]
        pub fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), StringCodecError> {
            let (sp, end, flags) = self.decode_string_with_flags::<PREFIX_BITS, H_BIT_MASK>(buf, max_add)?;
            if (flags & huffman::HUFF_FLAG_CLEAN_VALUE) != 0 { self.last_clean_val = sp; }
            Ok((sp, end))
        }
    }
    impl<M: Copy + Default> ArenaEntry<M> {
        /// Returns the RFC 7541/9204 entry size (`name_len + val_len + 32`).
        #[inline(always)] pub const fn size(self) -> usize { (self.name_len as usize) + (self.val_len as usize) + DYNAMIC_ENTRY_OVERHEAD }
    }
    /// Shared flat-arena FIFO ring buffer for HPACK and QPACK dynamic tables with 32-byte readable tail padding.
    #[derive(Clone, Debug)]
    pub struct DynamicArena<M: Copy + Default = u32> {
        buf: Vec<u8>,
        data_len: usize,
        entries: Vec<ArenaEntry<M>>,
        head: usize,
        count: usize,
        size: usize,
        capacity: usize,
        inserted: u64,
        dropped: u64,
    }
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
        #[inline(always)] pub fn ring_parts(&self) -> (&[ArenaEntry<M>], &[u8], usize, usize) { (&self.entries, self.padded_buffer(), self.head, self.count) }
        /// Returns raw ring-buffer metadata parts `(entries, head, count)` without touching the backing byte buffer.
        #[inline(always)] pub fn entry_ring_parts(&self) -> (&[ArenaEntry<M>], usize, usize) { (&self.entries, self.head, self.count) }
        /// Updates `capacity` and evicts oldest entries until `size <= new_capacity`.
        #[inline] pub fn set_capacity(&mut self, new_capacity: usize) { self.capacity = new_capacity; self.evict_to(new_capacity); }
        /// Clears all resident entries while keeping `capacity` and monotonic `inserted` count.
        #[inline] pub fn clear(&mut self) { self.dropped += self.count as u64; (self.count, self.head, self.size, self.data_len) = (0, 0, 0, 0); }
        #[inline(always)]
        fn slice_entry(&self, e: ArenaEntry<M>) -> Option<(&[u8], &[u8])> {
            let (s, nl) = (e.off as usize, e.name_len as usize);
            let kv = self.buffer().get(s..s + nl + e.val_len as usize)?;
            Some((&kv[..nl], &kv[nl..]))
        }
        /// Looks up metadata by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline(always)] pub fn get_newest_meta(&self, newest_idx: usize) -> Option<ArenaEntry<M>> { (newest_idx < self.count).then(|| self.entries[self.head.wrapping_add(self.count - 1 - newest_idx) & (self.entries.len() - 1)]) }
        /// Looks up `(name, value)` by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline] pub fn get_newest(&self, newest_idx: usize) -> Option<(&[u8], &[u8])> { self.slice_entry(self.get_newest_meta(newest_idx)?) }
        /// Looks up contiguous `(name_and_value, name_len, meta)` by newest-first index.
        #[inline(always)]
        pub fn get_newest_packed(&self, newest_idx: usize) -> Option<(&[u8], usize, M)> {
            let e = self.get_newest_meta(newest_idx)?;
            let (s, nl) = (e.off as usize, e.name_len as usize);
            Some((&self.buf[s..s + nl + e.val_len as usize], nl, e.meta))
        }
        /// Looks up metadata by oldest-first relative index (`0` = oldest resident entry).
        #[inline(always)] pub fn get_oldest_meta(&self, oldest_idx: usize) -> Option<ArenaEntry<M>> { (oldest_idx < self.count).then(|| self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)]) }
        /// Looks up metadata by monotonic absolute index (`dropped_count <= abs_idx < insert_count`, QPACK style).
        #[inline(always)] pub fn get_absolute_meta(&self, abs_idx: u64) -> Option<ArenaEntry<M>> { self.get_oldest_meta(usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?) }
        /// Looks up mutable metadata by monotonic absolute index (e.g. for QPACK `ref_count`).
        #[inline(always)]
        pub fn meta_mut_absolute(&mut self, abs_idx: u64) -> Option<&mut M> {
            let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?;
            if rel >= self.count { return None; }
            let slot = self.head.wrapping_add(rel) & (self.entries.len() - 1);
            Some(&mut self.entries[slot].meta)
        }
        /// Looks up `(name, value)` by monotonic absolute index.
        #[inline] pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { self.slice_entry(self.get_absolute_meta(abs_idx)?) }
        /// Looks up contiguous `(name_and_value, name_len, val_len)` by monotonic absolute index.
        #[inline(always)]
        pub fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> {
            let e = self.get_absolute_meta(abs_idx)?;
            let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
            Some((&self.buf[s..s + nl + vl], nl, vl))
        }
        /// Iterates resident [`ArenaEntry`] items from oldest to newest.
        #[inline] pub fn iter_oldest_to_newest(&self) -> impl Iterator<Item = ArenaEntry<M>> + '_ { let mask = self.entries.len().wrapping_sub(1); (0..self.count).map(move |i| self.entries[self.head.wrapping_add(i) & mask]) }
        #[cold]
        #[inline(never)]
        fn grow_entries(&mut self) {
            let mut next = vec![ArenaEntry::<M>::default(); (self.entries.len() * 2).max(16)];
            if self.count > 0 {
                let tail = self.entries.len() - self.head;
                if tail >= self.count { next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]); }
                else { next[..tail].copy_from_slice(&self.entries[self.head..]); next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]); }
            }
            (self.entries, self.head) = (next, 0);
        }
        #[cold]
        #[inline(never)]
        fn ensure_buf_len(&mut self, needed: usize) {
            let target = if self.buf.is_empty() { needed.max(self.capacity.min(512) + FIELD_BLOCK_INLINE_PAD) } else { needed.max(self.buf.len().saturating_mul(2)) };
            self.buf.resize(target, 0);
        }
        #[cold]
        #[inline(never)]
        fn compact(&mut self, dead: usize) {
            self.buf.copy_within(dead..self.data_len, 0);
            self.data_len -= dead;
            let mask = self.entries.len() - 1;
            for i in 0..self.count { self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32; }
        }
        #[inline]
        fn evict_entries_to(&mut self, limit: usize) {
            let (entries, mut head, mut count, mut size, mut dropped) = (self.entries.as_slice(), self.head, self.count, self.size, self.dropped);
            let mask = entries.len().wrapping_sub(1);
            while size > limit && count > 0 {
                let old = entries[head];
                (head, count, size, dropped) = (head.wrapping_add(1) & mask, count - 1, size - old.size(), dropped + 1);
            }
            (self.head, self.count, self.size, self.dropped) = (head, count, size, dropped);
        }
        /// Evicts oldest entries until `self.size <= limit`, resetting the arena write cursor if empty.
        #[inline]
        pub fn evict_to(&mut self, limit: usize) {
            self.evict_entries_to(limit);
            if self.count == 0 { (self.data_len, self.head) = (0, 0); }
        }
        #[inline]
        fn push_entry(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize, meta: M) -> u64 {
            if self.count == self.entries.len() { self.grow_entries(); }
            let slot = self.head.wrapping_add(self.count) & (self.entries.len() - 1);
            self.entries[slot] = ArenaEntry { off, name_len: name_len as u32, val_len: val_len as u32, meta };
            let abs = self.inserted;
            (self.count, self.size, self.inserted) = (self.count + 1, self.size + entry_size, abs + 1);
            abs
        }
        /// Inserts contiguous `pair` (`name || value`) split at `name_len` with `meta`, evicting oldest entries as needed.
        #[inline]
        pub fn insert_packed(&mut self, pair: &[u8], name_len: usize, meta: M, clear_on_oversize: bool) -> Option<u64> {
            let (add, val_len) = (pair.len(), pair.len() - name_len);
            let entry_size = add.saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity { if clear_on_oversize { self.clear(); } return None; }
            if self.size + entry_size > self.capacity { self.evict_to(self.capacity - entry_size); }
            if self.count > 0 { let dead = self.entries[self.head].off as usize; if dead >= self.capacity.max(4096) { self.compact(dead); } }
            let off = self.data_len;
            if u32::try_from(off).is_err() || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() { return None; }
            let needed = off + add + FIELD_BLOCK_INLINE_PAD;
            if needed > self.buf.len() { self.ensure_buf_len(needed); }
            if add <= 32 {
                copy_short_inline(&mut self.buf[off..off + add], pair);
            } else if add <= 64 {
                self.buf[off..off + 32].copy_from_slice(&pair[..32]);
                self.buf[off + add - 32..off + add].copy_from_slice(&pair[add - 32..]);
            } else {
                self.buf[off..off + add].copy_from_slice(pair);
            }
            self.data_len = off + add;
            Some(self.push_entry(off as u32, name_len, val_len, entry_size, meta))
        }
        /// Inserts `(name, value)` with `meta`, evicting oldest entries as needed.
        #[inline]
        pub fn insert(&mut self, name: &[u8], value: &[u8], meta: M, clear_on_oversize: bool) -> Option<u64> {
            let entry_size = name.len().saturating_add(value.len()).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity { if clear_on_oversize { self.clear(); } return None; }
            if self.size + entry_size > self.capacity { self.evict_to(self.capacity - entry_size); }
            if self.count > 0 { let dead = self.entries[self.head].off as usize; if dead >= self.capacity.max(4096) { self.compact(dead); } }
            let (off, add) = (self.data_len, name.len() + value.len());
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
            let (src_start, dst_off, add) = (src.off as usize, self.data_len, name_len + val_len);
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
                if dead >= self.capacity.max(4096) { self.compact(dead); dst_off - dead } else { dst_off }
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
        #[inline(always)]
        pub fn insert(&mut self, hash: usize, tag: u64) {
            if self.buckets.is_empty() { self.buckets.resize(self.bucket_count, [0, 0]); }
            let b = hash & (self.bucket_count - 1);
            self.buckets[b] = [tag, self.buckets[b][0]];
        }
        /// Returns the 2 candidate tags `[newest, older]` for `hash` (or `[0, 0]` if empty).
        #[inline(always)] pub fn get(&self, hash: usize) -> [u64; 2] { if self.buckets.is_empty() { [0, 0] } else { self.buckets[hash & (self.bucket_count - 1)] } }
    }
    #[inline(always)]
    const fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    #[cold]
    #[inline(never)]
    fn next_intmap_seed() -> u64 {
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
        splitmix64(INTMAP_SEED.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)) | 1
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
        #[inline]
        pub fn clear(&mut self) {
            if self.len > 0 {
                for (k, v) in self.keys.iter_mut().zip(&mut self.vals) { if *k != INTMAP_EMPTY { (*k, *v) = (INTMAP_EMPTY, None); } }
                (self.max_val, self.len) = (None, 0);
            }
        }
        #[inline(always)]
        const fn bucket(key: u64, seed: u64, mask: usize) -> usize {
            let r = ((key ^ seed) as u128).wrapping_mul(seed as u128);
            (((r as u64) ^ ((r >> 64) as u64)) as usize) & mask
        }
        #[cold] #[inline(never)] fn get_max(&self) -> Option<&V> { self.max_val.as_deref() }
        #[cold] #[inline(never)] fn get_mut_max(&mut self) -> Option<&mut V> { self.max_val.as_deref_mut() }
        #[cold] #[inline(never)]
        fn insert_max(&mut self, value: V) -> Option<V> {
            match &mut self.max_val { Some(b) => Some(core::mem::replace(b, value)), None => { (self.max_val, self.len) = (Some(Box::new(value)), self.len + 1); None } }
        }
        #[cold] #[inline(never)]
        fn remove_max(&mut self) -> Option<V> {
            let prev = self.max_val.take().map(|b| *b);
            if prev.is_some() { self.len -= 1; }
            prev
        }
        #[inline(always)]
        fn find_slot(&self, key: u64) -> Option<usize> {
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
        #[inline(always)]
        pub fn get(&self, key: u64) -> Option<&V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_max(); }
            self.find_slot(key).and_then(|i| self.vals.get(i)?.as_ref())
        }
        /// Returns `true` if `key` is present in this map.
        #[inline(always)]
        pub fn contains_key(&self, key: u64) -> bool {
            if self.len == 0 { return false; }
            if key == INTMAP_EMPTY { return self.max_val.is_some(); }
            self.find_slot(key).is_some()
        }
        /// Returns a mutable reference to the value for `key`, if present.
        #[inline(always)]
        pub fn get_mut(&mut self, key: u64) -> Option<&mut V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_mut_max(); }
            let i = self.find_slot(key)?;
            self.vals.get_mut(i)?.as_mut()
        }
        #[cold]
        #[inline(never)]
        fn grow(&mut self) {
            if self.seed == 0 { self.seed = next_intmap_seed(); }
            let new_cap = (self.keys.len() * 2).max(16);
            let (mut next_keys, mut next_vals) = (vec![INTMAP_EMPTY; new_cap], Vec::with_capacity(new_cap));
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
        #[inline(always)]
        fn find_or_prepare_slot(&mut self, key: u64) -> (usize, bool) {
            if !self.keys.is_empty() {
                let mask = self.keys.len() - 1;
                let mut i = Self::bucket(key, self.seed, mask);
                loop {
                    let k = self.keys[i];
                    if k == key { return (i, true); }
                    if k == INTMAP_EMPTY { if (self.len + 1) * 4 <= self.keys.len() * 3 { return (i, false); } break; }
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
        #[inline]
        pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
            if key == INTMAP_EMPTY { return self.insert_max(value); }
            let (i, existed) = self.find_or_prepare_slot(key);
            if existed { return self.vals[i].replace(value); }
            (self.keys[i], self.vals[i], self.len) = (key, Some(value), self.len + 1);
            None
        }
        /// Returns a mutable reference to the entry for `key`, inserting `f()` if absent.
        #[inline]
        pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: u64, f: F) -> &mut V {
            if key == INTMAP_EMPTY {
                if self.max_val.is_none() { (self.max_val, self.len) = (Some(Box::new(f())), self.len + 1); }
                return self.max_val.as_deref_mut().unwrap();
            }
            let (i, existed) = self.find_or_prepare_slot(key);
            if !existed { (self.keys[i], self.vals[i], self.len) = (key, Some(f()), self.len + 1); }
            self.vals[i].as_mut().unwrap()
        }
        /// Removes `key` using backward-shift deletion (zero tombstones), returning its value if present.
        #[inline]
        pub fn remove(&mut self, key: u64) -> Option<V> {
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
        #[inline] pub fn for_each_mut(&mut self, mut f: impl FnMut(u64, &mut V)) { let _ = self.try_for_each_mut::<core::convert::Infallible>(|k, v| { f(k, v); Ok(()) }); }
        /// Fallibly visits every `(key, &mut value)` entry in arbitrary order.
        #[inline]
        pub fn try_for_each_mut<E>(&mut self, mut f: impl FnMut(u64, &mut V) -> Result<(), E>) -> Result<(), E> {
            if let Some(v) = self.max_val.as_deref_mut() { f(INTMAP_EMPTY, v)?; }
            for (&k, v) in self.keys.iter().zip(&mut self.vals) {
                if k != INTMAP_EMPTY && let Some(val) = v.as_mut() { f(k, val)?; }
            }
            Ok(())
        }
    }
    #[inline(always)]
    const fn int_bucket(key: u64, seed: u64, mask: usize) -> usize {
        let r = ((key ^ seed) as u128).wrapping_mul(seed as u128);
        (((r as u64) ^ ((r >> 64) as u64)) as usize) & mask
    }
    #[inline(always)]
    fn find_key_slot(keys: &[u64], seed: u64, key: u64) -> Option<usize> {
        if keys.is_empty() { return None; }
        let mask = keys.len() - 1;
        let mut i = int_bucket(key, seed, mask);
        loop {
            let k = keys[i];
            if k == key { return Some(i); }
            if k == INTMAP_EMPTY { return None; }
            i = (i + 1) & mask;
        }
    }
    /// Lazily allocated O(1) open-addressed integer set keyed by `u64`.
    #[derive(Clone, Debug, Default)]
    pub struct IntSet { keys: Vec<u64>, has_max: bool, len: usize, seed: u64 }
    impl IntSet {
        /// Creates an empty [`IntSet`].
        #[inline(always)] pub const fn new() -> Self { Self { keys: Vec::new(), has_max: false, len: 0, seed: 0 } }
        /// Creates an empty [`IntSet`] with an explicit deterministic `seed`.
        #[inline(always)] pub const fn with_seed(seed: u64) -> Self { Self { keys: Vec::new(), has_max: false, len: 0, seed: splitmix64(seed) | 1 } }
        /// Returns the number of keys in this set.
        #[inline(always)] pub const fn len(&self) -> usize { self.len }
        /// Returns `true` if this set is empty.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.len == 0 }
        /// Returns `true` if `key` is in this set.
        #[inline(always)]
        pub fn contains(&self, key: u64) -> bool {
            if self.len == 0 { return false; }
            if key == INTMAP_EMPTY { return self.has_max; }
            find_key_slot(&self.keys, self.seed, key).is_some()
        }
        #[cold]
        #[inline(never)]
        fn grow(&mut self) {
            if self.seed == 0 { self.seed = next_intmap_seed(); }
            let new_cap = (self.keys.len() * 2).max(16);
            let (mut next_keys, mask, seed) = (vec![INTMAP_EMPTY; new_cap], new_cap - 1, self.seed);
            for &k in &self.keys {
                if k != INTMAP_EMPTY {
                    let mut i = int_bucket(k, seed, mask);
                    while next_keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
                    next_keys[i] = k;
                }
            }
            self.keys = next_keys;
        }
        /// Inserts `key`, returning `true` if it was newly added.
        #[inline]
        pub fn insert(&mut self, key: u64) -> bool {
            if key == INTMAP_EMPTY {
                if self.has_max { return false; }
                (self.has_max, self.len) = (true, self.len + 1);
                return true;
            }
            if !self.keys.is_empty() {
                let mask = self.keys.len() - 1;
                let mut i = int_bucket(key, self.seed, mask);
                loop {
                    let k = self.keys[i];
                    if k == key { return false; }
                    if k == INTMAP_EMPTY {
                        if (self.len + 1) * 4 <= self.keys.len() * 3 {
                            (self.keys[i], self.len) = (key, self.len + 1);
                            return true;
                        }
                        break;
                    }
                    i = (i + 1) & mask;
                }
            }
            self.grow();
            let mask = self.keys.len() - 1;
            let mut i = int_bucket(key, self.seed, mask);
            while self.keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
            (self.keys[i], self.len) = (key, self.len + 1);
            true
        }
        /// Removes `key`, returning `true` if it was present.
        #[inline]
        pub fn remove(&mut self, key: u64) -> bool {
            if key == INTMAP_EMPTY {
                if !self.has_max { return false; }
                (self.has_max, self.len) = (false, self.len - 1);
                return true;
            }
            let Some(i) = find_key_slot(&self.keys, self.seed, key) else { return false };
            let (mask, seed) = (self.keys.len() - 1, self.seed);
            (self.keys[i], self.len) = (INTMAP_EMPTY, self.len - 1);
            let (mut hole, mut cur) = (i, (i + 1) & mask);
            while self.keys[cur] != INTMAP_EMPTY {
                let k = self.keys[cur];
                let home = int_bucket(k, seed, mask);
                if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
                    (self.keys[hole], self.keys[cur]) = (k, INTMAP_EMPTY);
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            true
        }
    }
    /// Key/link handle representation for zero-overhead intrusive doubly-linked lists (`u32` uses `u32::MAX` sentinel; `u64` uses `Option<u64>`).
    pub trait IntrusiveKey: Copy + Eq { #[doc = "Stored link handle type."] type Link: Copy + Eq + core::fmt::Debug; #[doc = "Empty link sentinel."] const NONE: Self::Link; #[doc = "Wraps a key into a non-empty link handle."] fn to_link(self) -> Self::Link; #[doc = "Unwraps a link handle, returning `None` if empty."] fn from_link(link: Self::Link) -> Option<Self>; }
    impl IntrusiveKey for u32 { type Link = u32; const NONE: u32 = u32::MAX; #[inline(always)] fn to_link(self) -> u32 { self } #[inline(always)] fn from_link(link: u32) -> Option<u32> { (link != u32::MAX).then_some(link) } }
    impl IntrusiveKey for u64 { type Link = Option<u64>; const NONE: Option<u64> = None; #[inline(always)] fn to_link(self) -> Option<u64> { Some(self) } #[inline(always)] fn from_link(link: Option<u64>) -> Option<u64> { link } }
    /// Intrusive doubly-linked node pointers for key type `K`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct IntrusiveLink<K: IntrusiveKey> { #[doc = "Previous node link or `K::NONE`."] pub prev: K::Link, #[doc = "Next node link or `K::NONE`."] pub next: K::Link }
    impl<K: IntrusiveKey> IntrusiveLink<K> { #[doc = "Unlinked empty link pair."] pub const EMPTY: Self = Self { prev: K::NONE, next: K::NONE }; }
    impl<K: IntrusiveKey> Default for IntrusiveLink<K> { #[inline(always)] fn default() -> Self { Self::EMPTY } }
    /// O(1) intrusive doubly-linked list head/tail pair for key type `K`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct IntrusiveList<K: IntrusiveKey> { head: K::Link, tail: K::Link }
    impl<K: IntrusiveKey> Default for IntrusiveList<K> { #[inline(always)] fn default() -> Self { Self::EMPTY } }
    impl<K: IntrusiveKey> IntrusiveList<K> {
        #[doc = "Empty list constant."] pub const EMPTY: Self = Self { head: K::NONE, tail: K::NONE };
        #[doc = "Returns the head key, if non-empty."] #[inline(always)] pub fn head(&self) -> Option<K> { K::from_link(self.head) }
        #[doc = "Returns the tail key, if non-empty."] #[inline(always)] pub fn tail(&self) -> Option<K> { K::from_link(self.tail) }
        #[doc = "Returns the raw tail link handle (`K::NONE` if empty)."] #[inline(always)] pub const fn tail_link(&self) -> K::Link { self.tail }
        #[doc = "Appends `key` at the tail, updating previous tail via `link_of`, and returns `key`'s new [`IntrusiveLink`]."] #[inline(always)] pub fn link_tail<S>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> IntrusiveLink<K> {
            let (old_tail, k) = (self.tail, key.to_link()); if let Some(t) = K::from_link(old_tail) { if let Some(tl) = link_of(store, t) { tl.next = k; } } else { self.head = k; }
            self.tail = k; IntrusiveLink { prev: old_tail, next: K::NONE }
        }
        #[doc = "Appends `key` at the tail, updating both `key` and previous tail via `link_of`."] #[inline(always)] pub fn push_back<S>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) { let l = self.link_tail(key, store, &mut link_of); if let Some(n) = link_of(store, key) { *n = l; } }
        #[doc = "Unlinks detached `link`, updating neighbors and `head`/`tail`; returns `true` if empty."] #[inline(always)] pub fn unlink_links<S>(&mut self, link: IntrusiveLink<K>, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> bool {
            if let Some(p) = K::from_link(link.prev) { if let Some(pl) = link_of(store, p) { pl.next = link.next; } } else { self.head = link.next; }
            if let Some(n) = K::from_link(link.next) { if let Some(nl) = link_of(store, n) { nl.prev = link.prev; } } else { self.tail = link.prev; }
            self.head == K::NONE
        }
        #[doc = "Splices all nodes of `other` onto the tail of `self` in O(1)."] #[inline(always)] pub fn append_list<S>(&mut self, other: Self, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
            let Some(oh) = K::from_link(other.head) else { return };
            if let Some(ot) = K::from_link(self.tail) { let _ = (link_of(store, ot).map(|tl| tl.next = other.head), link_of(store, oh).map(|hl| hl.prev = self.tail)); self.tail = other.tail; } else { *self = other; }
        }
    }
    /// 8-bucket (`0..=7`) O(1) RFC 9218 intrusive urgency queue with a non-empty bitmask.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct UrgencyBuckets<K: IntrusiveKey> { buckets: [IntrusiveList<K>; 8], mask: u8 }
    impl<K: IntrusiveKey> Default for UrgencyBuckets<K> { #[inline(always)] fn default() -> Self { Self::EMPTY } }
    impl<K: IntrusiveKey> UrgencyBuckets<K> {
        #[doc = "Empty 8-bucket urgency queue constant."] pub const EMPTY: Self = Self { buckets: [IntrusiveList::EMPTY; 8], mask: 0 };
        #[doc = "Returns the 8-bit non-empty bucket bitmask."] #[inline(always)] pub const fn mask(&self) -> u8 { self.mask }
        #[doc = "Returns the lowest-numbered (highest-priority) non-empty urgency bucket, if any."] #[inline(always)] pub fn highest_urgency(&self) -> Option<usize> { (self.mask != 0).then(|| self.mask.trailing_zeros() as usize) }
        #[doc = "Returns the head key of bucket `u`, if non-empty."] #[inline(always)] pub fn head(&self, u: usize) -> Option<K> { self.buckets[u].head() }
        #[doc = "Returns the tail key of bucket `u`, if non-empty."] #[inline(always)] pub fn tail(&self, u: usize) -> Option<K> { self.buckets[u].tail() }
        #[doc = "Returns the raw tail link handle of bucket `u`."] #[inline(always)] pub const fn tail_link(&self, u: usize) -> K::Link { self.buckets[u].tail_link() }
        #[doc = "Returns the head key of the highest-priority non-empty bucket, if any."] #[inline(always)] pub fn peek_highest(&self) -> Option<K> { self.buckets[self.highest_urgency()?].head() }
        #[doc = "Appends `key` to bucket `u` updating previous tail, sets bit `u`, and returns `key`'s new link."] #[inline(always)] pub fn link_tail<S>(&mut self, u: usize, key: K, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> IntrusiveLink<K> { self.mask |= 1u8 << u; self.buckets[u].link_tail(key, store, link_of) }
        #[doc = "Appends `key` to bucket `u` updating both `key` and previous tail, and sets bit `u`."] #[inline(always)] pub fn push_back<S>(&mut self, u: usize, key: K, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) { self.buckets[u].push_back(key, store, link_of); self.mask |= 1u8 << u; }
        #[doc = "Unlinks detached `link` from bucket `u`, clearing bit `u` if empty."] #[inline(always)] pub fn unlink_links<S>(&mut self, u: usize, link: IntrusiveLink<K>, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) { if self.buckets[u].unlink_links(link, store, link_of) { self.mask &= !(1u8 << u); } }
        #[doc = "Unlinks `key` from bucket `u`, resetting `key`'s link to [`IntrusiveLink::EMPTY`], and clears bit `u` if empty."] #[inline(always)] pub fn unlink<S>(&mut self, u: usize, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) { if let Some(l) = link_of(store, key) { let link = core::mem::replace(l, IntrusiveLink::EMPTY); self.unlink_links(u, link, store, link_of); } }
    }
}
