//! Alloc-backed HPACK/QPACK scratch (`FieldBlock`), dynamic table arena (`DynamicArena`), and DoS-resistant `IntMap`/`IntSet`/`BoundedIdSet`.

use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};

use crate::{
    bail_if,
    binary_http::ValidationProvenance,
    codec::{copy_short_inline, copy_short_padded, pack_prov, split_prefixed_string, unpack_prov16, StringCodecError, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD},
    huffman, impl_default, Header, Span,
};

const CLEAN_SPAN_NONE: Span = Span { off: u32::MAX, len: u32::MAX };
pub(crate) const INTMAP_EMPTY: u64 = u64::MAX;
impl_default!(FieldBlock => Self::new());
/// Mutable references to the inline storage of a [`FieldBlock`] when unspilled.
#[derive(Debug)]
pub struct FieldBlockInlineParts<'a> {
    #[doc = "Inline backing byte buffer (including 32-byte tail padding)."]
    pub buf: &'a mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
    #[doc = "Current used byte length in `buf`."]
    pub buf_len: &'a mut usize,
    #[doc = "Inline decoded [`Header`] span array."]
    pub headers: &'a mut [Header; FIELD_BLOCK_INLINE_HDRS],
    #[doc = "Current used header count in `headers`."]
    pub hdr_len: &'a mut usize,
    #[doc = "Packed 4x16 provenance bitmask for headers `0..16`."]
    pub prov_packed: &'a mut u64,
}
/// Entry metadata stored inside [`DynamicArena`]'s power-of-2 ring buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaEntry<M: Copy + Default> {
    #[doc = "Byte offset into the flat arena buffer."]
    pub off: u32,
    #[doc = "Name length in bytes."]
    pub name_len: u32,
    #[doc = "Value length in bytes."]
    pub val_len: u32,
    #[doc = "Protocol-specific metadata (e.g., HPACK `static_idx: u8` or QPACK `ref_count: u32`)."]
    pub meta: M,
}
#[derive(Debug)]
struct InlineSlab {
    buf: [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
    headers: [Header; FIELD_BLOCK_INLINE_HDRS],
}
/// Decoded header block with lazily allocated scratch slab (512B buffer + 24 headers) and heap spill.
#[derive(Debug)]
pub struct FieldBlock {
    inline: Option<Box<InlineSlab>>,
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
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
const _: () = assert!(core::mem::size_of::<FieldBlock>() <= 200);
impl Clone for FieldBlock {
    fn clone(&self) -> Self {
        let (need_buf, need_hdr) = (self.heap_buf.is_empty() && self.inline_buf_len > 0, self.heap_headers.is_empty() && self.inline_hdr_len > 0);
        let inline = if let Some(src) = self.inline.as_deref()
            && (need_buf || need_hdr)
        {
            let mut dst = Self::new_inline_slab();
            if need_buf {
                dst.buf[..self.inline_buf_len].copy_from_slice(&src.buf[..self.inline_buf_len]);
            }
            if need_hdr {
                dst.headers[..self.inline_hdr_len].copy_from_slice(&src.headers[..self.inline_hdr_len]);
            }
            Some(dst)
        } else {
            None
        };
        Self {
            inline,
            inline_buf_len: if need_buf { self.inline_buf_len } else { 0 },
            heap_buf: self.heap_buf.clone(),
            inline_hdr_len: if need_hdr { self.inline_hdr_len } else { 0 },
            heap_headers: self.heap_headers.clone(),
            inline_prov_packed: self.inline_prov_packed,
            static_name_mask: self.static_name_mask,
            static_val_mask: self.static_val_mask,
            non_forbidden_mask: self.non_forbidden_mask,
            pchar_val_mask: self.pchar_val_mask,
            never_indexed_mask: self.never_indexed_mask,
            never_indexed_extra: self.never_indexed_extra.clone(),
            last_clean_val: self.last_clean_val,
        }
    }
}
impl FieldBlock {
    #[doc = "Creates an empty [`FieldBlock`] with zero heap allocations."]
    #[inline]
    pub const fn new() -> Self {
        Self {
            inline: None,
            inline_buf_len: 0,
            heap_buf: Vec::new(),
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
    #[cold]
    #[inline(never)]
    fn new_inline_slab() -> Box<InlineSlab> {
        Box::new(InlineSlab { buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], headers: [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; FIELD_BLOCK_INLINE_HDRS] })
    }
    #[inline(always)]
    fn ensure_inline(&mut self) -> &mut InlineSlab {
        self.inline.get_or_insert_with(Self::new_inline_slab)
    }
    #[doc = "Clears stored bytes, headers, and provenance masks while retaining any heap capacity."]
    #[inline]
    pub fn clear(&mut self) {
        let had_hi = self.inline_hdr_len > 16 || !self.heap_headers.is_empty();
        (self.inline_buf_len, self.inline_hdr_len, self.inline_prov_packed, self.never_indexed_mask, self.last_clean_val) = (0, 0, 0, 0, CLEAN_SPAN_NONE);
        if had_hi {
            (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask) = (0, 0, 0, 0);
        }
        self.heap_buf.clear();
        self.heap_headers.clear();
        self.never_indexed_extra.clear();
    }
    #[doc = "Returns the contiguous backing byte buffer."]
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        if self.heap_buf.is_empty() {
            match self.inline.as_deref() {
                Some(s) => &s.buf[..self.inline_buf_len],
                None => &[],
            }
        } else {
            &self.heap_buf
        }
    }
    #[doc = "Returns the decoded [`Header`] span slice."]
    #[inline(always)]
    pub fn headers(&self) -> &[Header] {
        if self.heap_headers.is_empty() {
            match self.inline.as_deref() {
                Some(s) => &s.headers[..self.inline_hdr_len],
                None => &[],
            }
        } else {
            &self.heap_headers
        }
    }
    #[doc = "Returns the number of decoded headers."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        if self.heap_headers.is_empty() {
            self.inline_hdr_len
        } else {
            self.heap_headers.len()
        }
    }
    #[doc = "Returns `true` if no headers are stored."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[doc = "Returns static-table provenance bitmasks `(static_name_mask, static_val_mask)`."]
    #[inline(always)]
    pub const fn static_masks(&self) -> (u64, u64) {
        let p = self.inline_prov_packed;
        (self.static_name_mask | (p & 0xFFFF), self.static_val_mask | ((p >> 16) & 0xFFFF))
    }
    #[doc = "Returns full per-header validation provenance bitmasks."]
    #[inline(always)]
    pub const fn validation_provenance(&self) -> ValidationProvenance {
        let lo = unpack_prov16(self.inline_prov_packed);
        ValidationProvenance {
            valid_name: self.static_name_mask | lo.valid_name,
            valid_value: self.static_val_mask | lo.valid_value,
            non_forbidden: self.non_forbidden_mask | lo.non_forbidden,
            valid_pchar: self.pchar_val_mask | lo.valid_pchar,
        }
    }
    #[doc = "Returns `true` if the decoded header at `index` had the never-indexed flag set."]
    #[inline]
    pub fn is_never_indexed(&self, index: usize) -> bool {
        if index >= self.len() {
            false
        } else if index < 64 {
            (self.never_indexed_mask & (1u64 << index)) != 0
        } else {
            self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0)
        }
    }
    #[doc = "Returns `(name, value)` byte slices for header `index`."]
    #[inline]
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let (h, buf) = (self.headers().get(index)?, self.buffer());
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }
    #[doc = "Iterates over decoded `(name, value)` byte slices."]
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
    }
    #[doc = "Iterates over decoded `(name, value, never_indexed)` tuples."]
    #[inline]
    pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }
    #[cold]
    #[inline(never)]
    fn spill_buf(&mut self, extra: usize) {
        self.heap_buf.reserve(self.inline_buf_len + extra);
        if let Some(s) = self.inline.as_deref() {
            self.heap_buf.extend_from_slice(&s.buf[..self.inline_buf_len]);
        }
    }
    #[cold]
    #[inline(never)]
    fn spill_headers(&mut self) {
        self.heap_headers.reserve(FIELD_BLOCK_INLINE_HDRS * 2);
        if let Some(s) = self.inline.as_deref() {
            self.heap_headers.extend_from_slice(&s.headers[..self.inline_hdr_len]);
        }
    }
    #[cold]
    #[inline(never)]
    fn mark_never_indexed_extra(&mut self, idx: usize) {
        let (w, b) = ((idx - 64) >> 6, (idx - 64) & 63);
        if self.never_indexed_extra.len() <= w {
            self.never_indexed_extra.resize(w + 1, 0);
        }
        self.never_indexed_extra[w] |= 1u64 << b;
    }
    #[cold]
    #[inline(never)]
    fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
        if self.heap_buf.is_empty() {
            self.spill_buf(bytes.len());
        }
        let start = self.heap_buf.len();
        self.heap_buf.extend_from_slice(bytes);
        Span { off: start as u32, len: bytes.len() as u32 }
    }
    #[doc = "Appends raw bytes to the backing buffer, spilling to heap only if inline capacity is exceeded."]
    #[inline(always)]
    pub fn append_bytes(&mut self, bytes: &[u8]) -> Span {
        let (len, start) = (bytes.len(), self.inline_buf_len);
        if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF {
            copy_short_inline(&mut self.ensure_inline().buf[start..start + len], bytes);
            self.inline_buf_len = start + len;
            return Span { off: start as u32, len: len as u32 };
        }
        self.append_bytes_heap(bytes)
    }
    #[doc = "Appends `len` bytes from a 32-byte tail-padded buffer using branchless [`copy_short_padded`]."]
    #[inline(always)]
    pub fn append_bytes_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize) -> Span {
        let start = self.inline_buf_len;
        if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF {
            copy_short_padded(&mut self.ensure_inline().buf, start, src_padded, src_off, len);
            self.inline_buf_len = start + len;
            return Span { off: start as u32, len: len as u32 };
        }
        self.append_bytes_heap(&src_padded[src_off..src_off + len])
    }
    #[cold]
    #[inline(never)]
    fn set_prov_masks_hi(&mut self, i: usize, f: u8) {
        (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask, self.never_indexed_mask) = (
            self.static_name_mask | (u64::from((f & 1) != 0) << i),
            self.static_val_mask | (u64::from((f & 2) != 0) << i),
            self.non_forbidden_mask | (u64::from((f & 4) != 0) << i),
            self.pchar_val_mask | (u64::from((f & 8) != 0) << i),
            self.never_indexed_mask | (u64::from((f & 16) != 0) << i),
        );
    }
    #[inline(always)]
    fn set_prov_flags(&mut self, i: usize, f: u8) {
        if i < 16 {
            self.inline_prov_packed |= pack_prov(f) << i;
            self.never_indexed_mask |= (((f as u64) & 16) >> 4) << i;
        } else {
            self.set_prov_masks_hi(i, f);
        }
    }
    #[inline(always)]
    fn finish_inline_pair(&mut self, end: usize, i: usize, flags: u8) {
        (self.inline_buf_len, self.inline_hdr_len) = (end, i + 1);
        self.set_prov_flags(i, flags);
    }
    #[inline(always)]
    fn try_push_inline_pair(&mut self, name_len: usize, val_len: usize, flags: u8, write: impl FnOnce(&mut [u8], usize)) -> Option<Header> {
        let (start, i) = (self.inline_buf_len, self.inline_hdr_len);
        let total = name_len.checked_add(val_len)?;
        if (self.heap_buf.len() | self.heap_headers.len()) != 0 || start + total > FIELD_BLOCK_INLINE_BUF || i >= FIELD_BLOCK_INLINE_HDRS {
            return None;
        }
        let slab = self.ensure_inline();
        write(&mut slab.buf, start);
        let hdr = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: val_len as u32 } };
        slab.headers[i] = hdr;
        self.finish_inline_pair(start + total, i, flags);
        Some(hdr)
    }
    #[cold]
    #[inline(never)]
    fn push_span_header_slow(&mut self, hdr: Header, flags: u8) {
        if self.heap_headers.is_empty() {
            self.spill_headers();
        }
        let idx = self.heap_headers.len();
        self.heap_headers.push(hdr);
        if idx < 64 {
            self.set_prov_flags(idx, flags);
        } else if (flags & 16) != 0 {
            self.mark_never_indexed_extra(idx);
        }
    }
    #[doc = "Appends a pre-built [`Header`] span and updates provenance/never-indexed bitmasks from packed `PROV_*` `flags`."]
    #[inline(always)]
    pub fn push_span_header_flags(&mut self, hdr: Header, flags: u8) {
        let i = self.inline_hdr_len;
        if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
            self.ensure_inline().headers[i] = hdr;
            self.inline_hdr_len = i + 1;
            self.set_prov_flags(i, flags);
            return;
        }
        self.push_span_header_slow(hdr, flags);
    }
    #[doc = "Appends a pre-built [`Header`] span and updates full provenance and never-indexed bitmasks."]
    #[inline(always)]
    pub fn push_span_header_provenance(&mut self, hdr: Header, sn: bool, sv: bool, nf: bool, vp: bool, ni: bool) {
        self.push_span_header_flags(hdr, u8::from(sn) | (u8::from(sv) << 1) | (u8::from(nf) << 2) | (u8::from(vp) << 3) | (u8::from(ni) << 4));
    }
    #[doc = "Appends a pre-built [`Header`] span and updates static/never-indexed provenance masks."]
    #[inline(always)]
    pub fn push_span_header(&mut self, hdr: Header, sn: bool, sv: bool, ni: bool) {
        let clean_val = sv || {
            let c = hdr.value == self.last_clean_val;
            self.last_clean_val = CLEAN_SPAN_NONE;
            c
        };
        self.push_span_header_provenance(hdr, sn, clean_val, false, false, ni);
    }
    #[doc = "Appends a `(name, value)` pair with explicit static and never-indexed provenance flags."]
    #[inline(always)]
    pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], sn: bool, sv: bool, ni: bool) {
        let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
        self.push_span_header(Header { name: ns, value: vs }, sn, sv, ni);
    }
    #[cold]
    #[inline(never)]
    fn push_slow(&mut self, name: &[u8], value: &[u8]) {
        let hdr = Header { name: self.append_bytes(name), value: self.append_bytes(value) };
        self.push_span_header_flags(hdr, 0);
    }
    #[doc = "Appends a `(name, value)` pair with default (non-static, indexable) flags."]
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        if self
            .try_push_inline_pair(name.len(), value.len(), 0, |buf, start| {
                copy_short_inline(&mut buf[start..start + name.len()], name);
                copy_short_inline(&mut buf[start + name.len()..start + name.len() + value.len()], value);
            })
            .is_none()
        {
            self.push_slow(name, value);
        }
    }
    #[cold]
    #[inline(never)]
    fn push_packed_pair_slow(&mut self, pair: &[u8], name_len: usize, flags: u8) {
        let (vl, s) = (pair.len() - name_len, self.append_bytes(pair).off);
        self.push_span_header_flags(Header { name: Span { off: s, len: name_len as u32 }, value: Span { off: s + name_len as u32, len: vl as u32 } }, flags);
    }
    #[inline(always)]
    fn inline_parts_inner(&mut self, allocate: bool) -> Option<FieldBlockInlineParts<'_>> {
        if (self.heap_buf.len() | self.heap_headers.len()) != 0 {
            return None;
        }
        let slab = if allocate { self.inline.get_or_insert_with(Self::new_inline_slab) } else { self.inline.as_deref_mut()? };
        Some(FieldBlockInlineParts { buf: &mut slab.buf, buf_len: &mut self.inline_buf_len, headers: &mut slab.headers, hdr_len: &mut self.inline_hdr_len, prov_packed: &mut self.inline_prov_packed })
    }
    #[doc = "Returns mutable references to inline storage when neither buffer nor header list has spilled to heap."]
    #[inline(always)]
    pub fn inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        self.inline_parts_inner(true)
    }
    #[doc = "Returns mutable references to existing inline storage without allocating a new slab when neither buffer nor header list has spilled to heap."]
    #[inline(always)]
    pub fn try_inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        self.inline_parts_inner(false)
    }
    #[doc = "Prepares compact heap storage with `reserved_slots` leading placeholder header slots, avoiding eager inline-slab allocation."]
    #[inline]
    pub fn prepare_heap_with_reserved(&mut self, reserve_buf: usize, reserve_hdrs: usize, reserved_slots: usize) {
        (self.inline_buf_len, self.inline_hdr_len) = (0, 0);
        self.heap_buf.clear();
        self.heap_headers.clear();
        if self.heap_buf.capacity() < reserve_buf {
            self.heap_buf.reserve(reserve_buf);
        }
        let hdr_cap = reserve_hdrs.max(reserved_slots);
        if self.heap_headers.capacity() < hdr_cap {
            self.heap_headers.reserve(hdr_cap);
        }
        self.heap_headers.resize(reserved_slots, Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } });
    }
    #[doc = "Promotes `buf_len` bytes and `hdr_len` header spans (preserving leading reserved slots) from the inline slab to heap storage in a single pass."]
    #[cold]
    #[inline(never)]
    pub fn promote_inline_to_heap(&mut self, buf_len: usize, hdr_len: usize, extra_buf: usize, extra_hdrs: usize) {
        self.heap_buf.clear();
        self.heap_headers.clear();
        self.heap_buf.reserve(buf_len.saturating_add(extra_buf));
        self.heap_headers.reserve(hdr_len.saturating_add(extra_hdrs));
        if let Some(s) = self.inline.as_deref() {
            self.heap_buf.extend_from_slice(&s.buf[..buf_len]);
            self.heap_headers.extend_from_slice(&s.headers[..hdr_len]);
        }
        (self.inline_buf_len, self.inline_hdr_len) = (0, 0);
    }
    #[doc = "Returns mutable references to the heap byte buffer and header span vector."]
    #[inline(always)]
    pub fn heap_parts_mut(&mut self) -> (&mut Vec<u8>, &mut Vec<Header>) {
        (&mut self.heap_buf, &mut self.heap_headers)
    }
    #[doc = "Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer for an indexed header (never `never_indexed`)."]
    #[inline(always)]
    pub fn push_packed_pair_indexed(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
        self.push_packed_pair_padded(src_padded, src_off, len, name_len, flags & 0x0F);
    }
    #[doc = "Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer using branchless [`copy_short_padded`]."]
    #[inline(always)]
    pub fn push_packed_pair_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
        if self.try_push_inline_pair(name_len, len - name_len, flags, |buf, start| copy_short_padded(buf, start, src_padded, src_off, len)).is_none() {
            self.push_packed_pair_slow(&src_padded[src_off..src_off + len], name_len, flags);
        }
    }
    #[doc = "Appends a contiguous `pair` (`name || value`) split at `name_len` with provenance flags."]
    #[inline(always)]
    pub fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, sn: bool, sv: bool, ni: bool) {
        let flags = u8::from(sn) | (u8::from(sv) << 1) | (u8::from(ni) << 4);
        if self.try_push_inline_pair(name_len, pair.len() - name_len, flags, |buf, start| copy_short_inline(&mut buf[start..start + pair.len()], pair)).is_none() {
            self.push_packed_pair_slow(pair, name_len, flags);
        }
    }
    #[doc = "Appends `(name, val_prefix || value)` directly into the backing buffer."]
    #[inline]
    pub fn push_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Header {
        let ns = self.append_bytes(name);
        let vs = if val_prefix.is_empty() {
            self.append_bytes(value)
        } else {
            let (p, v) = (self.append_bytes(val_prefix), self.append_bytes(value));
            Span { off: p.off, len: p.len + v.len }
        };
        let hdr = Header { name: ns, value: vs };
        self.push_span_header(hdr, false, false, false);
        hdr
    }
    #[cold]
    #[inline(never)]
    fn push_lower_name_slow(&mut self, name: &[u8], value: &[u8]) -> Header {
        let ns = self.append_bytes(name);
        if self.heap_buf.is_empty() {
            if let Some(s) = self.inline.as_deref_mut() {
                s.buf[ns.as_range()].make_ascii_lowercase();
            }
        } else {
            self.heap_buf[ns.as_range()].make_ascii_lowercase();
        }
        let hdr = Header { name: ns, value: self.append_bytes(value) };
        self.push_span_header(hdr, false, false, false);
        hdr
    }
    #[doc = "Appends `(name.to_ascii_lowercase(), value)` directly into the backing buffer."]
    #[inline]
    pub fn push_lower_name(&mut self, name: &[u8], value: &[u8]) -> Header {
        if let Some(hdr) = self.try_push_inline_pair(name.len(), value.len(), 0, |buf, start| {
            for (d, &s) in buf[start..start + name.len()].iter_mut().zip(name) {
                *d = s.to_ascii_lowercase();
            }
            copy_short_inline(&mut buf[start + name.len()..start + name.len() + value.len()], value);
        }) {
            return hdr;
        }
        self.push_lower_name_slow(name, value)
    }
    #[inline(always)]
    fn decode_huffman_inline_at(&mut self, raw: &[u8], start: usize, max_add: usize) -> Result<(Span, u8), StringCodecError> {
        let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
        let (n, flags) = huffman::huffman_decode_slice_capped(raw, &mut self.ensure_inline().buf[start..], cap)?;
        self.inline_buf_len = start + n;
        Ok((Span { off: start as u32, len: n as u32 }, flags))
    }
    #[cold]
    #[inline(never)]
    fn decode_huffman_slow(&mut self, raw: &[u8], max_add: usize) -> Result<(Span, u8), StringCodecError> {
        let (max_possible, start) = (raw.len().saturating_mul(8) / 5, self.inline_buf_len);
        if self.heap_buf.is_empty() && start.saturating_add(max_possible.min(max_add)) <= FIELD_BLOCK_INLINE_BUF {
            return self.decode_huffman_inline_at(raw, start, max_add);
        }
        if self.heap_buf.is_empty() {
            self.spill_buf(max_possible.min(max_add));
        }
        let start = self.heap_buf.len();
        let flags = huffman::huffman_decode_with_flags(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
        Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, flags))
    }
    #[doc = "Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed, huffman_flags)`."]
    #[inline(always)]
    pub fn decode_string_with_flags<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), StringCodecError> {
        let (raw, end, is_huff) = split_prefixed_string(buf, PREFIX_BITS, H_BIT_MASK)?;
        if !is_huff {
            bail_if!(raw.len() > max_add, StringCodecError::TooLarge);
            return Ok((self.append_bytes(raw), end, 0));
        }
        let start = self.inline_buf_len;
        if self.heap_buf.is_empty() && raw.len() <= ((FIELD_BLOCK_INLINE_BUF - start) >> 1) {
            let (sp, fl) = self.decode_huffman_inline_at(raw, start, max_add)?;
            return Ok((sp, end, fl));
        }
        let (sp, fl) = self.decode_huffman_slow(raw, max_add)?;
        Ok((sp, end, fl))
    }
    #[doc = "Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed)`."]
    #[inline(always)]
    pub fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), StringCodecError> {
        let (sp, end, flags) = self.decode_string_with_flags::<PREFIX_BITS, H_BIT_MASK>(buf, max_add)?;
        if (flags & huffman::HUFF_FLAG_CLEAN_VALUE) != 0 {
            self.last_clean_val = sp;
        }
        Ok((sp, end))
    }
}
impl<M: Copy + Default> ArenaEntry<M> {
    /// Returns the RFC 7541/9204 entry size (`name_len + val_len + 32`).
    #[inline(always)]
    pub const fn size(self) -> usize {
        (self.name_len as usize) + (self.val_len as usize) + DYNAMIC_ENTRY_OVERHEAD
    }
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
    #[doc = "Creates an empty [`DynamicArena`] with `capacity` bytes."]
    #[inline]
    pub const fn new(capacity: usize) -> Self {
        Self { buf: Vec::new(), data_len: 0, entries: Vec::new(), head: 0, count: 0, size: 0, capacity, inserted: 0, dropped: 0 }
    }
    #[doc = "Returns the current byte size of resident entries (including 32-byte RFC overhead each)."]
    #[inline(always)]
    pub const fn size(&self) -> usize {
        self.size
    }
    #[doc = "Returns the active capacity in bytes."]
    #[inline(always)]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    #[doc = "Returns the number of resident entries."]
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.count
    }
    #[doc = "Returns `true` if no entries are resident."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    #[doc = "Returns the total number of entries ever inserted."]
    #[inline(always)]
    pub const fn insert_count(&self) -> u64 {
        self.inserted
    }
    #[doc = "Returns the total number of entries evicted."]
    #[inline(always)]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }
    #[doc = "Returns the active backing byte arena (excluding readable tail padding)."]
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        &self.buf[..self.data_len]
    }
    #[doc = "Returns the full backing byte arena including 32 bytes of readable tail padding."]
    #[inline(always)]
    pub fn padded_buffer(&self) -> &[u8] {
        if self.data_len == 0 {
            &[0u8; FIELD_BLOCK_INLINE_PAD]
        } else {
            &self.buf[..self.data_len + FIELD_BLOCK_INLINE_PAD]
        }
    }
    #[doc = "Returns raw ring-buffer parts `(entries, padded_buffer, head, count)` for hoisted tight-loop lookups."]
    #[inline(always)]
    pub fn ring_parts(&self) -> (&[ArenaEntry<M>], &[u8], usize, usize) {
        (&self.entries, self.padded_buffer(), self.head, self.count)
    }
    #[doc = "Returns raw ring-buffer metadata parts `(entries, head, count)` without touching the backing byte buffer."]
    #[inline(always)]
    pub fn entry_ring_parts(&self) -> (&[ArenaEntry<M>], usize, usize) {
        (&self.entries, self.head, self.count)
    }
    #[doc = "Updates `capacity` and evicts oldest entries until `size <= new_capacity`."]
    #[inline]
    pub fn set_capacity(&mut self, new_capacity: usize) {
        self.capacity = new_capacity;
        self.evict_to(new_capacity);
    }
    #[doc = "Clears all resident entries while keeping `capacity` and monotonic `inserted` count."]
    #[inline]
    pub fn clear(&mut self) {
        self.dropped += self.count as u64;
        (self.count, self.head, self.size, self.data_len) = (0, 0, 0, 0);
    }
    #[inline(always)]
    fn slice_entry(&self, e: ArenaEntry<M>) -> Option<(&[u8], &[u8])> {
        let (s, nl) = (e.off as usize, e.name_len as usize);
        let kv = self.buffer().get(s..s + nl + e.val_len as usize)?;
        Some((&kv[..nl], &kv[nl..]))
    }
    #[doc = "Looks up metadata by newest-first index (`0` = most recently inserted, HPACK style)."]
    #[inline(always)]
    pub fn get_newest_meta(&self, newest_idx: usize) -> Option<ArenaEntry<M>> {
        (newest_idx < self.count).then(|| self.entries[self.head.wrapping_add(self.count - 1 - newest_idx) & (self.entries.len() - 1)])
    }
    #[doc = "Looks up `(name, value)` by newest-first index (`0` = most recently inserted, HPACK style)."]
    #[inline]
    pub fn get_newest(&self, newest_idx: usize) -> Option<(&[u8], &[u8])> {
        self.slice_entry(self.get_newest_meta(newest_idx)?)
    }
    #[doc = "Looks up contiguous `(name_and_value, name_len, meta)` by newest-first index."]
    #[inline(always)]
    pub fn get_newest_packed(&self, newest_idx: usize) -> Option<(&[u8], usize, M)> {
        let e = self.get_newest_meta(newest_idx)?;
        let (s, nl) = (e.off as usize, e.name_len as usize);
        Some((&self.buf[s..s + nl + e.val_len as usize], nl, e.meta))
    }
    #[doc = "Looks up metadata by oldest-first relative index (`0` = oldest resident entry)."]
    #[inline(always)]
    pub fn get_oldest_meta(&self, oldest_idx: usize) -> Option<ArenaEntry<M>> {
        (oldest_idx < self.count).then(|| self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)])
    }
    #[doc = "Looks up metadata by monotonic absolute index (`dropped_count <= abs_idx < insert_count`, QPACK style)."]
    #[inline(always)]
    pub fn get_absolute_meta(&self, abs_idx: u64) -> Option<ArenaEntry<M>> {
        self.get_oldest_meta(usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?)
    }
    #[doc = "Looks up mutable metadata by monotonic absolute index (e.g. for QPACK `ref_count`)."]
    #[inline(always)]
    pub fn meta_mut_absolute(&mut self, abs_idx: u64) -> Option<&mut M> {
        let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?;
        if rel >= self.count {
            return None;
        }
        let slot = self.head.wrapping_add(rel) & (self.entries.len() - 1);
        Some(&mut self.entries[slot].meta)
    }
    #[doc = "Looks up `(name, value)` by monotonic absolute index."]
    #[inline]
    pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> {
        self.slice_entry(self.get_absolute_meta(abs_idx)?)
    }
    #[doc = "Looks up contiguous `(name_and_value, name_len, val_len)` by monotonic absolute index."]
    #[inline(always)]
    pub fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> {
        let e = self.get_absolute_meta(abs_idx)?;
        let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
        Some((&self.buf[s..s + nl + vl], nl, vl))
    }
    #[doc = "Iterates resident [`ArenaEntry`] items from oldest to newest."]
    #[inline]
    pub fn iter_oldest_to_newest(&self) -> impl Iterator<Item = ArenaEntry<M>> + '_ {
        let mask = self.entries.len().wrapping_sub(1);
        (0..self.count).map(move |i| self.entries[self.head.wrapping_add(i) & mask])
    }
    #[cold]
    #[inline(never)]
    fn grow_entries(&mut self) {
        let mut next = vec![ArenaEntry::<M>::default(); (self.entries.len() * 2).max(16)];
        if self.count > 0 {
            let tail = self.entries.len() - self.head;
            if tail >= self.count {
                next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]);
            } else {
                next[..tail].copy_from_slice(&self.entries[self.head..]);
                next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]);
            }
        }
        (self.entries, self.head) = (next, 0);
    }
    #[cold]
    #[inline(never)]
    fn ensure_buf_len(&mut self, needed: usize) {
        self.buf.resize(if self.buf.is_empty() { needed.max(self.capacity.min(512) + FIELD_BLOCK_INLINE_PAD) } else { needed.max(self.buf.len().saturating_mul(2)) }, 0);
    }
    #[cold]
    #[inline(never)]
    fn compact(&mut self, dead: usize) {
        self.buf.copy_within(dead..self.data_len, 0);
        self.data_len -= dead;
        let mask = self.entries.len() - 1;
        for i in 0..self.count {
            self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32;
        }
    }
    /// Evicts oldest entries until `self.size <= limit`, resetting the arena write cursor if empty.
    #[inline]
    pub fn evict_to(&mut self, limit: usize) {
        let _ = self.try_evict_to::<core::convert::Infallible>(limit, |_, _| Ok(true));
    }
    #[doc = "Fallibly validates oldest-to-newest entries via `can_evict(abs_idx, &meta)` before committing eviction to `limit`."]
    #[inline]
    pub fn try_evict_to<E>(&mut self, limit: usize, mut can_evict: impl FnMut(u64, &M) -> Result<bool, E>) -> Result<bool, E> {
        let (entries, mut head, mut count, mut size, mut dropped) = (self.entries.as_slice(), self.head, self.count, self.size, self.dropped);
        let mask = entries.len().wrapping_sub(1);
        while size > limit && count > 0 {
            let old = entries[head];
            if !can_evict(dropped, &old.meta)? {
                return Ok(false);
            }
            (head, count, size, dropped) = (head.wrapping_add(1) & mask, count - 1, size - old.size(), dropped + 1);
        }
        (self.head, self.count, self.size, self.dropped) = (head, count, size, dropped);
        if self.count == 0 {
            (self.data_len, self.head) = (0, 0);
        }
        Ok(true)
    }
    #[inline]
    fn push_entry(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize, meta: M) -> u64 {
        if self.count == self.entries.len() {
            self.grow_entries();
        }
        let slot = self.head.wrapping_add(self.count) & (self.entries.len() - 1);
        self.entries[slot] = ArenaEntry { off, name_len: name_len as u32, val_len: val_len as u32, meta };
        let abs = self.inserted;
        (self.count, self.size, self.inserted) = (self.count + 1, self.size + entry_size, abs + 1);
        abs
    }
    #[inline]
    fn project_eviction(&self, entry_size: usize) -> (usize, usize, usize, usize) {
        let (mut head, mut count, mut size) = (self.head, self.count, self.size);
        let target = self.capacity - entry_size;
        if size > target {
            let mask = self.entries.len() - 1;
            while count > 0 && size > target {
                size -= self.entries[head].size();
                head = head.wrapping_add(1) & mask;
                count -= 1;
            }
        }
        let proj_off = if count == 0 {
            0
        } else {
            let dead = self.entries[head].off as usize;
            if dead >= self.capacity.max(4096) {
                self.data_len - dead
            } else {
                self.data_len
            }
        };
        (head, count, size, proj_off)
    }
    #[inline]
    fn commit_eviction(&mut self, proj_head: usize, proj_count: usize, proj_size: usize) {
        if proj_count != self.count {
            self.dropped += (self.count - proj_count) as u64;
            (self.head, self.count, self.size) = (proj_head, proj_count, proj_size);
        }
    }
    #[inline]
    fn maybe_compact_head(&mut self) {
        let dead = self.entries[self.head].off as usize;
        if dead >= self.capacity.max(4096) {
            self.compact(dead);
        }
    }
    #[inline]
    fn prepare_insert(&mut self, name_len: usize, val_len: usize, clear_on_oversize: bool) -> Option<(usize, usize)> {
        let add = name_len.checked_add(val_len)?;
        let entry_size = add.checked_add(DYNAMIC_ENTRY_OVERHEAD)?;
        if entry_size > self.capacity {
            if clear_on_oversize {
                self.clear();
            }
            return None;
        }
        if u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() {
            return None;
        }
        let (proj_head, proj_count, proj_size, proj_off) = self.project_eviction(entry_size);
        if u32::try_from(proj_off).is_err() || proj_off.checked_add(add).and_then(|n| n.checked_add(FIELD_BLOCK_INLINE_PAD)).is_none() {
            return None;
        }
        self.commit_eviction(proj_head, proj_count, proj_size);
        if self.count == 0 {
            (self.data_len, self.head) = (0, 0);
        } else {
            self.maybe_compact_head();
        }
        let off = self.data_len;
        let needed = off + add + FIELD_BLOCK_INLINE_PAD;
        if needed > self.buf.len() {
            self.ensure_buf_len(needed);
        }
        Some((off, entry_size))
    }
    /// Inserts contiguous `pair` (`name || value`) split at `name_len` with `meta`, evicting oldest entries as needed.
    #[inline]
    pub fn insert_packed(&mut self, pair: &[u8], name_len: usize, meta: M, clear_on_oversize: bool) -> Option<u64> {
        let val_len = pair.len().checked_sub(name_len)?;
        let add = pair.len();
        let (off, entry_size) = self.prepare_insert(name_len, val_len, clear_on_oversize)?;
        copy_short_inline(&mut self.buf[off..off + add], pair);
        self.data_len = off + add;
        Some(self.push_entry(off as u32, name_len, val_len, entry_size, meta))
    }
    /// Inserts `(name, value)` with `meta`, evicting oldest entries as needed.
    #[inline]
    pub fn insert(&mut self, name: &[u8], value: &[u8], meta: M, clear_on_oversize: bool) -> Option<u64> {
        let (off, entry_size) = self.prepare_insert(name.len(), value.len(), clear_on_oversize)?;
        let add = name.len() + value.len();
        copy_short_inline(&mut self.buf[off..off + name.len()], name);
        copy_short_inline(&mut self.buf[off + name.len()..off + add], value);
        self.data_len = off + add;
        Some(self.push_entry(off as u32, name.len(), value.len(), entry_size, meta))
    }
    /// Inserts a new entry copying name (and optionally value) from an existing resident entry at encoder-relative index `rel_idx`.
    pub fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>, meta: M) -> Option<u64> {
        let src = self.get_absolute_meta(self.inserted.checked_sub(rel_idx.checked_add(1)?)?)?;
        let (name_len, val_len) = (src.name_len as usize, override_val.map_or(src.val_len as usize, <[u8]>::len));
        let add = name_len.checked_add(val_len)?;
        let entry_size = add.checked_add(DYNAMIC_ENTRY_OVERHEAD)?;
        if entry_size > self.capacity || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() {
            return None;
        }
        let (src_start, dst_off) = (src.off as usize, self.data_len);
        let needed = dst_off.checked_add(add)?.checked_add(FIELD_BLOCK_INLINE_PAD)?;
        let (proj_head, proj_count, proj_size, proj_new_off) = self.project_eviction(entry_size);
        let new_off_u32 = u32::try_from(proj_new_off).ok()?;
        if needed > self.buf.len() {
            self.ensure_buf_len(needed);
        }
        match override_val {
            Some(v) => {
                self.buf.copy_within(src_start..src_start + name_len, dst_off);
                copy_short_inline(&mut self.buf[dst_off + name_len..dst_off + add], v);
            }
            None => self.buf.copy_within(src_start..src_start + add, dst_off),
        }
        self.data_len = dst_off + add;
        self.commit_eviction(proj_head, proj_count, proj_size);
        if self.count == 0 {
            self.buf.copy_within(dst_off..dst_off + add, 0);
            (self.data_len, self.head) = (add, 0);
        } else {
            self.maybe_compact_head();
        }
        Some(self.push_entry(new_off_u32, name_len, val_len, entry_size, meta))
    }
}
#[inline(always)]
const fn int_bucket<const MIX: bool>(key: u64, seed: u64, mask: usize) -> usize {
    if MIX {
        (crate::wymix(key ^ seed, seed) as usize) & mask
    } else {
        (key as usize) & mask
    }
}
#[inline(always)]
pub(crate) fn find_empty_slot<const MIX: bool>(keys: &[u64], seed: u64, key: u64) -> usize {
    let (mask, mut i) = (keys.len() - 1, int_bucket::<MIX>(key, seed, keys.len() - 1));
    while keys[i] != INTMAP_EMPTY {
        i = (i + 1) & mask;
    }
    i
}
#[cold]
#[inline(never)]
fn rehash_keys_raw<const MIX: bool>(keys: &mut Vec<u64>, seed: &mut u64, on_move: &mut dyn FnMut(usize, usize)) {
    if *seed == 0 {
        *seed = crate::_swar::next_intmap_seed();
    }
    let s = *seed;
    let mut next_keys = vec![INTMAP_EMPTY; (keys.len() * 2).max(16)];
    for (old_i, &k) in keys.iter().enumerate() {
        if k != INTMAP_EMPTY {
            let new_i = find_empty_slot::<MIX>(&next_keys, s, k);
            next_keys[new_i] = k;
            on_move(old_i, new_i);
        }
    }
    *keys = next_keys;
}
#[inline(never)]
fn delete_at_raw<const MIX: bool>(keys: &mut [u64], len: &mut usize, seed: u64, i: usize, on_shift: &mut dyn FnMut(usize, usize)) {
    let mask = keys.len() - 1;
    let (mut hole, mut cur) = (i, (i + 1) & mask);
    (keys[i], *len) = (INTMAP_EMPTY, *len - 1);
    while keys[cur] != INTMAP_EMPTY {
        let k = keys[cur];
        let home = int_bucket::<MIX>(k, seed, mask);
        if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
            (keys[hole], keys[cur]) = (k, INTMAP_EMPTY);
            on_shift(hole, cur);
            hole = cur;
        }
        cur = (cur + 1) & mask;
    }
}
/// Unified cache-friendly O(1) open-addressed table (`keys` + parallel `vals`; ZST `V = ()` allocates zero value storage).
#[derive(Clone, Debug)]
pub(crate) struct KeyValTable<V, const MIX: bool = false> {
    pub(crate) keys: Vec<u64>,
    pub(crate) vals: Vec<V>,
    pub(crate) len: usize,
    pub(crate) seed: u64,
}
impl<V, const MIX: bool> Default for KeyValTable<V, MIX> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl<V, const MIX: bool> KeyValTable<V, MIX> {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { keys: Vec::new(), vals: Vec::new(), len: 0, seed: 0 }
    }
    #[inline(always)]
    pub(crate) const fn with_seed(seed: u64) -> Self {
        Self { keys: Vec::new(), vals: Vec::new(), len: 0, seed: crate::_swar::splitmix64(seed) | 1 }
    }
    #[inline(always)]
    pub(crate) const fn from_raw_seed(seed: u64) -> Self {
        Self { keys: Vec::new(), vals: Vec::new(), len: 0, seed }
    }
    #[inline]
    pub(crate) fn with_capacity_fill(min_cap: usize, seed: u64, init: V) -> Self
    where
        V: Clone,
    {
        let cap = min_cap.next_power_of_two().max(16);
        Self { keys: vec![INTMAP_EMPTY; cap], vals: vec![init; cap], len: 0, seed }
    }
    #[inline]
    pub(crate) fn with_capacity_with(min_cap: usize, seed: u64, mut init: impl FnMut() -> V) -> Self {
        let cap = min_cap.next_power_of_two().max(16);
        let mut s = if seed != 0 { crate::_swar::splitmix64(seed) | 1 } else { 0 };
        if s == 0 {
            s = crate::_swar::next_intmap_seed();
        }
        let mut vals = Vec::with_capacity(cap);
        vals.resize_with(cap, &mut init);
        Self { keys: vec![INTMAP_EMPTY; cap], vals, len: 0, seed: s }
    }
    #[inline(always)]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }
    #[inline(always)]
    pub(crate) const fn seed(&self) -> u64 {
        self.seed
    }
    #[inline(always)]
    pub(crate) fn capacity(&self) -> usize {
        self.keys.len()
    }
    #[inline(always)]
    pub(crate) fn ensure_seed(&mut self) -> u64 {
        if self.seed == 0 {
            self.seed = crate::_swar::next_intmap_seed();
        }
        self.seed
    }
    #[inline(always)]
    pub(crate) fn is_unallocated(&self) -> bool {
        self.keys.is_empty()
    }
    #[inline(always)]
    fn probe_raw(&self, key: u64, mut eq: impl FnMut(usize) -> bool) -> Option<(usize, bool)> {
        if self.keys.is_empty() {
            return None;
        }
        let (mask, mut i) = (self.keys.len() - 1, int_bucket::<MIX>(key, self.seed, self.keys.len() - 1));
        loop {
            let k = self.keys[i];
            if k == key && eq(i) {
                return Some((i, true));
            } else if k == INTMAP_EMPTY {
                return Some((i, false));
            }
            i = (i + 1) & mask;
        }
    }
    #[inline(always)]
    pub(crate) fn find_key(&self, key: u64) -> Option<usize> {
        self.probe_raw(key, |_| true).and_then(|(i, hit)| hit.then_some(i))
    }
    #[inline(always)]
    pub(crate) fn find_by(&self, key: u64, mut eq: impl FnMut(&V) -> bool) -> Option<usize> {
        let vals = &self.vals;
        self.probe_raw(key, |slot| eq(&vals[slot])).and_then(|(i, hit)| hit.then_some(i))
    }
    #[inline(always)]
    pub(crate) fn probe_insert_slot(&self, key: u64, eq: impl FnMut(usize) -> bool) -> Option<(usize, bool)> {
        self.probe_raw(key, eq).filter(|&(_, hit)| hit || (self.len + 1) * 4 <= self.keys.len() * 3)
    }
    #[inline(always)]
    pub(crate) fn rehash_keys(&mut self, mut on_move: impl FnMut(usize, usize)) {
        rehash_keys_raw::<MIX>(&mut self.keys, &mut self.seed, &mut on_move);
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn grow_fill(&mut self, empty: V)
    where
        V: Copy,
    {
        let mut next = vec![empty; (self.keys.len() * 2).max(16)];
        let old = &self.vals;
        rehash_keys_raw::<MIX>(&mut self.keys, &mut self.seed, &mut |old_i, new_i| next[new_i] = old[old_i]);
        self.vals = next;
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn grow_with(&mut self, mut empty: impl FnMut() -> V, mut move_val: impl FnMut(&mut V, usize, &mut [V])) {
        let new_cap = (self.keys.len() * 2).max(16);
        let mut next = Vec::with_capacity(new_cap);
        next.resize_with(new_cap, &mut empty);
        let old = &mut self.vals;
        rehash_keys_raw::<MIX>(&mut self.keys, &mut self.seed, &mut |old_i, new_i| move_val(&mut old[old_i], new_i, &mut next));
        self.vals = next;
    }
    #[inline(always)]
    fn probe_or_grow(&mut self, key: u64, mut eq: impl FnMut(&V) -> bool, grow: impl FnOnce(&mut Self)) -> (usize, bool) {
        let vals = &self.vals;
        if let Some(found) = self.probe_insert_slot(key, |s| eq(&vals[s])) {
            return found;
        }
        grow(self);
        (find_empty_slot::<MIX>(&self.keys, self.seed, key), false)
    }
    #[inline(always)]
    pub(crate) fn probe_or_grow_fill(&mut self, key: u64, empty: V, eq: impl FnMut(&V) -> bool) -> (usize, bool)
    where
        V: Copy,
    {
        self.probe_or_grow(key, eq, |s| s.grow_fill(empty))
    }
    #[inline(always)]
    pub(crate) fn probe_or_grow_with(&mut self, key: u64, empty: impl FnMut() -> V, move_val: impl FnMut(&mut V, usize, &mut [V]), eq: impl FnMut(&V) -> bool) -> (usize, bool) {
        self.probe_or_grow(key, eq, |s| s.grow_with(empty, move_val))
    }
    #[inline(always)]
    pub(crate) fn insert_new_fill(&mut self, key: u64, val: V, empty: V) -> usize
    where
        V: Copy,
    {
        let (slot, _) = self.probe_or_grow_fill(key, empty, |_| false);
        (self.keys[slot], self.vals[slot], self.len) = (key, val, self.len + 1);
        slot
    }
    #[inline(always)]
    pub(crate) fn delete_at(&mut self, bucket: usize, mut on_shift: impl FnMut(usize, usize)) {
        delete_at_raw::<MIX>(&mut self.keys, &mut self.len, self.seed, bucket, &mut on_shift);
    }
    #[inline(always)]
    pub(crate) fn delete_at_with_vals(&mut self, bucket: usize, mut on_shift: impl FnMut(&mut [V], usize, usize)) {
        let vals = &mut self.vals;
        delete_at_raw::<MIX>(&mut self.keys, &mut self.len, self.seed, bucket, &mut |dst, src| on_shift(vals, dst, src));
    }
    #[inline(always)]
    pub(crate) fn delete_at_copy(&mut self, bucket: usize)
    where
        V: Copy,
    {
        let vals = &mut self.vals;
        delete_at_raw::<MIX>(&mut self.keys, &mut self.len, self.seed, bucket, &mut |dst, src| vals[dst] = vals[src]);
    }
    #[inline(always)]
    pub(crate) fn delete_at_take(&mut self, bucket: usize)
    where
        V: Default,
    {
        let vals = &mut self.vals;
        delete_at_raw::<MIX>(&mut self.keys, &mut self.len, self.seed, bucket, &mut |dst, src| vals[dst] = core::mem::take(&mut vals[src]));
    }
    #[inline]
    pub(crate) fn clear_fill(&mut self, empty: V)
    where
        V: Copy,
    {
        if self.len > 0 {
            self.keys.fill(INTMAP_EMPTY);
            self.vals.fill(empty);
            self.len = 0;
        }
    }
}
/// Seeded open-addressed index table backed by [`KeyValTable<u32>`] mapping 64-bit hashes to `u32` entry indices.
#[derive(Clone, Debug)]
pub(crate) struct IndexTable {
    inner: KeyValTable<u32>,
}
impl IndexTable {
    #[inline(always)]
    const fn sanitize_key(h: u64) -> u64 {
        if h == INTMAP_EMPTY {
            0
        } else {
            h
        }
    }
    #[inline]
    pub(crate) fn new_seeded(seed: u64) -> Self {
        Self { inner: KeyValTable::from_raw_seed(seed) }
    }
    #[inline]
    pub(crate) fn with_capacity(min_cap: usize, seed: u64) -> Self {
        Self { inner: KeyValTable::with_capacity_fill(min_cap, seed, 0u32) }
    }
    #[inline(always)]
    pub(crate) const fn seed(&self) -> u64 {
        self.inner.seed()
    }
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_unallocated()
    }
    #[inline]
    pub(crate) fn find(&self, hash: u64, mut eq: impl FnMut(usize) -> bool) -> Option<usize> {
        let k = Self::sanitize_key(hash);
        self.inner.find_by(k, |&v| eq(v as usize)).map(|slot| self.inner.vals[slot] as usize)
    }
    #[inline]
    pub(crate) fn insert(&mut self, hash: u64, idx: usize, mut eq: impl FnMut(usize) -> bool) -> Result<usize, usize> {
        let k = Self::sanitize_key(hash);
        let (slot, existed) = self.inner.probe_or_grow_fill(k, 0u32, |&v| eq(v as usize));
        if existed {
            Ok(self.inner.vals[slot] as usize)
        } else {
            (self.inner.keys[slot], self.inner.vals[slot], self.inner.len) = (k, idx as u32, self.inner.len + 1);
            Err(idx)
        }
    }
}
/// Lazily allocated O(1) open-addressed integer map keyed by `u64` (per-instance keyed hashing, cache-line-compact key array, backward-shift deletion, zero tombstones).
#[derive(Clone, Debug)]
pub struct IntMap<V> {
    inner: KeyValTable<Option<V>, true>,
    max_val: Option<Box<V>>,
}
impl<V> Default for IntMap<V> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl<V> IntMap<V> {
    #[doc = "Creates an empty, lazily allocated [`IntMap`] (zero heap allocation until first insert; keyed per instance on first allocation)."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { inner: KeyValTable::new(), max_val: None }
    }
    #[doc = "Creates an empty, lazily allocated [`IntMap`] with an explicit hash `seed` (pass a CSPRNG-derived seed on `no_std` targets without ASLR handling untrusted input)."]
    #[inline(always)]
    pub const fn with_seed(seed: u64) -> Self {
        Self { inner: KeyValTable::with_seed(seed), max_val: None }
    }
    #[doc = "Returns the number of elements stored."]
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.inner.len
    }
    #[doc = "Returns `true` if empty."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.inner.len == 0
    }
    #[doc = "Returns the allocated hash-table slot capacity."]
    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }
    #[doc = "Clears all entries while retaining backing slot capacity."]
    #[inline]
    pub fn clear(&mut self) {
        if self.inner.len > 0 {
            if self.inner.len > usize::from(self.max_val.is_some()) {
                for (k, v) in self.inner.keys.iter_mut().zip(&mut self.inner.vals) {
                    if *k != INTMAP_EMPTY {
                        (*k, *v) = (INTMAP_EMPTY, None);
                    }
                }
            }
            (self.max_val, self.inner.len) = (None, 0);
        }
    }
    #[cold]
    #[inline(never)]
    fn insert_max(&mut self, value: V) -> Option<V> {
        match &mut self.max_val {
            Some(b) => Some(core::mem::replace(b, value)),
            None => {
                (self.max_val, self.inner.len) = (Some(Box::new(value)), self.inner.len + 1);
                None
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn remove_max(&mut self) -> Option<V> {
        let prev = self.max_val.take().map(|b| *b);
        if prev.is_some() {
            self.inner.len -= 1;
        }
        prev
    }
    #[doc = "Returns a shared reference to the value for `key`, if present."]
    #[inline(always)]
    pub fn get(&self, key: u64) -> Option<&V> {
        if self.inner.len == 0 {
            None
        } else if key == INTMAP_EMPTY {
            self.max_val.as_deref()
        } else {
            self.inner.find_key(key).and_then(|i| self.inner.vals.get(i)?.as_ref())
        }
    }
    #[doc = "Returns `true` if `key` is present in this map."]
    #[inline(always)]
    pub fn contains_key(&self, key: u64) -> bool {
        if self.inner.len == 0 {
            false
        } else if key == INTMAP_EMPTY {
            self.max_val.is_some()
        } else {
            self.inner.find_key(key).is_some()
        }
    }
    #[doc = "Returns a mutable reference to the value for `key`, if present."]
    #[inline(always)]
    pub fn get_mut(&mut self, key: u64) -> Option<&mut V> {
        if self.inner.len == 0 {
            None
        } else if key == INTMAP_EMPTY {
            self.max_val.as_deref_mut()
        } else {
            let i = self.inner.find_key(key)?;
            self.inner.vals.get_mut(i)?.as_mut()
        }
    }
    #[inline(always)]
    fn find_or_prepare_slot(&mut self, key: u64) -> (usize, bool) {
        self.inner.probe_or_grow_with(key, || None, |src, dst_i, dst| dst[dst_i] = src.take(), |_| true)
    }
    #[doc = "Inserts `(key, value)`, returning the previous value if `key` was already present."]
    #[inline]
    pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
        if key == INTMAP_EMPTY {
            return self.insert_max(value);
        }
        let (i, existed) = self.find_or_prepare_slot(key);
        if existed {
            return self.inner.vals[i].replace(value);
        }
        (self.inner.keys[i], self.inner.vals[i], self.inner.len) = (key, Some(value), self.inner.len + 1);
        None
    }
    #[doc = "Returns a mutable reference to the entry for `key`, inserting `f()` if absent."]
    #[inline]
    pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: u64, f: F) -> &mut V {
        if key == INTMAP_EMPTY {
            if self.max_val.is_none() {
                let val = Box::new(f());
                self.inner.len += 1;
                return self.max_val.insert(val);
            }
            return self.max_val.get_or_insert_with(|| Box::new(f()));
        }
        let (i, existed) = self.find_or_prepare_slot(key);
        if !existed {
            let val = f();
            (self.inner.keys[i], self.inner.len) = (key, self.inner.len + 1);
            return self.inner.vals[i].insert(val);
        }
        self.inner.vals[i].get_or_insert_with(f)
    }
    #[doc = "Removes `key` using backward-shift deletion (zero tombstones), returning its value if present."]
    #[inline]
    pub fn remove(&mut self, key: u64) -> Option<V> {
        if key == INTMAP_EMPTY {
            return self.remove_max();
        }
        let i = self.inner.find_key(key)?;
        let removed = self.inner.vals[i].take();
        self.inner.delete_at_take(i);
        removed
    }
    #[doc = "Visits every `(key, &mut value)` entry in arbitrary order."]
    #[inline]
    pub fn for_each_mut(&mut self, mut f: impl FnMut(u64, &mut V)) {
        let _ = self.try_for_each_mut::<core::convert::Infallible>(|k, v| {
            f(k, v);
            Ok(())
        });
    }
    #[doc = "Fallibly visits every `(key, &mut value)` entry in arbitrary order."]
    #[inline]
    pub fn try_for_each_mut<E>(&mut self, mut f: impl FnMut(u64, &mut V) -> Result<(), E>) -> Result<(), E> {
        if self.inner.len == 0 {
            return Ok(());
        }
        let has_max = self.max_val.is_some();
        if let Some(v) = self.max_val.as_deref_mut() {
            f(INTMAP_EMPTY, v)?;
        }
        if self.inner.len > usize::from(has_max) {
            for (&k, v) in self.inner.keys.iter().zip(&mut self.inner.vals) {
                if k != INTMAP_EMPTY
                    && let Some(val) = v.as_mut()
                {
                    f(k, val)?;
                }
            }
        }
        Ok(())
    }
    #[doc = "Iterates over all `(key, &value)` entries in arbitrary order."]
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (u64, &V)> {
        self.max_val.as_deref().into_iter().map(|v| (INTMAP_EMPTY, v)).chain(self.inner.keys.iter().zip(&self.inner.vals).filter_map(|(&k, v)| (k != INTMAP_EMPTY).then_some(v.as_ref()).flatten().map(|val| (k, val))))
    }
}
/// Lazily allocated O(1) open-addressed integer set keyed by `u64` (zero value-array allocation via ZST `KeyValTable<(), true>`).
#[derive(Clone, Debug, Default)]
pub struct IntSet {
    inner: KeyValTable<(), true>,
    has_max: bool,
}
impl IntSet {
    #[doc = "Creates an empty [`IntSet`]."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { inner: KeyValTable::new(), has_max: false }
    }
    #[doc = "Creates an empty [`IntSet`] with an explicit hash `seed` (pass a CSPRNG-derived seed on `no_std` targets without ASLR handling untrusted input)."]
    #[inline(always)]
    pub const fn with_seed(seed: u64) -> Self {
        Self { inner: KeyValTable::with_seed(seed), has_max: false }
    }
    #[doc = "Returns the number of elements stored."]
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.inner.len
    }
    #[doc = "Returns `true` if empty."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.inner.len == 0
    }
    #[doc = "Returns the allocated hash-table slot capacity."]
    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }
    #[doc = "Clears all keys while retaining backing slot capacity."]
    #[inline]
    pub fn clear(&mut self) {
        if self.inner.len > 0 {
            if self.inner.len > usize::from(self.has_max) {
                self.inner.keys.fill(INTMAP_EMPTY);
            }
            (self.has_max, self.inner.len) = (false, 0);
        }
    }
    #[doc = "Returns `true` if `key` is in this set."]
    #[inline(always)]
    pub fn contains(&self, key: u64) -> bool {
        if self.inner.len == 0 {
            false
        } else if key == INTMAP_EMPTY {
            self.has_max
        } else {
            self.inner.find_key(key).is_some()
        }
    }
    #[doc = "Inserts `key`, returning `true` if it was newly added."]
    #[inline]
    pub fn insert(&mut self, key: u64) -> bool {
        if key == INTMAP_EMPTY {
            if self.has_max {
                return false;
            }
            (self.has_max, self.inner.len) = (true, self.inner.len + 1);
            return true;
        }
        let i = match self.inner.probe_insert_slot(key, |_| true) {
            Some((_, true)) => return false,
            Some((slot, false)) => slot,
            None => {
                self.inner.rehash_keys(|_, _| {});
                find_empty_slot::<true>(&self.inner.keys, self.inner.seed, key)
            }
        };
        (self.inner.keys[i], self.inner.len) = (key, self.inner.len + 1);
        true
    }
    #[doc = "Removes `key`, returning `true` if it was present."]
    #[inline]
    pub fn remove(&mut self, key: u64) -> bool {
        if key == INTMAP_EMPTY {
            if !self.has_max {
                return false;
            }
            (self.has_max, self.inner.len) = (false, self.inner.len - 1);
            return true;
        }
        let Some(i) = self.inner.find_key(key) else { return false };
        self.inner.delete_at(i, |_, _| {});
        true
    }
}
/// Bounded O(1) integer set with FIFO ring eviction and optional O(1) monotonic watermark compaction.
#[derive(Clone, Debug, Default)]
pub struct BoundedIdSet {
    contiguous_below: u64,
    queue: VecDeque<u64>,
    set: IntSet,
}
impl BoundedIdSet {
    #[doc = "Creates an empty [`BoundedIdSet`]."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { contiguous_below: 0, queue: VecDeque::new(), set: IntSet::new() }
    }
    #[doc = "Creates an empty [`BoundedIdSet`] with an explicit hash `seed` (pass a CSPRNG-derived seed on `no_std` targets without ASLR handling untrusted input)."]
    #[inline(always)]
    pub const fn with_seed(seed: u64) -> Self {
        Self { contiguous_below: 0, queue: VecDeque::new(), set: IntSet::with_seed(seed) }
    }
    #[doc = "Returns the number of explicitly tracked IDs above the contiguous watermark."]
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.set.len()
    }
    #[doc = "Returns `true` if no IDs are explicitly tracked above the contiguous watermark."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
    #[doc = "Returns the exclusive monotonic watermark below which all IDs are compacted."]
    #[inline(always)]
    pub const fn contiguous_below(&self) -> u64 {
        self.contiguous_below
    }
    #[doc = "Returns `true` if `id` is present in this set (either below the watermark or explicitly stored)."]
    #[inline(always)]
    pub fn contains(&self, id: u64) -> bool {
        id < self.contiguous_below || self.set.contains(id)
    }
    #[doc = "Clears all tracked IDs and resets the monotonic watermark while retaining allocated capacity."]
    #[inline]
    pub fn clear(&mut self) {
        self.contiguous_below = 0;
        self.queue.clear();
        self.set.clear();
    }
    #[inline(always)]
    fn trim_queue(&mut self) {
        if self.set.is_empty() {
            self.queue.clear();
        } else {
            while self.queue.front().is_some_and(|&f| !self.set.contains(f)) {
                self.queue.pop_front();
            }
        }
    }
    #[doc = "Removes an explicitly stored `id` above the watermark in O(1), returning `true` if it was present."]
    #[inline]
    pub fn remove(&mut self, id: u64) -> bool {
        let r = self.set.remove(id);
        if r {
            self.trim_queue();
        }
        r
    }
    #[doc = "Retains only explicitly stored IDs matching `keep`, keeping the FIFO eviction queue synchronized."]
    #[inline]
    pub fn retain(&mut self, mut keep: impl FnMut(u64) -> bool) {
        self.queue.retain(|&id| {
            if !self.set.contains(id) {
                false
            } else if keep(id) {
                true
            } else {
                self.set.remove(id);
                false
            }
        });
    }
    #[doc = "Inserts `id` with O(1) FIFO eviction when `len >= cap`, returning `true` if `id` was newly added."]
    #[inline]
    pub fn insert(&mut self, id: u64, cap: usize) -> bool {
        if cap == 0 || id < self.contiguous_below || !self.set.insert(id) {
            return false;
        }
        self.queue.push_back(id);
        while self.set.len() > cap {
            if let Some(old) = self.queue.pop_front() {
                self.set.remove(old);
            } else {
                break;
            }
        }
        if self.queue.len() > cap.max(16).saturating_mul(2) {
            self.queue.retain(|&x| self.set.contains(x));
        }
        true
    }
    #[doc = "Inserts `id` with O(1) sequential `contiguous_below` watermark compaction and bounded FIFO tracking for out-of-order IDs above the watermark."]
    #[inline]
    pub fn insert_monotonic(&mut self, id: u64, cap: usize) -> bool {
        if id < self.contiguous_below {
            return false;
        }
        if id == self.contiguous_below && id < u64::MAX {
            self.contiguous_below += 1;
            if !self.set.is_empty() {
                while self.contiguous_below < u64::MAX && self.set.remove(self.contiguous_below) {
                    self.contiguous_below += 1;
                }
                self.trim_queue();
            }
            return true;
        }
        self.insert(id, cap)
    }
}
/// Key/link handle representation for zero-overhead intrusive doubly-linked lists (`u32` uses `u32::MAX` sentinel; `u64` uses `Option<u64>`).
pub trait IntrusiveKey: Copy + Eq {
    #[doc = "Stored link handle type."]
    type Link: Copy + Eq + core::fmt::Debug;
    #[doc = "Empty link sentinel."]
    const NONE: Self::Link;
    #[doc = "Wraps a key into a non-empty link handle."]
    fn to_link(self) -> Self::Link;
    #[doc = "Unwraps a link handle, returning `None` if empty."]
    fn from_link(link: Self::Link) -> Option<Self>;
}
impl IntrusiveKey for u32 {
    type Link = u32;
    const NONE: u32 = u32::MAX;
    #[inline(always)]
    fn to_link(self) -> u32 {
        self
    }
    #[inline(always)]
    fn from_link(link: u32) -> Option<u32> {
        (link != u32::MAX).then_some(link)
    }
}
impl IntrusiveKey for u64 {
    type Link = Option<u64>;
    const NONE: Option<u64> = None;
    #[inline(always)]
    fn to_link(self) -> Option<u64> {
        Some(self)
    }
    #[inline(always)]
    fn from_link(link: Option<u64>) -> Option<u64> {
        link
    }
}
/// Intrusive doubly-linked node pointers for key type `K`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntrusiveLink<K: IntrusiveKey> {
    #[doc = "Previous node link or `K::NONE`."]
    pub prev: K::Link,
    #[doc = "Next node link or `K::NONE`."]
    pub next: K::Link,
}
impl<K: IntrusiveKey> IntrusiveLink<K> {
    #[doc = "Unlinked empty link pair."]
    pub const EMPTY: Self = Self { prev: K::NONE, next: K::NONE };
}
impl<K: IntrusiveKey> Default for IntrusiveLink<K> {
    #[inline(always)]
    fn default() -> Self {
        Self::EMPTY
    }
}
/// O(1) intrusive doubly-linked list head/tail pair for key type `K`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntrusiveList<K: IntrusiveKey> {
    head: K::Link,
    tail: K::Link,
}
impl<K: IntrusiveKey> Default for IntrusiveList<K> {
    #[inline(always)]
    fn default() -> Self {
        Self::EMPTY
    }
}
impl<K: IntrusiveKey> IntrusiveList<K> {
    #[doc = "Empty list constant."]
    pub const EMPTY: Self = Self { head: K::NONE, tail: K::NONE };
    #[inline(always)]
    pub(crate) const fn from_raw(head: K::Link, tail: K::Link) -> Self {
        Self { head, tail }
    }
    #[doc = "Returns the head key, if non-empty."]
    #[inline(always)]
    pub fn head(&self) -> Option<K> {
        K::from_link(self.head)
    }
    #[doc = "Returns the tail key, if non-empty."]
    #[inline(always)]
    pub fn tail(&self) -> Option<K> {
        K::from_link(self.tail)
    }
    #[doc = "Returns the raw tail link handle (`K::NONE` if empty)."]
    #[inline(always)]
    pub const fn tail_link(&self) -> K::Link {
        self.tail
    }
    #[doc = "Appends `key` at the tail, updating previous tail via `link_of`, and returns `key`'s new [`IntrusiveLink`]."]
    #[inline(always)]
    pub fn link_tail<S: ?Sized>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> IntrusiveLink<K> {
        let (old_tail, k) = (self.tail, key.to_link());
        if let Some(t) = K::from_link(old_tail) {
            if let Some(tl) = link_of(store, t) {
                tl.next = k;
            }
        } else {
            self.head = k;
        }
        self.tail = k;
        IntrusiveLink { prev: old_tail, next: K::NONE }
    }
    #[doc = "Appends `key` at the tail, updating both `key` and previous tail via `link_of`."]
    #[inline(always)]
    pub fn push_back<S: ?Sized>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        let l = self.link_tail(key, store, &mut link_of);
        if let Some(n) = link_of(store, key) {
            *n = l;
        }
    }
    #[doc = "Unlinks detached `link`, updating neighbors and `head`/`tail`; returns `true` if empty."]
    #[inline]
    pub fn unlink_links<S: ?Sized>(&mut self, link: IntrusiveLink<K>, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> bool {
        if let Some(p) = K::from_link(link.prev) {
            if let Some(pl) = link_of(store, p) {
                pl.next = link.next;
            }
        } else {
            self.head = link.next;
        }
        if let Some(n) = K::from_link(link.next) {
            if let Some(nl) = link_of(store, n) {
                nl.prev = link.prev;
            }
        } else {
            self.tail = link.prev;
        }
        self.head == K::NONE
    }
    #[doc = "Returns `true` if the list is empty."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.head == K::NONE
    }
    #[doc = "Prepends `key` at the head, updating both `key` and previous head via `link_of`."]
    #[inline(always)]
    pub fn push_front<S: ?Sized>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        let (old_head, k) = (self.head, key.to_link());
        if let Some(h) = K::from_link(old_head) {
            if let Some(hl) = link_of(store, h) {
                hl.prev = k;
            }
        } else {
            self.tail = k;
        }
        self.head = k;
        if let Some(n) = link_of(store, key) {
            *n = IntrusiveLink { prev: K::NONE, next: old_head };
        }
    }
    #[doc = "Detaches `key` from this list (resetting its link to [`IntrusiveLink::EMPTY`]) and returns `true` if the list is now empty."]
    #[inline]
    pub fn unlink<S: ?Sized>(&mut self, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> bool {
        let Some(node_link) = link_of(store, key) else {
            return self.head == K::NONE;
        };
        let link = *node_link;
        *node_link = IntrusiveLink::EMPTY;
        self.unlink_links(link, store, link_of)
    }
    #[doc = "Inserts `key` immediately after `after` (or at the head when `after` is `None`), updating neighbors and `key` via `link_of`."]
    #[inline]
    pub(crate) fn insert_after<S: ?Sized>(&mut self, after: Option<K>, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        let Some(prev_key) = after else {
            self.push_front(key, store, link_of);
            return;
        };
        if self.tail == prev_key.to_link() {
            self.push_back(key, store, link_of);
            return;
        }
        let (prev_link, k) = (prev_key.to_link(), key.to_link());
        let next_link = link_of(store, prev_key).map_or(K::NONE, |pl| {
            let nl = pl.next;
            pl.next = k;
            nl
        });
        if let Some(n) = K::from_link(next_link) {
            if let Some(nl) = link_of(store, n) {
                nl.prev = k;
            }
        } else {
            self.tail = k;
        }
        if let Some(kl) = link_of(store, key) {
            *kl = IntrusiveLink { prev: prev_link, next: next_link };
        }
    }
    #[doc = "Splices all nodes of `other` onto the tail of `self` in O(1)."]
    #[inline(always)]
    pub fn append_list<S: ?Sized>(&mut self, other: Self, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        let Some(oh) = K::from_link(other.head) else { return };
        if let Some(ot) = K::from_link(self.tail) {
            let _ = (link_of(store, ot).map(|tl| tl.next = other.head), link_of(store, oh).map(|hl| hl.prev = self.tail));
            self.tail = other.tail;
        } else {
            *self = other;
        }
    }
}
/// Reusable `u32`-indexed free-list slab backed by `Vec<Option<T>>` + `Vec<u32>`.
#[derive(Clone, Debug)]
pub(crate) struct IndexedSlab<T> {
    slots: Vec<Option<T>>,
    free: Vec<u32>,
}
impl<T> IndexedSlab<T> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self { slots: Vec::new(), free: Vec::new() }
    }
    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> Option<&T> {
        self.slots.get(idx as usize)?.as_ref()
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        self.slots.get_mut(idx as usize)?.as_mut()
    }
    #[inline(always)]
    pub(crate) fn alloc(&mut self, value: T) -> u32 {
        if let Some(idx) = self.free.pop() {
            if let Some(cell) = self.slots.get_mut(idx as usize) {
                *cell = Some(value);
            }
            idx
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Some(value));
            idx
        }
    }
    #[inline(always)]
    pub(crate) fn take(&mut self, idx: u32) -> Option<T> {
        let val = self.slots.get_mut(idx as usize)?.take()?;
        self.free.push(idx);
        Some(val)
    }
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.slots.clear();
        self.free.clear();
    }
}

pub use crate::proto_shared::{
    alloc_boxed_cold, alloc_boxed_slice_cold, get_or_alloc_boxed, normalize_stream_seed, slot_mul_from_seed, CursorBuf, Lru4, Lru4ArenaSlot, Lru4SectionArena, PendingRecheckAction, SchedState, SeededDirectDir,
    SlabPriorityScheduler, StreamSelectAction, UrgencyBuckets,
};
