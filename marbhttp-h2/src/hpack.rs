//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table.

use alloc::boxed::Box;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H2Error;
use crate::huffman::{huffman_decode, huffman_encode, huffman_encode_shorter, huffman_encoded_len};

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = 32;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

#[inline(always)]
const fn static_name_slot(name: &[u8]) -> usize {
    let len = name.len();
    let h = ((name[0] as u32) | ((name[1] as u32) << 8) | ((name[len - 2] as u32) << 16) | ((name[len - 1] as u32) << 24)) ^ ((len as u32) << 5);
    ((h.wrapping_mul(1429) >> 14) & 127) as usize
}

/// Zero-collision compile-time perfect hash table mapping non-pseudo static names to 1-based indices `15..=61`.
const STATIC_NAME_HASH: [u8; 128] = {
    let (mut t, mut i) = ([0u8; 128], 14usize);
    while i < STATIC_TABLE.len() {
        let slot = static_name_slot(STATIC_TABLE[i].0);
        assert!(t[slot] == 0);
        t[slot] = (i + 1) as u8;
        i += 1;
    }
    t
};

/// Fast O(1) static table lookup returning `(1_based_index, exact_value_match)`.
#[inline(always)]
fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    }
    if name[0] == b':' {
        return match name.len() {
            5 if name == b":path" => Some(if value == b"/" {
                (4, true)
            } else if value == b"/index.html" {
                (5, true)
            } else {
                (4, false)
            }),
            7 => match name[1] {
                b'm' if name == b":method" => Some(if value == b"GET" {
                    (2, true)
                } else if value == b"POST" {
                    (3, true)
                } else {
                    (2, false)
                }),
                b's' if name == b":scheme" => Some(if value == b"http" {
                    (6, true)
                } else if value == b"https" {
                    (7, true)
                } else {
                    (6, false)
                }),
                b's' if name == b":status" => Some(match value {
                    b"200" => (8, true),
                    b"204" => (9, true),
                    b"206" => (10, true),
                    b"304" => (11, true),
                    b"400" => (12, true),
                    b"404" => (13, true),
                    b"500" => (14, true),
                    _ => (8, false),
                }),
                _ => None,
            },
            10 if name == b":authority" => Some((1, value.is_empty())),
            _ => None,
        };
    }
    let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
    if idx != 0 && STATIC_TABLE[idx - 1].0 == name {
        return Some((idx, if idx == 16 { value == b"gzip, deflate" } else { value.is_empty() }));
    }
    None
}

const STATIC_ARENA_LEN: usize = {
    let (mut sum, mut i) = (0usize, 0usize);
    while i < STATIC_TABLE.len() {
        sum += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len();
        i += 1;
    }
    sum
};

const STATIC_PACKED: ([u8; STATIC_ARENA_LEN], [(u16, u8, u8); 62]) = {
    let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN], [(0u16, 0u8, 0u8); 62], 0usize, 0usize);
    while i < STATIC_TABLE.len() {
        let (k, v) = STATIC_TABLE[i];
        let mut j = 0usize;
        while j < k.len() {
            buf[off + j] = k[j];
            j += 1;
        }
        let mut m = 0usize;
        while m < v.len() {
            buf[off + k.len() + m] = v[m];
            m += 1;
        }
        let total = k.len() + v.len();
        meta[i + 1] = (off as u16, k.len() as u8, total as u8);
        off += total;
        i += 1;
    }
    (buf, meta)
};

#[cold]
#[inline(never)]
fn decode_int_multi(buf: &[u8], initial: usize) -> Result<(usize, usize), H2Error> {
    let (mut value, mut shift, mut idx) = (initial, 0u32, 1usize);
    loop {
        let &b = buf.get(idx).ok_or(H2Error::CompressionError)?;
        idx += 1;
        ensure!(shift < usize::BITS, H2Error::IntegerOverflow);
        let chunk = ((b & 0x7F) as usize).checked_shl(shift).ok_or(H2Error::IntegerOverflow)?;
        ensure!((chunk >> shift) == (b & 0x7F) as usize, H2Error::IntegerOverflow);
        value = value.checked_add(chunk).ok_or(H2Error::IntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok((value, idx));
        }
        shift += 7;
    }
}

/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let &first = buf.first().ok_or(H2Error::CompressionError)?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let initial = (first & mask) as usize;
    if initial < mask as usize {
        Ok((initial, 1))
    } else {
        decode_int_multi(buf, initial)
    }
}

/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
#[inline]
pub fn encode_int(mut value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = ((1u16 << prefix_bits) - 1) as usize;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 0x80 {
        out.push(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DynEntryMeta {
    off: u32,
    name_len: u32,
    val_len: u32,
    static_idx: u8,
}

impl DynEntryMeta {
    const EMPTY: Self = Self { off: 0, name_len: 0, val_len: 0, static_idx: 0 };

    #[inline(always)]
    const fn size(self) -> usize {
        (self.name_len as usize) + (self.val_len as usize) + HPACK_ENTRY_OVERHEAD
    }
}

/// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction
/// with zero per-entry heap allocations and O(1) power-of-2 ring-buffer indexing.
#[derive(Clone, Debug)]
pub struct DynamicTable {
    buf: Vec<u8>,
    entries: Vec<DynEntryMeta>,
    head: usize,
    count: usize,
    size: usize,
    max_size: usize,
    inserted: u64,
}

impl DynamicTable {
    /// Creates an empty dynamic table with `max_size` bytes.
    pub fn new(max_size: usize) -> Self {
        Self { buf: Vec::new(), entries: Vec::new(), head: 0, count: 0, size: 0, max_size, inserted: 0 }
    }

    pub_getters! {
        #[inline] size(&self) -> usize => self.size, "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] max_size(&self) -> usize => self.max_size, "Current maximum byte capacity.";
        #[inline] len(&self) -> usize => self.count, "Number of entries currently stored.";
        #[inline] is_empty(&self) -> bool => self.count == 0, "Returns `true` if the dynamic table contains no entries.";
    }

    #[inline(always)]
    fn get_meta(&self, dyn_index: usize) -> Option<DynEntryMeta> {
        if dyn_index >= self.count {
            return None;
        }
        Some(self.entries[self.head.wrapping_add(dyn_index) & (self.entries.len() - 1)])
    }

    /// Looks up a 0-based dynamic entry (0 is the most recently inserted entry).
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        let e = self.get_meta(dyn_index)?;
        let (start, nlen) = (e.off as usize, e.name_len as usize);
        let kv = self.buf.get(start..start + nlen + e.val_len as usize)?;
        Some((&kv[..nlen], &kv[nlen..]))
    }

    #[inline(always)]
    fn get_contiguous(&self, dyn_index: usize) -> Option<(&[u8], usize)> {
        let e = self.get_meta(dyn_index)?;
        let (start, nlen) = (e.off as usize, e.name_len as usize);
        Some((&self.buf[start..start + nlen + e.val_len as usize], nlen))
    }

    #[inline(always)]
    fn get_meta_by_seq(&self, seq: u32) -> Option<(usize, DynEntryMeta)> {
        if seq == 0 {
            return None;
        }
        let dyn_idx = (self.inserted as u32).wrapping_sub(seq) as usize;
        self.get_meta(dyn_idx).map(|e| (STATIC_TABLE.len() + 1 + dyn_idx, e))
    }

    /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
    pub fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict_to(new_max);
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        self.insert_parts(name, value, name.len(), value.len(), 0);
    }

    #[cold]
    fn grow_entries(&mut self) {
        let new_cap = (self.entries.len() * 2).max(16);
        let mut next = alloc::vec![DynEntryMeta::EMPTY; new_cap];
        if self.count > 0 {
            let tail = self.entries.len() - self.head;
            if tail >= self.count {
                next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]);
            } else {
                next[..tail].copy_from_slice(&self.entries[self.head..]);
                next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]);
            }
        }
        self.entries = next;
        self.head = 0;
    }

    #[inline]
    fn insert_parts(&mut self, first: &[u8], second: &[u8], name_len: usize, val_len: usize, static_idx: u8) -> bool {
        if !self.prepare_insert(name_len, val_len) {
            return false;
        }
        if self.buf.capacity() == 0 {
            self.buf.reserve(self.max_size.min(512));
        }
        if self.count == self.entries.len() {
            self.grow_entries();
        }
        let off = self.buf.len() as u32;
        self.buf.reserve(first.len() + second.len());
        self.buf.extend_from_slice(first);
        if !second.is_empty() {
            self.buf.extend_from_slice(second);
        }
        self.head = self.head.wrapping_sub(1) & (self.entries.len() - 1);
        self.entries[self.head] = DynEntryMeta { off, name_len: name_len as u32, val_len: val_len as u32, static_idx };
        self.count += 1;
        self.inserted += 1;
        true
    }

    fn evict_to(&mut self, limit: usize) {
        let mask = self.entries.len().wrapping_sub(1);
        while self.size > limit && self.count > 0 {
            self.count -= 1;
            let old = self.entries[self.head.wrapping_add(self.count) & mask];
            self.size -= old.size();
        }
        if self.count == 0 {
            self.buf.clear();
            self.head = 0;
        }
    }

    #[inline]
    fn prepare_insert(&mut self, name_len: usize, val_len: usize) -> bool {
        let entry_size = name_len.saturating_add(val_len).saturating_add(HPACK_ENTRY_OVERHEAD);
        if entry_size > self.max_size {
            self.count = 0;
            self.head = 0;
            self.buf.clear();
            self.size = 0;
            return false;
        }
        if self.size + entry_size > self.max_size {
            self.evict_to(self.max_size - entry_size);
        }
        if self.count > 0 {
            let oldest = self.entries[self.head.wrapping_add(self.count - 1) & (self.entries.len() - 1)];
            let dead = oldest.off as usize;
            if dead >= self.max_size && dead > 0 {
                self.compact(dead);
            }
        }
        if u32::try_from(self.buf.len()).is_err() || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() {
            return false;
        }
        self.size += entry_size;
        true
    }

    #[cold]
    fn compact(&mut self, dead: usize) {
        self.buf.copy_within(dead.., 0);
        self.buf.truncate(self.buf.len() - dead);
        let mask = self.entries.len() - 1;
        for i in 0..self.count {
            self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ExtraMask(Vec<u64>);

/// Reusable scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
#[derive(Clone, Debug, Default)]
pub struct HeaderBlockScratch {
    buf: Vec<u8>,
    headers: Vec<SpanHeader>,
    never_indexed_mask: u64,
    never_indexed_extra: Option<Box<ExtraMask>>,
}

impl HeaderBlockScratch {
    /// Creates an empty scratch buffer with default capacity.
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(512), headers: Vec::with_capacity(24), never_indexed_mask: 0, never_indexed_extra: None }
    }

    /// Clears decoded headers while preserving allocated capacity for reuse.
    #[inline]
    pub fn clear(&mut self) {
        if self.headers.len() > 64 {
            self.clear_never_indexed_extra();
        }
        self.buf.clear();
        self.headers.clear();
        self.never_indexed_mask = 0;
    }

    #[cold]
    #[inline(never)]
    fn clear_never_indexed_extra(&mut self) {
        if let Some(extra) = self.never_indexed_extra.as_mut() {
            extra.0.clear();
        }
    }

    pub_getters! {
        #[inline] buffer(&self) -> &[u8] => &self.buf, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline] headers(&self) -> &[SpanHeader] => &self.headers, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline] len(&self) -> usize => self.headers.len(), "Returns the number of decoded headers.";
        #[inline] is_empty(&self) -> bool => self.headers.is_empty(), "Returns `true` when no headers are stored.";
    }

    /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`, RFC 7541 §6.2.3).
    #[inline]
    pub fn is_never_indexed(&self, idx: usize) -> bool {
        if idx >= self.headers.len() {
            return false;
        }
        if idx < 64 {
            (self.never_indexed_mask & (1u64 << idx)) != 0
        } else {
            let off = idx - 64;
            self.never_indexed_extra.as_ref().and_then(|v| v.0.get(off >> 6)).is_some_and(|&w| (w & (1u64 << (off & 63))) != 0)
        }
    }

    #[inline(always)]
    fn mark_never_indexed(&mut self, idx: usize) {
        if idx < 64 {
            self.never_indexed_mask |= 1u64 << idx;
        } else {
            self.mark_never_indexed_extra(idx);
        }
    }

    #[cold]
    #[inline(never)]
    fn mark_never_indexed_extra(&mut self, idx: usize) {
        let off = idx - 64;
        let word = off >> 6;
        let extra = self.never_indexed_extra.get_or_insert_with(|| Box::new(ExtraMask(Vec::new())));
        if extra.0.len() <= word {
            extra.0.resize(word + 1, 0);
        }
        extra.0[word] |= 1u64 << (off & 63);
    }

    /// Returns `(name, value)` byte slices for header index `idx`.
    #[inline]
    pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let h = self.headers.get(idx)?;
        Some((h.name.as_slice(&self.buf), h.value.as_slice(&self.buf)))
    }

    /// Iterates over decoded `(name, value)` byte slices.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.headers.iter().map(|h| (h.name.as_slice(&self.buf), h.value.as_slice(&self.buf)))
    }

    /// Iterates over decoded `(name, value, never_indexed)` tuples.
    #[inline]
    pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        self.headers.iter().enumerate().map(|(i, h)| (h.name.as_slice(&self.buf), h.value.as_slice(&self.buf), self.is_never_indexed(i)))
    }

    /// Appends a `(name, value)` pair directly into the scratch buffer (useful for tests/bridges).
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        let (no, total) = (self.buf.len(), name.len().saturating_add(value.len()));
        ensure!(no.saturating_add(total) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        self.buf.reserve(total);
        self.buf.extend_from_slice(name);
        let vo = self.buf.len();
        self.buf.extend_from_slice(value);
        self.headers.push(SpanHeader { name: Span { off: no as u32, len: name.len() as u32 }, value: Span { off: vo as u32, len: value.len() as u32 } });
        Ok(())
    }

    #[inline(always)]
    fn push_contiguous_fit(&mut self, kv: &[u8], name_len: usize) {
        let no = self.buf.len();
        self.buf.extend_from_slice(kv);
        self.headers.push(SpanHeader { name: Span { off: no as u32, len: name_len as u32 }, value: Span { off: (no + name_len) as u32, len: (kv.len() - name_len) as u32 } });
    }

    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        let val_len = val_prefix.len().saturating_add(value.len());
        let (no, total) = (self.buf.len(), name.len().saturating_add(val_len));
        ensure!(no.saturating_add(total) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        self.buf.reserve(total);
        self.buf.extend_from_slice(name);
        let vo = self.buf.len();
        if !val_prefix.is_empty() {
            self.buf.extend_from_slice(val_prefix);
        }
        if !value.is_empty() {
            self.buf.extend_from_slice(value);
        }
        let h = SpanHeader { name: Span { off: no as u32, len: name.len() as u32 }, value: Span { off: vo as u32, len: val_len as u32 } };
        self.headers.push(h);
        Ok(h)
    }

    #[inline]
    pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        let (no, total) = (self.buf.len(), name.len().saturating_add(value.len()));
        ensure!(no.saturating_add(total) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        self.buf.reserve(total);
        self.buf.extend(name.iter().map(u8::to_ascii_lowercase));
        let vo = self.buf.len();
        self.buf.extend_from_slice(value);
        let h = SpanHeader { name: Span { off: no as u32, len: name.len() as u32 }, value: Span { off: vo as u32, len: value.len() as u32 } };
        self.headers.push(h);
        Ok(h)
    }
}

/// RFC 7541 HPACK decoder with HPACK-bomb defense and reusable scratch decoding.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
}

impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
    pub fn new(protocol_max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size }
    }

    /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if self.dynamic.max_size() > max_size {
            self.dynamic.set_max_size(max_size);
        }
    }

    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
    }

    #[inline(always)]
    fn lookup_contiguous(&self, index: usize) -> Result<(&[u8], usize), H2Error> {
        ensure!(index != 0, H2Error::InvalidTableIndex);
        if index <= STATIC_TABLE.len() {
            let (off, nlen, total) = STATIC_PACKED.1[index];
            return Ok((&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize));
        }
        self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)
    }

    #[inline(always)]
    fn lookup(&self, index: usize) -> Result<(&[u8], &[u8]), H2Error> {
        ensure!(index != 0, H2Error::InvalidTableIndex);
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1]);
        }
        self.dynamic.get(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)
    }

    #[inline]
    fn decode_string_into(input: &[u8], out: &mut Vec<u8>, max_raw_add: usize) -> Result<(Span, usize), H2Error> {
        let &first = input.first().ok_or(H2Error::CompressionError)?;
        let (huffman, raw_len) = ((first & 0x80) != 0, (first & 0x7F) as usize);
        let (str_len, len_bytes) = if raw_len < 127 { (raw_len, 1) } else { decode_int_multi(input, 127)? };
        let end = len_bytes.checked_add(str_len).ok_or(H2Error::CompressionError)?;
        let raw = input.get(len_bytes..end).ok_or(H2Error::CompressionError)?;
        let start = out.len();
        if huffman {
            huffman_decode(raw, out, start.saturating_add(max_raw_add))?;
        } else {
            ensure!(raw.len() <= max_raw_add, H2Error::HeaderListTooLarge);
            out.extend_from_slice(raw);
        }
        let end_out = out.len();
        Ok((Span { off: start as u32, len: (end_out - start) as u32 }, end))
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        scratch.clear();
        let max_list = max_header_list_size.min(u32::MAX as usize);
        let (mut pos, mut list_size) = (0usize, 0usize);
        while let Some(&b) = block.get(pos) {
            if b <= 0x80 || b == 0xFF {
                return self.decode_slow(block, pos, list_size, max_list, scratch);
            }
            pos += 1;
            let index = (b & 0x7F) as usize;
            let (kv, nlen) = if index <= STATIC_TABLE.len() {
                let (off, nlen, total) = STATIC_PACKED.1[index];
                (&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize)
            } else {
                self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?
            };
            list_size = list_size.saturating_add(kv.len() + HPACK_ENTRY_OVERHEAD);
            ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
            scratch.push_contiguous_fit(kv, nlen);
        }
        Ok(())
    }

    #[inline(never)]
    fn decode_slow(&mut self, block: &[u8], mut pos: usize, mut list_size: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (mut allow_table_size_update, mut size_updates) = (pos == 0, 0u8);
        while pos < block.len() {
            let b = block[pos];
            if b > 0x80 && b < 0xFF {
                pos += 1;
                let index = (b & 0x7F) as usize;
                let (kv, nlen) = if index <= STATIC_TABLE.len() {
                    let (off, nlen, total) = STATIC_PACKED.1[index];
                    (&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize)
                } else {
                    self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?
                };
                list_size = list_size.saturating_add(kv.len() + HPACK_ENTRY_OVERHEAD);
                ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
                scratch.push_contiguous_fit(kv, nlen);
                allow_table_size_update = false;
                continue;
            }
            if (b & 0x80) != 0 {
                let raw_idx = (b & 0x7F) as usize;
                ensure!(raw_idx != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int_multi(&block[pos..], 127)?;
                pos += n;
                let (kv, nlen) = self.lookup_contiguous(index)?;
                list_size = list_size.saturating_add(kv.len() + HPACK_ENTRY_OVERHEAD);
                ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);
                scratch.push_contiguous_fit(kv, nlen);
            } else if (b & 0xC0) == 0x40 {
                pos += self.decode_literal(&block[pos..], 6, 2, scratch, &mut list_size, max_list)?;
            } else if (b & 0xE0) == 0x20 {
                size_updates += 1;
                ensure!(allow_table_size_update && size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max);
                continue;
            } else {
                pos += self.decode_literal(&block[pos..], 4, u8::from((b & 0x10) != 0), scratch, &mut list_size, max_list)?;
            }
            allow_table_size_update = false;
        }
        Ok(())
    }

    #[inline]
    fn decode_literal(&mut self, input: &[u8], prefix_bits: u8, mode: u8, scratch: &mut HeaderBlockScratch, list_size: &mut usize, max_header_list_size: usize) -> Result<usize, H2Error> {
        let (index, mut consumed) = decode_int(input, prefix_bits)?;
        let rem_budget = max_header_list_size.saturating_sub(*list_size);
        ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
        let max_kv_bytes = rem_budget - HPACK_ENTRY_OVERHEAD;

        let name_span = if index == 0 {
            let (span, n) = Self::decode_string_into(&input[consumed..], &mut scratch.buf, max_kv_bytes)?;
            consumed += n;
            span
        } else {
            let (name, _) = self.lookup(index)?;
            ensure!(name.len() <= max_kv_bytes, H2Error::HeaderListTooLarge);
            let start = scratch.buf.len();
            scratch.buf.extend_from_slice(name);
            Span { off: start as u32, len: name.len() as u32 }
        };

        let (val_span, n) = Self::decode_string_into(&input[consumed..], &mut scratch.buf, max_kv_bytes.saturating_sub(name_span.len as usize))?;
        consumed += n;
        *list_size = list_size.saturating_add((name_span.len as usize).saturating_add(val_span.len as usize).saturating_add(HPACK_ENTRY_OVERHEAD));
        ensure!(*list_size <= max_header_list_size, H2Error::HeaderListTooLarge);

        let hdr_idx = scratch.headers.len();
        scratch.headers.push(SpanHeader { name: name_span, value: val_span });
        if mode == 2 {
            let (start, end) = (name_span.off as usize, val_span.off as usize + val_span.len as usize);
            self.dynamic.insert_parts(&scratch.buf[start..end], &[], name_span.len as usize, val_span.len as usize, 0);
        } else if mode == 1 {
            scratch.mark_never_indexed(hdr_idx);
        }
        Ok(consumed)
    }
}

#[inline]
fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
    if use_huffman && !s.is_empty() {
        if s.len() < 127 {
            out.reserve(1 + s.len());
            let len_pos = out.len();
            out.push(0);
            if let Some(hlen) = huffman_encode_shorter(s, out) {
                out[len_pos] = 0x80 | (hlen as u8);
            } else {
                out[len_pos] = s.len() as u8;
                out.extend_from_slice(s);
            }
            return;
        }
        let hlen = huffman_encoded_len(s);
        if hlen < s.len() {
            encode_int(hlen, 7, 0x80, out);
            huffman_encode(s, out);
            return;
        }
    }
    encode_int(s.len(), 7, 0x00, out);
    out.extend_from_slice(s);
}

const EXACT_SETS: usize = 64;
const NAME_SETS: usize = 32;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);

#[inline(always)]
fn hash_fast(bytes: &[u8], seed: u64) -> u64 {
    let len = bytes.len();
    let w = if len >= 8 {
        u64::from_le_bytes(bytes[..8].try_into().unwrap()) ^ u64::from_le_bytes(bytes[len - 8..].try_into().unwrap())
    } else if len >= 4 {
        (u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64) ^ ((u32::from_le_bytes(bytes[len - 4..].try_into().unwrap()) as u64) << 32)
    } else if len > 0 {
        (bytes[0] as u64) | ((bytes[len - 1] as u64) << 8)
    } else {
        0
    };
    let h = (seed ^ w ^ (len as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 32)
}

doc_enum! {
    /// Per-header HPACK indexing policy for [`HpackEncoder`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum IndexingMode {
        Indexed => "Allow static/dynamic table lookup and incremental indexing (RFC 7541 §6.1 / §6.2.1).";
        WithoutIndexing => "Encode as Literal Header Field without Indexing (`0000xxxx`, RFC 7541 §6.2.2) without updating the dynamic table.";
        NeverIndexed => "Encode as Literal Header Field Never Indexed (`0001xxxx`, RFC 7541 §6.2.3); intermediaries must preserve non-indexing.";
    }
}

impl_default!(IndexingMode => Self::Indexed);

/// RFC 7541 HPACK encoder with O(1) dynamic-table hash indexing and single-pass Huffman compression.
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    exact_slots: Vec<u32>,
    name_slots: Vec<u32>,
    use_huffman: bool,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
    pub fn new(max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(max_table_size), exact_slots: Vec::new(), name_slots: Vec::new(), use_huffman: true, pending_min_size: None, pending_final_size: None }
    }

    /// Enables or disables automatic Huffman encoding of string literals.
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        self.use_huffman = use_huffman;
    }

    /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
    pub fn set_max_table_size(&mut self, new_max: usize) {
        self.dynamic.set_max_size(new_max);
        self.pending_min_size = Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max)));
        self.pending_final_size = Some(new_max);
    }

    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
    }

    #[inline(always)]
    fn find_dyn_exact_static(&self, h_exact: u64, static_idx: u8, value: &[u8]) -> Option<usize> {
        let base = ((h_exact as usize) & (EXACT_SETS - 1)) * 2;
        let pair = self.exact_slots.get(base..base + 2)?;
        for &seq in pair {
            if let Some((idx, e)) = self.dynamic.get_meta_by_seq(seq) {
                if e.static_idx == static_idx && e.val_len as usize == value.len() {
                    let vs = e.off as usize + e.name_len as usize;
                    if &self.dynamic.buf[vs..vs + value.len()] == value {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    #[inline(always)]
    fn find_dyn_exact_custom(&self, h_exact: u64, name: &[u8], value: &[u8]) -> Option<usize> {
        let base = ((h_exact as usize) & (EXACT_SETS - 1)) * 2;
        let pair = self.exact_slots.get(base..base + 2)?;
        for &seq in pair {
            if let Some((idx, e)) = self.dynamic.get_meta_by_seq(seq) {
                if e.static_idx == 0 && e.name_len as usize == name.len() && e.val_len as usize == value.len() {
                    let start = e.off as usize;
                    let vs = start + name.len();
                    if &self.dynamic.buf[vs..vs + value.len()] == value && &self.dynamic.buf[start..vs] == name {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    #[inline(always)]
    fn find_dyn_name(&self, h_name: u64, name: &[u8]) -> Option<usize> {
        let base = ((h_name as usize) & (NAME_SETS - 1)) * 2;
        let pair = self.name_slots.get(base..base + 2)?;
        for &seq in pair {
            if let Some((idx, e)) = self.dynamic.get_meta_by_seq(seq) {
                if e.static_idx == 0 && e.name_len as usize == name.len() {
                    let start = e.off as usize;
                    if &self.dynamic.buf[start..start + name.len()] == name {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    #[inline]
    fn insert_dyn(&mut self, h_name: u64, h_exact: u64, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 || !self.dynamic.insert_parts(name, value, name.len(), value.len(), static_idx) {
            return;
        }
        if self.exact_slots.is_empty() {
            self.exact_slots.resize(EXACT_SETS * 2, 0);
            self.name_slots.resize(NAME_SETS * 2, 0);
        }
        let seq = self.dynamic.inserted as u32;
        if seq == 0 {
            self.exact_slots.fill(0);
            self.name_slots.fill(0);
            return;
        }
        let eb = ((h_exact as usize) & (EXACT_SETS - 1)) * 2;
        self.exact_slots[eb + 1] = self.exact_slots[eb];
        self.exact_slots[eb] = seq;
        if static_idx == 0 {
            let nb = ((h_name as usize) & (NAME_SETS - 1)) * 2;
            self.name_slots[nb + 1] = self.name_slots[nb];
            self.name_slots[nb] = seq;
        }
    }

    #[inline(always)]
    fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(u64, u64)>, out: &mut Vec<u8>) {
        let sensitive = static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0;
        if sensitive {
            encode_int(name_idx, 4, 0x10, out);
        } else {
            encode_int(name_idx, 6, 0x40, out);
        }
        if name_idx == 0 {
            encode_string(name, self.use_huffman, out);
        }
        encode_string(value, self.use_huffman, out);
        if !sensitive && self.dynamic.max_size() > 0 {
            let (hn, he) = hashes.unwrap_or_else(|| {
                let hn = if static_idx != 0 { (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) } else { hash_fast(name, 0xCBF2_9CE4_8422_2325) };
                (hn, hash_fast(value, hn ^ 0xFF))
            });
            self.insert_dyn(hn, he, static_idx, name, value);
        }
    }

    #[inline]
    fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
        if let Some(min_sz) = self.pending_min_size.take() {
            encode_int(min_sz, 5, 0x20, out);
            if let Some(final_sz) = self.pending_final_size.take() {
                if final_sz != min_sz {
                    encode_int(final_sz, 5, 0x20, out);
                }
            }
        }
    }

    #[inline]
    fn encode_literal_no_index(&self, name: &[u8], value: &[u8], prefix_mask: u8, out: &mut Vec<u8>) {
        if let Some((idx, _)) = find_static(name, value) {
            encode_int(idx, 4, prefix_mask, out);
        } else if !self.dynamic.is_empty() {
            let hn = hash_fast(name, 0xCBF2_9CE4_8422_2325);
            if let Some(nidx) = self.find_dyn_name(hn, name) {
                encode_int(nidx, 4, prefix_mask, out);
            } else {
                out.push(prefix_mask);
                encode_string(name, self.use_huffman, out);
            }
        } else {
            out.push(prefix_mask);
            encode_string(name, self.use_huffman, out);
        }
        encode_string(value, self.use_huffman, out);
    }

    #[inline(always)]
    fn encode_indexed_header(&mut self, name: &[u8], value: &[u8], dyn_active: bool, out: &mut Vec<u8>) {
        match find_static(name, value) {
            Some((idx, true)) => encode_int(idx, 7, 0x80, out),
            Some((idx, false)) => {
                if dyn_active {
                    let hn = (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let he = hash_fast(value, hn ^ 0xFF);
                    if let Some(didx) = self.find_dyn_exact_static(he, idx as u8, value) {
                        encode_int(didx, 7, 0x80, out);
                    } else {
                        self.encode_literal_field(idx, idx as u8, name, value, Some((hn, he)), out);
                    }
                } else {
                    self.encode_literal_field(idx, idx as u8, name, value, None, out);
                }
            }
            None => {
                if dyn_active {
                    let hn = hash_fast(name, 0xCBF2_9CE4_8422_2325);
                    let he = hash_fast(value, hn ^ 0xFF);
                    if let Some(didx) = self.find_dyn_exact_custom(he, name, value) {
                        encode_int(didx, 7, 0x80, out);
                    } else {
                        let nidx = self.find_dyn_name(hn, name).unwrap_or(0);
                        self.encode_literal_field(nidx, 0, name, value, Some((hn, he)), out);
                    }
                } else {
                    self.encode_literal_field(0, 0, name, value, None, out);
                }
            }
        }
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        self.flush_pending_size_updates(out);
        out.reserve(headers.len());
        let dyn_active = !self.dynamic.is_empty();
        for &(name, value) in headers {
            self.encode_indexed_header(name, value, dyn_active, out);
        }
    }

    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.flush_pending_size_updates(out);
        let dyn_active = !self.dynamic.is_empty();
        match mode {
            IndexingMode::Indexed => self.encode_indexed_header(name, value, dyn_active, out),
            IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, 0x00, out),
            IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
        }
    }

    /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        self.flush_pending_size_updates(out);
        out.reserve(headers.len());
        let mut dyn_active = !self.dynamic.is_empty();
        for &(name, value, mode) in headers {
            match mode {
                IndexingMode::Indexed => {
                    self.encode_indexed_header(name, value, dyn_active, out);
                    dyn_active = !self.dynamic.is_empty();
                }
                IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, 0x00, out),
                IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
            }
        }
    }

    /// Encodes a single sensitive header with the Never-Indexed representation (RFC 7541 §6.2.3).
    pub fn encode_never_indexed(&self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        self.encode_literal_no_index(name, value, 0x10, out);
    }
}
