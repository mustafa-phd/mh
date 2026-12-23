//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H2Error;
use crate::huffman::{huffman_decode, huffman_encode, huffman_encode_shorter, huffman_encoded_len};

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = 32;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

macro_rules! define_static_table {
    (prefix: [$(($pk:literal, $pv:literal)),* $(,)?]; tail: [$($tk:literal => $ti:literal),* $(,)?];) => {
        /// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
        pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = [$(($pk, $pv),)* $(($tk, b""),)*];

        /// Fast O(1) static table lookup returning `(1_based_index, exact_value_match)`.
        #[inline]
        fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
            let idx = match name {
                b":authority" => return Some((1, value.is_empty())),
                b":method" => return Some(if value == b"GET" { (2, true) } else if value == b"POST" { (3, true) } else { (2, false) }),
                b":path" => return Some(if value == b"/" { (4, true) } else if value == b"/index.html" { (5, true) } else { (4, false) }),
                b":scheme" => return Some(if value == b"http" { (6, true) } else if value == b"https" { (7, true) } else { (6, false) }),
                b":status" => return Some(match value { b"200" => (8, true), b"204" => (9, true), b"206" => (10, true), b"304" => (11, true), b"400" => (12, true), b"404" => (13, true), b"500" => (14, true), _ => (8, false) }),
                b"accept-charset" => 15,
                b"accept-encoding" => return Some((16, value == b"gzip, deflate")),
                $($tk => $ti,)*
                _ => return None,
            };
            Some((idx, value.is_empty()))
        }
    };
}

define_static_table! {
    prefix: [
        (b":authority", b""), (b":method", b"GET"), (b":method", b"POST"), (b":path", b"/"), (b":path", b"/index.html"), (b":scheme", b"http"), (b":scheme", b"https"),
        (b":status", b"200"), (b":status", b"204"), (b":status", b"206"), (b":status", b"304"), (b":status", b"400"), (b":status", b"404"), (b":status", b"500"),
        (b"accept-charset", b""), (b"accept-encoding", b"gzip, deflate")
    ];
    tail: [
        b"accept-language" => 17, b"accept-ranges" => 18, b"accept" => 19, b"access-control-allow-origin" => 20, b"age" => 21, b"allow" => 22, b"authorization" => 23,
        b"cache-control" => 24, b"content-disposition" => 25, b"content-encoding" => 26, b"content-language" => 27, b"content-length" => 28, b"content-location" => 29,
        b"content-range" => 30, b"content-type" => 31, b"cookie" => 32, b"date" => 33, b"etag" => 34, b"expect" => 35, b"expires" => 36, b"from" => 37, b"host" => 38,
        b"if-match" => 39, b"if-modified-since" => 40, b"if-none-match" => 41, b"if-range" => 42, b"if-unmodified-since" => 43, b"last-modified" => 44, b"link" => 45,
        b"location" => 46, b"max-forwards" => 47, b"proxy-authenticate" => 48, b"proxy-authorization" => 49, b"range" => 50, b"referer" => 51, b"refresh" => 52,
        b"retry-after" => 53, b"server" => 54, b"set-cookie" => 55, b"strict-transport-security" => 56, b"transfer-encoding" => 57, b"user-agent" => 58, b"vary" => 59,
        b"via" => 60, b"www-authenticate" => 61
    ];
}

const STATIC_ARENA_LEN: usize = {
    let (mut sum, mut i) = (0usize, 0usize);
    while i < STATIC_TABLE.len() {
        sum += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len();
        i += 1;
    }
    sum
};

const STATIC_PACKED: ([u8; STATIC_ARENA_LEN], [(u16, u8, u8); 61]) = {
    let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN], [(0u16, 0u8, 0u8); 61], 0usize, 0usize);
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
        meta[i] = (off as u16, k.len() as u8, total as u8);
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
}

impl DynEntryMeta {
    #[inline(always)]
    const fn size(self) -> usize {
        (self.name_len as usize) + (self.val_len as usize) + HPACK_ENTRY_OVERHEAD
    }
}

/// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction
/// with zero per-entry heap allocations.
#[derive(Clone, Debug)]
pub struct DynamicTable {
    buf: Vec<u8>,
    entries: VecDeque<DynEntryMeta>,
    size: usize,
    max_size: usize,
    inserted: u64,
}

impl DynamicTable {
    /// Creates an empty dynamic table with `max_size` bytes.
    pub fn new(max_size: usize) -> Self {
        Self { buf: Vec::new(), entries: VecDeque::new(), size: 0, max_size, inserted: 0 }
    }

    pub_getters! {
        #[inline] size(&self) -> usize => self.size, "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] max_size(&self) -> usize => self.max_size, "Current maximum byte capacity.";
        #[inline] len(&self) -> usize => self.entries.len(), "Number of entries currently stored.";
        #[inline] is_empty(&self) -> bool => self.entries.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }

    /// Looks up a 0-based dynamic entry (0 is the most recently inserted entry).
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        let e = self.entries.get(dyn_index)?;
        let (start, nlen) = (e.off as usize, e.name_len as usize);
        let kv = self.buf.get(start..start + nlen + e.val_len as usize)?;
        Some((&kv[..nlen], &kv[nlen..]))
    }

    #[inline(always)]
    fn get_contiguous(&self, dyn_index: usize) -> Option<(&[u8], usize)> {
        let e = self.entries.get(dyn_index)?;
        let (start, nlen) = (e.off as usize, e.name_len as usize);
        Some((&self.buf[start..start + nlen + e.val_len as usize], nlen))
    }

    #[inline(always)]
    fn get_by_seq(&self, seq: u32) -> Option<(usize, &[u8], usize)> {
        if seq == 0 {
            return None;
        }
        let dyn_idx = (self.inserted as u32).wrapping_sub(seq) as usize;
        self.get_contiguous(dyn_idx).map(|(kv, nlen)| (STATIC_TABLE.len() + 1 + dyn_idx, kv, nlen))
    }

    /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
    pub fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict_to(new_max);
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        self.insert_parts(name, value, name.len(), value.len());
    }

    #[inline]
    fn insert_parts(&mut self, first: &[u8], second: &[u8], name_len: usize, val_len: usize) -> bool {
        if !self.prepare_insert(name_len, val_len) {
            return false;
        }
        if self.buf.capacity() == 0 {
            self.buf.reserve(self.max_size.min(512));
            self.entries.reserve(16);
        }
        let off = self.buf.len() as u32;
        self.buf.reserve(first.len() + second.len());
        self.buf.extend_from_slice(first);
        if !second.is_empty() {
            self.buf.extend_from_slice(second);
        }
        self.entries.push_front(DynEntryMeta { off, name_len: name_len as u32, val_len: val_len as u32 });
        self.inserted += 1;
        true
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some(old) = self.entries.pop_back() else { break };
            self.size -= old.size();
        }
        if self.entries.is_empty() {
            self.buf.clear();
        }
    }

    #[inline]
    fn prepare_insert(&mut self, name_len: usize, val_len: usize) -> bool {
        let entry_size = name_len.saturating_add(val_len).saturating_add(HPACK_ENTRY_OVERHEAD);
        if entry_size > self.max_size {
            self.entries.clear();
            self.buf.clear();
            self.size = 0;
            return false;
        }
        if self.size + entry_size > self.max_size {
            self.evict_to(self.max_size - entry_size);
        }
        if let Some(oldest) = self.entries.back() {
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
        for entry in &mut self.entries {
            entry.off -= dead as u32;
        }
    }
}

/// Reusable scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
#[derive(Clone, Debug, Default)]
pub struct HeaderBlockScratch {
    buf: Vec<u8>,
    headers: Vec<SpanHeader>,
}

impl HeaderBlockScratch {
    /// Creates an empty scratch buffer with default capacity.
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(512), headers: Vec::with_capacity(24) }
    }

    /// Clears decoded headers while preserving allocated capacity for reuse.
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
        self.headers.clear();
    }

    pub_getters! {
        #[inline] buffer(&self) -> &[u8] => &self.buf, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline] headers(&self) -> &[SpanHeader] => &self.headers, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline] len(&self) -> usize => self.headers.len(), "Returns the number of decoded headers.";
        #[inline] is_empty(&self) -> bool => self.headers.is_empty(), "Returns `true` when no headers are stored.";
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
    fn push_contiguous(&mut self, kv: &[u8], name_len: usize) -> Result<(), H2Error> {
        let no = self.buf.len();
        ensure!(no.saturating_add(kv.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        self.buf.extend_from_slice(kv);
        self.headers.push(SpanHeader { name: Span { off: no as u32, len: name_len as u32 }, value: Span { off: (no + name_len) as u32, len: (kv.len() - name_len) as u32 } });
        Ok(())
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
            let (off, nlen, total) = STATIC_PACKED.1[index - 1];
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
        ensure!(end_out <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok((Span { off: start as u32, len: (end_out - start) as u32 }, end))
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        scratch.clear();
        let (mut pos, mut list_size, mut allow_table_size_update, mut size_updates) = (0usize, 0usize, true, 0u8);
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                let raw_idx = (b & 0x7F) as usize;
                let (index, n) = if raw_idx < 127 { (raw_idx, 1) } else { decode_int_multi(&block[pos..], 127)? };
                pos += n;
                let (kv, nlen) = self.lookup_contiguous(index)?;
                list_size = list_size.saturating_add(kv.len() + HPACK_ENTRY_OVERHEAD);
                ensure!(list_size <= max_header_list_size, H2Error::HeaderListTooLarge);
                scratch.push_contiguous(kv, nlen)?;
            } else if (b & 0xC0) == 0x40 {
                pos += self.decode_literal(&block[pos..], 6, true, scratch, &mut list_size, max_header_list_size)?;
            } else if (b & 0xE0) == 0x20 {
                size_updates += 1;
                ensure!(allow_table_size_update && size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max);
                continue;
            } else {
                pos += self.decode_literal(&block[pos..], 4, false, scratch, &mut list_size, max_header_list_size)?;
            }
            allow_table_size_update = false;
        }
        Ok(())
    }

    #[inline]
    fn decode_literal(&mut self, input: &[u8], prefix_bits: u8, incremental_index: bool, scratch: &mut HeaderBlockScratch, list_size: &mut usize, max_header_list_size: usize) -> Result<usize, H2Error> {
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
            ensure!(start.saturating_add(name.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
            scratch.buf.extend_from_slice(name);
            Span { off: start as u32, len: name.len() as u32 }
        };

        let (val_span, n) = Self::decode_string_into(&input[consumed..], &mut scratch.buf, max_kv_bytes.saturating_sub(name_span.len as usize))?;
        consumed += n;
        *list_size = list_size.saturating_add((name_span.len as usize).saturating_add(val_span.len as usize).saturating_add(HPACK_ENTRY_OVERHEAD));
        ensure!(*list_size <= max_header_list_size, H2Error::HeaderListTooLarge);

        scratch.headers.push(SpanHeader { name: name_span, value: val_span });
        if incremental_index {
            let (start, end) = (name_span.off as usize, val_span.off as usize + val_span.len as usize);
            self.dynamic.insert_parts(&scratch.buf[start..end], &[], name_span.len as usize, val_span.len as usize);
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

const EXACT_SLOTS: usize = 128;
const NAME_SLOTS: usize = 64;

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
    fn find_dyn_exact(&self, h_exact: u64, name: &[u8], value: &[u8]) -> Option<usize> {
        let s0 = (h_exact as usize) & (EXACT_SLOTS - 1);
        let seq0 = *self.exact_slots.get(s0)?;
        if let Some((idx, kv, nlen)) = self.dynamic.get_by_seq(seq0) {
            if nlen == name.len() && &kv[nlen..] == value && &kv[..nlen] == name {
                return Some(idx);
            }
        }
        let seq1 = self.exact_slots[s0 ^ 1];
        if let Some((idx, kv, nlen)) = self.dynamic.get_by_seq(seq1) {
            if nlen == name.len() && &kv[nlen..] == value && &kv[..nlen] == name {
                return Some(idx);
            }
        }
        None
    }

    #[inline(always)]
    fn find_dyn_name(&self, h_name: u64, name: &[u8]) -> Option<usize> {
        let s0 = (h_name as usize) & (NAME_SLOTS - 1);
        let seq0 = *self.name_slots.get(s0)?;
        if let Some((idx, kv, nlen)) = self.dynamic.get_by_seq(seq0) {
            if nlen == name.len() && &kv[..nlen] == name {
                return Some(idx);
            }
        }
        let seq1 = self.name_slots[s0 ^ 1];
        if let Some((idx, kv, nlen)) = self.dynamic.get_by_seq(seq1) {
            if nlen == name.len() && &kv[..nlen] == name {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn insert_dyn(&mut self, h_name: u64, h_exact: u64, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 || !self.dynamic.insert_parts(name, value, name.len(), value.len()) {
            return;
        }
        if self.exact_slots.is_empty() {
            self.exact_slots.resize(EXACT_SLOTS, 0);
            self.name_slots.resize(NAME_SLOTS, 0);
        }
        let seq = self.dynamic.inserted as u32;
        if seq == 0 {
            self.exact_slots.fill(0);
            self.name_slots.fill(0);
            return;
        }
        let es = (h_exact as usize) & (EXACT_SLOTS - 1);
        self.exact_slots[es ^ 1] = self.exact_slots[es];
        self.exact_slots[es] = seq;
        let ns = (h_name as usize) & (NAME_SLOTS - 1);
        self.name_slots[ns ^ 1] = self.name_slots[ns];
        self.name_slots[ns] = seq;
    }

    #[inline]
    fn encode_literal_field(&mut self, name_idx: usize, name: &[u8], value: &[u8], hashes: Option<(u64, u64)>, out: &mut Vec<u8>) {
        let sensitive = matches!(name, b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie");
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
                let hn = if name_idx != 0 && name_idx <= STATIC_TABLE.len() { (name_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) } else { hash_fast(name, 0xCBF2_9CE4_8422_2325) };
                (hn, hash_fast(value, hn ^ 0xFF))
            });
            self.insert_dyn(hn, he, name, value);
        }
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        if let Some(min_sz) = self.pending_min_size.take() {
            encode_int(min_sz, 5, 0x20, out);
            if let Some(final_sz) = self.pending_final_size.take() {
                if final_sz != min_sz {
                    encode_int(final_sz, 5, 0x20, out);
                }
            }
        }
        let dyn_active = !self.dynamic.is_empty();
        for &(name, value) in headers {
            match find_static(name, value) {
                Some((idx, true)) => encode_int(idx, 7, 0x80, out),
                Some((idx, false)) => {
                    if dyn_active {
                        let hn = (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                        let he = hash_fast(value, hn ^ 0xFF);
                        if let Some(didx) = self.find_dyn_exact(he, name, value) {
                            encode_int(didx, 7, 0x80, out);
                        } else {
                            self.encode_literal_field(idx, name, value, Some((hn, he)), out);
                        }
                    } else {
                        self.encode_literal_field(idx, name, value, None, out);
                    }
                }
                None => {
                    if dyn_active {
                        let hn = hash_fast(name, 0xCBF2_9CE4_8422_2325);
                        let he = hash_fast(value, hn ^ 0xFF);
                        if let Some(didx) = self.find_dyn_exact(he, name, value) {
                            encode_int(didx, 7, 0x80, out);
                        } else {
                            let nidx = self.find_dyn_name(hn, name).unwrap_or(0);
                            self.encode_literal_field(nidx, name, value, Some((hn, he)), out);
                        }
                    } else {
                        self.encode_literal_field(0, name, value, None, out);
                    }
                }
            }
        }
    }

    /// Encodes a single sensitive header with the Never-Indexed representation (RFC 7541 §6.2.3).
    pub fn encode_never_indexed(&self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        if let Some((idx, _)) = find_static(name, value) {
            encode_int(idx, 4, 0x10, out);
        } else {
            out.push(0x10);
            encode_string(name, self.use_huffman, out);
        }
        encode_string(value, self.use_huffman, out);
    }
}
