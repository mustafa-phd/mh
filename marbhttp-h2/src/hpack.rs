//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H2Error;
use crate::huffman::{huffman_decode, huffman_encode, huffman_encoded_len};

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

/// Cold multi-byte continuation loop for RFC 7541 §5.1 integer decoding.
#[cold]
#[inline(never)]
fn decode_int_multi(buf: &[u8], initial: usize) -> Result<(usize, usize), H2Error> {
    let mut value = initial;
    let mut shift: u32 = 0;
    let mut idx = 1usize;
    loop {
        let Some(&b) = buf.get(idx) else {
            return Err(H2Error::CompressionError);
        };
        idx += 1;
        if shift >= usize::BITS {
            return Err(H2Error::IntegerOverflow);
        }
        let chunk = ((b & 0x7F) as usize).checked_shl(shift).ok_or(H2Error::IntegerOverflow)?;
        if (chunk >> shift) != (b & 0x7F) as usize {
            return Err(H2Error::IntegerOverflow);
        }
        value = value.checked_add(chunk).ok_or(H2Error::IntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok((value, idx));
        }
        shift += 7;
    }
}

/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`.
///
/// Returns `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let Some(&first) = buf.first() else {
        return Err(H2Error::CompressionError);
    };
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let initial = (first & mask) as usize;
    if initial < mask as usize {
        return Ok((initial, 1));
    }
    decode_int_multi(buf, initial)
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
}

impl DynamicTable {
    /// Creates an empty dynamic table with `max_size` bytes.
    pub fn new(max_size: usize) -> Self {
        Self { buf: Vec::new(), entries: VecDeque::new(), size: 0, max_size }
    }

    /// Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Current maximum byte capacity.
    #[inline]
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Number of entries currently stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the dynamic table contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a 0-based dynamic entry (0 is the most recently inserted entry).
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        let e = self.entries.get(dyn_index)?;
        let start = e.off as usize;
        let mid = start + e.name_len as usize;
        let end = mid + e.val_len as usize;
        Some((&self.buf[start..mid], &self.buf[mid..end]))
    }

    /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
    pub fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict();
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        if !self.prepare_insert(name.len(), value.len()) {
            return;
        }
        let off = self.buf.len() as u32;
        self.buf.reserve(name.len() + value.len());
        self.buf.extend_from_slice(name);
        self.buf.extend_from_slice(value);
        self.entries.push_front(DynEntryMeta { off, name_len: name.len() as u32, val_len: value.len() as u32 });
    }

    /// Inserts a contiguous `name || value` slice into the dynamic table with a single copy.
    #[inline]
    fn insert_contiguous(&mut self, kv: &[u8], name_len: usize, val_len: usize) {
        if !self.prepare_insert(name_len, val_len) {
            return;
        }
        let off = self.buf.len() as u32;
        self.buf.extend_from_slice(kv);
        self.entries.push_front(DynEntryMeta { off, name_len: name_len as u32, val_len: val_len as u32 });
    }

    #[inline]
    fn prepare_insert(&mut self, name_len: usize, val_len: usize) -> bool {
        if self.max_size == 0 {
            return false;
        }
        let kv_len = name_len.saturating_add(val_len);
        let entry_size = kv_len.saturating_add(HPACK_ENTRY_OVERHEAD);
        if entry_size > self.max_size {
            self.entries.clear();
            self.buf.clear();
            self.size = 0;
            return false;
        }
        while self.size + entry_size > self.max_size {
            let Some(old) = self.entries.pop_back() else { break };
            self.size -= old.size();
        }
        if self.entries.is_empty() {
            self.buf.clear();
        } else if let Some(oldest) = self.entries.back() {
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

    /// Shifts all live contiguous bytes down to offset 0 after FIFO evictions.
    #[cold]
    fn compact(&mut self, dead: usize) {
        self.buf.copy_within(dead.., 0);
        self.buf.truncate(self.buf.len() - dead);
        let shift = dead as u32;
        for entry in &mut self.entries {
            entry.off -= shift;
        }
    }

    /// Finds an exact `(name, value)` match or (when `!EXACT_ONLY`) a `name`-only match in the dynamic table.
    #[inline]
    fn find_entry<const EXACT_ONLY: bool>(&self, name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if self.entries.is_empty() {
            return None;
        }
        let (nlen, vlen) = (name.len() as u32, value.len() as u32);
        let buf = self.buf.as_slice();
        let mut name_match: Option<usize> = None;
        for (i, e) in self.entries.iter().enumerate() {
            if e.name_len != nlen || (EXACT_ONLY && e.val_len != vlen) {
                continue;
            }
            let start = e.off as usize;
            let mid = start + name.len();
            let end = mid + e.val_len as usize;
            if let Some(kv) = buf.get(start..end) {
                if EXACT_ONLY {
                    if &kv[name.len()..] == value && &kv[..name.len()] == name {
                        return Some((STATIC_TABLE.len() + 1 + i, true));
                    }
                } else if &kv[..name.len()] == name {
                    let idx = STATIC_TABLE.len() + 1 + i;
                    if e.val_len == vlen && &kv[name.len()..] == value {
                        return Some((idx, true));
                    }
                    if name_match.is_none() {
                        name_match = Some(idx);
                    }
                }
            }
        }
        if EXACT_ONLY {
            None
        } else {
            name_match.map(|idx| (idx, false))
        }
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            if let Some(old) = self.entries.pop_back() {
                self.size -= old.size();
            } else {
                break;
            }
        }
        if self.entries.is_empty() {
            self.buf.clear();
        }
    }
}

/// Reusable scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
///
/// Reusing a single `HeaderBlockScratch` across frames avoids per-header heap allocations
/// and integrates directly with `marbhttp-header-secure`'s `Span` model.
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

    /// Returns the raw byte arena containing all decoded header names and values.
    #[inline]
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the decoded header name/value spans indexing into [`Self::buffer`].
    #[inline]
    pub fn headers(&self) -> &[SpanHeader] {
        &self.headers
    }

    /// Returns the number of decoded headers.
    #[inline]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    /// Returns `true` when no headers are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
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
    #[inline]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        let no = self.buf.len();
        let total = name.len().saturating_add(value.len());
        if no.saturating_add(total) > u32::MAX as usize {
            return Err(H2Error::HeaderListTooLarge);
        }
        self.buf.reserve(total);
        self.buf.extend_from_slice(name);
        let vo = self.buf.len();
        self.buf.extend_from_slice(value);
        self.headers.push(SpanHeader { name: Span { off: no as u32, len: name.len() as u32 }, value: Span { off: vo as u32, len: value.len() as u32 } });
        Ok(())
    }
}

/// RFC 7541 HPACK decoder with HPACK-bomb defense and reusable scratch decoding.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_HEADER_TABLE_SIZE)
    }
}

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

    /// Returns a reference to the underlying dynamic table.
    #[inline]
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.dynamic
    }

    #[inline(always)]
    fn lookup(&self, index: usize) -> Result<(&[u8], &[u8]), H2Error> {
        if index == 0 {
            return Err(H2Error::InvalidTableIndex);
        }
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1]);
        }
        self.dynamic.get(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)
    }

    /// Decodes an HPACK string literal directly into `out`, returning `(span, bytes_consumed)`.
    #[inline]
    fn decode_string_into(input: &[u8], out: &mut Vec<u8>, max_raw_add: usize) -> Result<(Span, usize), H2Error> {
        let Some(&first) = input.first() else {
            return Err(H2Error::CompressionError);
        };
        let huffman = (first & 0x80) != 0;
        let raw_len = (first & 0x7F) as usize;
        let (str_len, len_bytes) = if raw_len < 127 { (raw_len, 1) } else { decode_int_multi(input, 127)? };
        let end = len_bytes.checked_add(str_len).ok_or(H2Error::CompressionError)?;
        let Some(raw) = input.get(len_bytes..end) else {
            return Err(H2Error::CompressionError);
        };

        let start = out.len();
        if huffman {
            huffman_decode(raw, out, start.saturating_add(max_raw_add))?;
        } else {
            if raw.len() > max_raw_add {
                return Err(H2Error::HeaderListTooLarge);
            }
            out.extend_from_slice(raw);
        }
        let end_out = out.len();
        if end_out > u32::MAX as usize {
            return Err(H2Error::HeaderListTooLarge);
        }
        Ok((Span { off: start as u32, len: (end_out - start) as u32 }, end))
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    ///
    /// Enforces RFC 7541 §4.2 dynamic table size update positioning/bounds and RFC 9113 §6.5.2
    /// `max_header_list_size` HPACK-bomb defense.
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        scratch.clear();
        let mut pos = 0usize;
        let mut list_size = 0usize;
        let mut allow_table_size_update = true;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // §6.1 Indexed Header Field Representation
                allow_table_size_update = false;
                let raw_idx = (b & 0x7F) as usize;
                let index = if raw_idx < 127 {
                    pos += 1;
                    raw_idx
                } else {
                    let (idx, n) = decode_int_multi(&block[pos..], 127)?;
                    pos += n;
                    idx
                };
                let (name, value) = self.lookup(index)?;
                let entry_cost = name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
                list_size = list_size.saturating_add(entry_cost);
                if list_size > max_header_list_size {
                    return Err(H2Error::HeaderListTooLarge);
                }
                scratch.push_raw(name, value)?;
            } else if (b & 0xC0) == 0x40 {
                // §6.2.1 Literal Header Field with Incremental Indexing
                allow_table_size_update = false;
                pos += self.decode_literal(&block[pos..], 6, true, scratch, &mut list_size, max_header_list_size)?;
            } else if (b & 0xE0) == 0x20 {
                // §6.3 Dynamic Table Size Update
                if !allow_table_size_update {
                    return Err(H2Error::InvalidDynamicTableSizeUpdate);
                }
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                if new_max > self.protocol_max_table_size {
                    return Err(H2Error::InvalidDynamicTableSizeUpdate);
                }
                self.dynamic.set_max_size(new_max);
            } else {
                // §6.2.2 Without Indexing (0000xxxx) or §6.2.3 Never Indexed (0001xxxx)
                allow_table_size_update = false;
                pos += self.decode_literal(&block[pos..], 4, false, scratch, &mut list_size, max_header_list_size)?;
            }
        }

        Ok(())
    }

    #[inline]
    fn decode_literal(&mut self, input: &[u8], prefix_bits: u8, incremental_index: bool, scratch: &mut HeaderBlockScratch, list_size: &mut usize, max_header_list_size: usize) -> Result<usize, H2Error> {
        let (index, mut consumed) = decode_int(input, prefix_bits)?;
        let rem_budget = max_header_list_size.saturating_sub(*list_size);
        if rem_budget < HPACK_ENTRY_OVERHEAD {
            return Err(H2Error::HeaderListTooLarge);
        }
        let max_kv_bytes = rem_budget - HPACK_ENTRY_OVERHEAD;

        let name_span = if index == 0 {
            let (span, n) = Self::decode_string_into(&input[consumed..], &mut scratch.buf, max_kv_bytes)?;
            consumed += n;
            span
        } else {
            let (name, _) = self.lookup(index)?;
            if name.len() > max_kv_bytes {
                return Err(H2Error::HeaderListTooLarge);
            }
            let start = scratch.buf.len();
            if start.saturating_add(name.len()) > u32::MAX as usize {
                return Err(H2Error::HeaderListTooLarge);
            }
            scratch.buf.extend_from_slice(name);
            Span { off: start as u32, len: name.len() as u32 }
        };

        let val_budget = max_kv_bytes.saturating_sub(name_span.len as usize);
        let (val_span, n) = Self::decode_string_into(&input[consumed..], &mut scratch.buf, val_budget)?;
        consumed += n;

        let entry_cost = (name_span.len as usize).saturating_add(val_span.len as usize).saturating_add(HPACK_ENTRY_OVERHEAD);
        *list_size = list_size.saturating_add(entry_cost);
        if *list_size > max_header_list_size {
            return Err(H2Error::HeaderListTooLarge);
        }

        scratch.headers.push(SpanHeader { name: name_span, value: val_span });

        if incremental_index {
            let start = name_span.off as usize;
            let end = val_span.off as usize + val_span.len as usize;
            self.dynamic.insert_contiguous(&scratch.buf[start..end], name_span.len as usize, val_span.len as usize);
        }

        Ok(consumed)
    }
}

/// Fast O(1) static table lookup returning `(1_based_index, exact_value_match)`.
#[inline]
fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    let idx = match name {
        b":authority" => 1,
        b":method" => {
            return Some(if value == b"GET" {
                (2, true)
            } else if value == b"POST" {
                (3, true)
            } else {
                (2, false)
            })
        }
        b":path" => {
            return Some(if value == b"/" {
                (4, true)
            } else if value == b"/index.html" {
                (5, true)
            } else {
                (4, false)
            })
        }
        b":scheme" => {
            return Some(if value == b"http" {
                (6, true)
            } else if value == b"https" {
                (7, true)
            } else {
                (6, false)
            })
        }
        b":status" => {
            return Some(match value {
                b"200" => (8, true),
                b"204" => (9, true),
                b"206" => (10, true),
                b"304" => (11, true),
                b"400" => (12, true),
                b"404" => (13, true),
                b"500" => (14, true),
                _ => (8, false),
            });
        }
        b"accept-charset" => 15,
        b"accept-encoding" => return Some((16, value == b"gzip, deflate")),
        b"accept-language" => 17,
        b"accept-ranges" => 18,
        b"accept" => 19,
        b"access-control-allow-origin" => 20,
        b"age" => 21,
        b"allow" => 22,
        b"authorization" => 23,
        b"cache-control" => 24,
        b"content-disposition" => 25,
        b"content-encoding" => 26,
        b"content-language" => 27,
        b"content-length" => 28,
        b"content-location" => 29,
        b"content-range" => 30,
        b"content-type" => 31,
        b"cookie" => 32,
        b"date" => 33,
        b"etag" => 34,
        b"expect" => 35,
        b"expires" => 36,
        b"from" => 37,
        b"host" => 38,
        b"if-match" => 39,
        b"if-modified-since" => 40,
        b"if-none-match" => 41,
        b"if-range" => 42,
        b"if-unmodified-since" => 43,
        b"last-modified" => 44,
        b"link" => 45,
        b"location" => 46,
        b"max-forwards" => 47,
        b"proxy-authenticate" => 48,
        b"proxy-authorization" => 49,
        b"range" => 50,
        b"referer" => 51,
        b"refresh" => 52,
        b"retry-after" => 53,
        b"server" => 54,
        b"set-cookie" => 55,
        b"strict-transport-security" => 56,
        b"transfer-encoding" => 57,
        b"user-agent" => 58,
        b"vary" => 59,
        b"via" => 60,
        b"www-authenticate" => 61,
        _ => return None,
    };
    Some((idx, value.is_empty()))
}

/// Encodes an HPACK string literal (automatically choosing Huffman if shorter and `use_huffman` is true).
#[inline]
fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
    if use_huffman {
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

/// RFC 7541 HPACK encoder with static/dynamic table indexing and optional Huffman compression.
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    use_huffman: bool,
    pending_size_update: Option<usize>,
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new(DEFAULT_HEADER_TABLE_SIZE)
    }
}

impl HpackEncoder {
    /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
    pub fn new(max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(max_table_size), use_huffman: true, pending_size_update: None }
    }

    /// Enables or disables automatic Huffman encoding of string literals.
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        self.use_huffman = use_huffman;
    }

    /// Updates the encoder's dynamic table maximum size and queues a size update for the next block.
    pub fn set_max_table_size(&mut self, new_max: usize) {
        self.dynamic.set_max_size(new_max);
        self.pending_size_update = Some(new_max);
    }

    /// Returns a reference to the encoder's dynamic table.
    #[inline]
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.dynamic
    }

    #[inline]
    fn encode_literal_field(&mut self, name_idx: usize, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        let sensitive = Self::is_sensitive(name);
        if sensitive {
            encode_int(name_idx, 4, 0x10, out);
        } else {
            encode_int(name_idx, 6, 0x40, out);
        }
        if name_idx == 0 {
            encode_string(name, self.use_huffman, out);
        }
        encode_string(value, self.use_huffman, out);
        if !sensitive {
            self.dynamic.insert(name, value);
        }
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        if let Some(new_max) = self.pending_size_update.take() {
            encode_int(new_max, 5, 0x20, out);
        }

        for &(name, value) in headers {
            if let Some((idx, exact)) = find_static(name, value) {
                if exact {
                    encode_int(idx, 7, 0x80, out);
                    continue;
                }
                if let Some((didx, _)) = self.dynamic.find_entry::<true>(name, value) {
                    encode_int(didx, 7, 0x80, out);
                    continue;
                }
                self.encode_literal_field(idx, name, value, out);
                continue;
            }

            if let Some((didx, exact)) = self.dynamic.find_entry::<false>(name, value) {
                if exact {
                    encode_int(didx, 7, 0x80, out);
                } else {
                    self.encode_literal_field(didx, name, value, out);
                }
                continue;
            }

            self.encode_literal_field(0, name, value, out);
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

    #[inline]
    fn is_sensitive(name: &[u8]) -> bool {
        matches!(name, b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie")
    }
}
