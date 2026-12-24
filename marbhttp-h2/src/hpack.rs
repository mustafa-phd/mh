//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table
//! backed by shared `marbhttp-header-secure` binary HTTP codec primitives.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{
    copy_short_padded, encode_string_prefixed_vec, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, ArenaEntry, DynamicArena,
    FieldBlock, StringCodecError, TwoWayIndex, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
};
use marbhttp_header_secure::huffman::{HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{Header as SpanHeader, Span};

pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

const STATIC_FAST_CAP: usize = 6;
const DYN_META_IS_PRIORITY: u8 = 1 << 7;
const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
const EXACT_SETS: usize = 64;
const NAME_SETS: usize = 32;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);

macro_rules! static_tbl { ($($k:literal => $v:literal;)*) => { [$(($k, $v),)*] }; }

/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = static_tbl! {
    b":authority" => b""; b":method" => b"GET"; b":method" => b"POST"; b":path" => b"/"; b":path" => b"/index.html";
    b":scheme" => b"http"; b":scheme" => b"https"; b":status" => b"200"; b":status" => b"204"; b":status" => b"206";
    b":status" => b"304"; b":status" => b"400"; b":status" => b"404"; b":status" => b"500"; b"accept-charset" => b"";
    b"accept-encoding" => b"gzip, deflate"; b"accept-language" => b""; b"accept-ranges" => b""; b"accept" => b"";
    b"access-control-allow-origin" => b""; b"age" => b""; b"allow" => b""; b"authorization" => b""; b"cache-control" => b"";
    b"content-disposition" => b""; b"content-encoding" => b""; b"content-language" => b""; b"content-length" => b"";
    b"content-location" => b""; b"content-range" => b""; b"content-type" => b""; b"cookie" => b""; b"date" => b"";
    b"etag" => b""; b"expect" => b""; b"expires" => b""; b"from" => b""; b"host" => b""; b"if-match" => b"";
    b"if-modified-since" => b""; b"if-none-match" => b""; b"if-range" => b""; b"if-unmodified-since" => b"";
    b"last-modified" => b""; b"link" => b""; b"location" => b""; b"max-forwards" => b""; b"proxy-authenticate" => b"";
    b"proxy-authorization" => b""; b"range" => b""; b"referer" => b""; b"refresh" => b""; b"retry-after" => b"";
    b"server" => b""; b"set-cookie" => b""; b"strict-transport-security" => b""; b"transfer-encoding" => b"";
    b"user-agent" => b""; b"vary" => b""; b"via" => b""; b"www-authenticate" => b"";
};

compact_items! {
    #[inline(always)] fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
        let len = a.len();
        if len != b.len() { return false; }
        if len >= 8 {
            let (a0, b0) = (u64::from_ne_bytes(*a.first_chunk::<8>().unwrap()), u64::from_ne_bytes(*b.first_chunk::<8>().unwrap()));
            let (a1, b1) = (u64::from_ne_bytes(*a.last_chunk::<8>().unwrap()), u64::from_ne_bytes(*b.last_chunk::<8>().unwrap()));
            if ((a0 ^ b0) | (a1 ^ b1)) != 0 { return false; }
            if len <= 16 { return true; }
            let mut i = 8usize;
            while i + 8 <= len - 8 {
                if u64::from_ne_bytes(a[i..i + 8].try_into().unwrap()) != u64::from_ne_bytes(b[i..i + 8].try_into().unwrap()) { return false; }
                i += 8;
            }
            return u64::from_ne_bytes(a[len - 16..len - 8].try_into().unwrap()) == u64::from_ne_bytes(b[len - 16..len - 8].try_into().unwrap());
        }
        if len >= 4 {
            let (a0, b0) = (u32::from_ne_bytes(*a.first_chunk::<4>().unwrap()), u32::from_ne_bytes(*b.first_chunk::<4>().unwrap()));
            let (a1, b1) = (u32::from_ne_bytes(*a.last_chunk::<4>().unwrap()), u32::from_ne_bytes(*b.last_chunk::<4>().unwrap()));
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1])
    }
    #[inline(always)] const fn static_name_slot(name: &[u8]) -> usize {
        let len = name.len();
        let h = ((name[0] as u32) | ((name[1] as u32) << 8) | ((name[len - 2] as u32) << 16) | ((name[len - 1] as u32) << 24)) ^ ((len as u32) << 5);
        ((h.wrapping_mul(1429) >> 14) & 127) as usize
    }
    const STATIC_NAME_HASH: [u8; 128] = {
        let (mut t, mut i) = ([0u8; 128], 14usize);
        while i < STATIC_TABLE.len() { let slot = static_name_slot(STATIC_TABLE[i].0); assert!(t[slot] == 0); t[slot] = (i + 1) as u8; i += 1; }
        t
    };
    #[inline(always)] fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if name.len() < 3 { return None; }
        if name[0] == b':' {
            return match name.len() {
                5 if name == b":path" => Some(if value == b"/" { (4, true) } else if eq_bytes(value, b"/index.html") { (5, true) } else { (4, false) }),
                7 => match name[2] {
                    b'e' if name == b":method" => Some(if value == b"GET" { (2, true) } else if value == b"POST" { (3, true) } else { (2, false) }),
                    b'c' if name == b":scheme" => Some(if value == b"http" { (6, true) } else if value == b"https" { (7, true) } else { (6, false) }),
                    b't' if name == b":status" => Some(match value { b"200" => (8, true), b"204" => (9, true), b"206" => (10, true), b"304" => (11, true), b"400" => (12, true), b"404" => (13, true), b"500" => (14, true), _ => (8, false) }),
                    _ => None,
                },
                10 if eq_bytes(name, b":authority") => Some((1, value.is_empty())),
                _ => None,
            };
        }
        let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
        if idx != 0 && eq_bytes(STATIC_TABLE[idx - 1].0, name) { return Some((idx, if idx == 16 { eq_bytes(value, b"gzip, deflate") } else { value.is_empty() })); }
        None
    }
    const STATIC_ARENA_LEN: usize = { let (mut sum, mut i) = (0usize, 0usize); while i < STATIC_TABLE.len() { sum += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len(); i += 1; } sum };
    const STATIC_PACKED: ([u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(u16, u8, u8); 62]) = {
        let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 62], 0usize, 0usize);
        while i < STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[i];
            let mut j = 0usize; while j < k.len() { buf[off + j] = k[j]; j += 1; }
            let mut m = 0usize; while m < v.len() { buf[off + k.len() + m] = v[m]; m += 1; }
            let total = k.len() + v.len();
            meta[i + 1] = (off as u16, k.len() as u8, total as u8);
            off += total; i += 1;
        }
        (buf, meta)
    };
    const STATIC_SPAN_HEADERS: [SpanHeader; 64] = {
        let (mut hdrs, mut i) = ([SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 64], 0usize);
        while i < STATIC_TABLE.len() {
            let (off, nlen, total) = STATIC_PACKED.1[i + 1];
            hdrs[i] = SpanHeader { name: Span { off: off as u32, len: nlen as u32 }, value: Span { off: (off as u32) + (nlen as u32), len: (total - nlen) as u32 } };
            i += 1;
        }
        hdrs
    };
    const PROV_PACK: [u64; 16] = {
        let (mut t, mut f) = ([0u64; 16], 0usize);
        while f < 16 {
            t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48);
            f += 1;
        }
        t
    };
    const STATIC_PROV_FLAGS: [u8; 64] = {
        let (mut f, mut i) = ([0u8; 64], 1usize);
        while i <= STATIC_TABLE.len() {
            f[i] = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 };
            i += 1;
        }
        f
    };
    const STATIC_META_U32: [u32; 64] = {
        let (mut m, mut i) = ([0u32; 64], 1usize);
        while i <= STATIC_TABLE.len() {
            let (off, nlen, total) = STATIC_PACKED.1[i];
            m[i] = (off as u32) | ((nlen as u32) << 12) | ((total as u32) << 18) | (((STATIC_PROV_FLAGS[i] & 0x0F) as u32) << 24);
            i += 1;
        }
        m
    };
    #[inline(always)] const fn map_str_err(e: StringCodecError) -> H2Error {
        match e {
            StringCodecError::Incomplete => H2Error::CompressionError,
            StringCodecError::IntegerOverflow => H2Error::IntegerOverflow,
            StringCodecError::TooLarge => H2Error::HeaderListTooLarge,
            StringCodecError::InvalidHuffman => H2Error::InvalidHuffman,
        }
    }
    /// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
    #[inline(always)] pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
        let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Incomplete => H2Error::CompressionError, PrefixedIntError::Overflow => H2Error::IntegerOverflow })?;
        Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
    }
    /// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
    #[inline(always)] pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
        prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out);
    }
    #[inline(always)] fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) { encode_string_prefixed_vec(s, 7, 0x80, 0x00, use_huffman, out); }
    #[inline(always)] const fn hash_static_exact(static_idx: u8, value: &[u8]) -> usize { (fast_hash_slice(value) ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) as usize }
}

compact_items! {
    /// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction
    /// backed by [`DynamicArena`] with zero per-entry heap allocations and O(1) ring-buffer indexing.
    #[derive(Clone, Debug)] pub struct DynamicTable { arena: DynamicArena<u8> }
    /// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets
    /// backed by shared [`FieldBlock`] with a zero-copy static-only fast path.
    #[derive(Clone, Debug)] pub struct HeaderBlockScratch {
        block: FieldBlock,
        static_headers: [SpanHeader; STATIC_FAST_CAP],
        static_indices: [u8; STATIC_FAST_CAP],
        static_len: u8,
        priority_val: Span,
    }
    /// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
    #[derive(Clone, Debug)] pub struct HpackDecoder { dynamic: DynamicTable, protocol_max_table_size: usize, required_table_size_update: Option<usize>, has_dyn_priority: bool }
    /// RFC 7541 HPACK encoder with O(1) 2-way dynamic-table hash indexing and single-pass Huffman compression.
    #[derive(Clone, Debug)] pub struct HpackEncoder { dynamic: DynamicTable, exact_slots: TwoWayIndex, name_slots: TwoWayIndex, use_huffman: bool, announced_size: usize, pending_min_size: Option<usize>, pending_final_size: Option<usize> }
}

impl DynamicTable {
    /// Creates an empty dynamic table with `max_size` bytes.
    #[inline]
    pub const fn new(max_size: usize) -> Self {
        Self { arena: DynamicArena::new(max_size) }
    }
    pub_getters! {
        #[inline] const size(&self) -> usize => self.arena.size(), "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] const max_size(&self) -> usize => self.arena.capacity(), "Current maximum byte capacity.";
        #[inline] const len(&self) -> usize => self.arena.len(), "Number of entries currently stored.";
        #[inline] const is_empty(&self) -> bool => self.arena.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }
    compact_items! {
        /// Looks up a 0-based dynamic entry (`0` is the most recently inserted entry).
        #[inline] pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> { self.arena.get_newest(dyn_index) }
        #[inline(always)] fn get_entry_padded(&self, dyn_index: usize) -> Option<(&[u8], usize, usize, usize, u8)> {
            let e = self.arena.get_newest_meta(dyn_index)?;
            Some((self.arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta))
        }
        #[inline(always)] fn get_meta_by_tag_nonzero(&self, tag: u64) -> Option<(usize, ArenaEntry<u8>)> {
            let abs = tag - 1;
            let e = self.arena.get_absolute_meta(abs)?;
            Some((STATIC_TABLE.len() + 1 + (self.arena.insert_count() - 1 - abs) as usize, e))
        }
        #[inline(always)] fn get_meta_by_tag(&self, tag: u64) -> Option<(usize, ArenaEntry<u8>)> {
            if tag == 0 { return None; }
            self.get_meta_by_tag_nonzero(tag)
        }
        /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
        #[inline] pub fn set_max_size(&mut self, new_max: usize) { self.arena.set_capacity(new_max); }
        /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
        #[inline] pub fn insert(&mut self, name: &[u8], value: &[u8]) { self.arena.insert(name, value, 0, true); }
        #[inline(always)] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u8) -> Option<u64> { self.arena.insert(name, value, meta, true) }
    }
}

impl_default!(HeaderBlockScratch => Self::new());

impl HeaderBlockScratch {
    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_len != 0 { &STATIC_PACKED.0[..STATIC_ARENA_LEN] } else { self.block.buffer() }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => if self.static_len != 0 { &self.static_headers[..self.static_len as usize] } else { self.block.headers() }, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => if self.static_len != 0 { self.static_len as usize } else { self.block.len() }, "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.len() == 0, "Returns `true` when no headers are stored.";
    }
    compact_items! {
        /// Creates an empty scratch buffer backed purely by inline storage (zero heap allocations).
        #[inline] pub const fn new() -> Self {
            const Z: SpanHeader = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
            Self { block: FieldBlock::new(), static_headers: [Z; STATIC_FAST_CAP], static_indices: [0; STATIC_FAST_CAP], static_len: 0, priority_val: SPAN_NONE }
        }
        /// Clears decoded headers while preserving any allocated capacity for reuse.
        #[inline(always)] pub fn clear(&mut self) {
            (self.static_len, self.priority_val) = (0, SPAN_NONE);
            self.block.clear();
        }
        #[cold] #[inline(never)] fn materialize_static(&mut self) {
            let n = self.static_len as usize;
            if n == 0 { return; }
            self.static_len = 0;
            self.block.clear();
            for i in 0..n {
                let idx = self.static_indices[i] as usize;
                let (off, nlen, total) = STATIC_PACKED.1[idx];
                self.block.push_packed_pair_padded(&STATIC_PACKED.0, off as usize, total as usize, nlen as usize, STATIC_PROV_FLAGS[idx]);
            }
        }
        /// Returns `(name, value)` byte slices for header index `idx`.
        #[inline] pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(idx)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`, RFC 7541 §6.2.3).
        #[inline] pub fn is_never_indexed(&self, idx: usize) -> bool { self.static_len == 0 && self.block.is_never_indexed(idx) }
        /// Appends a `(name, value)` pair directly into the scratch buffer (useful for tests/bridges).
        #[inline(always)] pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> { self.push_raw_prefixed(name, &[], value).map(|_| ()) }
        #[inline(always)] pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
            if self.static_len == 0 { return self.block.validation_provenance(); }
            let mut p = 0u64;
            for (i, &idx) in self.static_indices[..self.static_len as usize].iter().enumerate() { p |= PROV_PACK[(STATIC_PROV_FLAGS[(idx & 63) as usize] & 0x0F) as usize] << i; }
            ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
        }
        #[inline(always)] pub(crate) const fn priority_value(&self) -> Option<Span> { if self.priority_val.off == u32::MAX { None } else { Some(self.priority_val) } }
        #[inline] pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
            if self.static_len != 0 { self.materialize_static(); }
            ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
            Ok(self.block.push_prefixed(name, val_prefix, value))
        }
        #[inline] pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
            if self.static_len != 0 { self.materialize_static(); }
            ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
            Ok(self.block.push_lower_name(name, value))
        }
    }
}

impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }
    compact_items! {
        /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
        #[inline] pub const fn new(protocol_max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: None, has_dyn_priority: false } }
        /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory dynamic table size update when reduced.
        #[inline] pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
            self.protocol_max_table_size = max_size;
            if max_size < self.dynamic.max_size() {
                self.dynamic.set_max_size(max_size);
                self.required_table_size_update = Some(self.required_table_size_update.map_or(max_size, |m| m.min(max_size)));
            } else if let Some(req) = self.required_table_size_update { self.required_table_size_update = Some(req.min(max_size)); }
        }
        /// Raises the initial table size ceiling before initial `SETTINGS ACK` without requiring a size update.
        #[inline] pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
            if max_size > self.protocol_max_table_size { self.protocol_max_table_size = max_size; }
            if max_size > self.dynamic.max_size() { self.dynamic.set_max_size(max_size); }
        }
        #[inline(always)] fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (padded, off, total, nlen, meta) = if index <= STATIC_TABLE.len() {
                let m = STATIC_META_U32[index];
                (&STATIC_PACKED.0[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8)
            } else {
                self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?
            };
            *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
            ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
            scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
            if self.has_dyn_priority && (meta & DYN_META_IS_PRIORITY) != 0 && scratch.priority_val.off == u32::MAX {
                if let Some(h) = scratch.block.headers().last() { scratch.priority_val = h.value; }
            }
            Ok(())
        }
        /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
        #[inline(always)] pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
            let max_list = max_header_list_size.min(u32::MAX as usize);
            if self.required_table_size_update.is_none() & self.dynamic.is_empty() & !block.is_empty() & (block.len() <= STATIC_FAST_CAP) & (max_list >= STATIC_FAST_CAP * 60) {
                let mut ok = true;
                for ((dst_h, dst_i), &b) in scratch.static_headers.iter_mut().zip(&mut scratch.static_indices).zip(block) {
                    let idx0 = b.wrapping_sub(0x81);
                    ok &= idx0 < 61;
                    *dst_h = STATIC_SPAN_HEADERS[(idx0 & 63) as usize];
                    *dst_i = idx0.wrapping_add(1);
                }
                if ok {
                    (scratch.static_len, scratch.priority_val) = (block.len() as u8, SPAN_NONE);
                    return Ok(());
                }
            }
            scratch.clear();
            self.decode_loop(block, max_list, scratch)
        }
        #[cold] #[inline(never)] fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
            let (mut pos, mut size_updates) = (0usize, 0u8);
            while pos < block.len() && (block[pos] & 0xE0) == 0x20 {
                size_updates += 1;
                ensure!(size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max);
                if self.required_table_size_update.is_some_and(|req| new_max <= req) { self.required_table_size_update = None; }
            }
            ensure!(self.required_table_size_update.is_none(), H2Error::InvalidDynamicTableSizeUpdate);
            Ok(pos)
        }
        #[inline(never)] fn insert_decoded_dyn(&mut self, buf: &[u8], name_span: Span, val_span: Span, name_prov: u8, vf: u8, is_prio: bool) {
            let (nb, vb) = (name_span.as_slice(buf), val_span.as_slice(buf));
            let nc = (name_prov & PROV_VALID_NAME) != 0 || is_valid_strict_header_name(nb);
            let nf = (name_prov & PROV_NON_FORBIDDEN) != 0 || (nc && nb != b"te" && !is_forbidden_header_name(nb));
            let vc = (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_valid_strict_header_value(vb);
            let pc = (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (nb == b":path" && is_valid_strict_pchar(vb));
            let meta = u8::from(nc) | (u8::from(vc) << 1) | (u8::from(nf) << 2) | (u8::from(pc) << 3) | (u8::from(is_prio) << 7);
            if is_prio { self.has_dyn_priority = true; }
            self.dynamic.insert_with_meta(nb, vb, meta);
        }
        #[cold] #[inline(never)] fn decode_indexed_run_slow(&self, block: &[u8], pos: &mut usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (entries, dyn_buf, head, count) = self.dynamic.arena.ring_parts();
            let (mask, top) = (entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
            let (mut p, mut lsz, has_prio) = (*pos, *list_size, self.has_dyn_priority);
            while p < block.len() {
                let bx = block[p];
                if bx <= 0x80 || bx == 0xFF { break; }
                p += 1;
                let index = (bx & 0x7F) as usize;
                let (padded, off, total, nlen, meta) = if index <= STATIC_TABLE.len() {
                    let m = STATIC_META_U32[index];
                    (&STATIC_PACKED.0[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8)
                } else {
                    let dyn_idx = index - STATIC_TABLE.len() - 1;
                    ensure!(dyn_idx < count, H2Error::InvalidTableIndex);
                    let e = entries[top.wrapping_sub(dyn_idx) & mask];
                    (dyn_buf, e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta)
                };
                lsz = lsz.saturating_add(total + HPACK_ENTRY_OVERHEAD);
                ensure!(lsz <= max_list, H2Error::HeaderListTooLarge);
                scratch.block.push_packed_pair_indexed(padded, off, total, nlen, meta & 0x0F);
                if has_prio && (meta & DYN_META_IS_PRIORITY) != 0 && scratch.priority_val.off == u32::MAX {
                    if let Some(h) = scratch.block.headers().last() { scratch.priority_val = h.value; }
                }
            }
            (*pos, *list_size) = (p, lsz);
            Ok(())
        }
        #[inline(never)] fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            'fast: {
                if self.required_table_size_update.is_none() && !self.has_dyn_priority && (self.dynamic.size() <= 4096) && (block.len() <= (max_list >> 12)) {
                    let (entries, dyn_buf, head, count) = self.dynamic.arena.ring_parts();
                    let (mask, top) = (entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                    for (pos, &bx) in block.iter().enumerate() {
                        let idx0 = bx.wrapping_sub(0x81);
                        if idx0 >= 126 {
                            if pos == 0 { break 'fast; }
                            return self.decode_loop_from(block, pos, max_list, scratch);
                        }
                        let idx = (idx0 + 1) as usize;
                        let (padded, off, total, nlen, flags) = if idx <= STATIC_TABLE.len() {
                            let m = STATIC_META_U32[idx];
                            (&STATIC_PACKED.0[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8)
                        } else {
                            let dyn_idx = idx - STATIC_TABLE.len() - 1;
                            ensure!(dyn_idx < count, H2Error::InvalidTableIndex);
                            let e = entries[top.wrapping_sub(dyn_idx) & mask];
                            (dyn_buf, e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta & 0x0F)
                        };
                        scratch.block.push_packed_pair_indexed(padded, off, total, nlen, flags);
                    }
                    return Ok(());
                }
            }
            let pos = if self.required_table_size_update.is_some() || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
                self.decode_leading_size_updates(block)?
            } else { 0 };
            self.decode_loop_from(block, pos, max_list, scratch)
        }
        #[inline(never)] fn decode_loop_from(&mut self, block: &[u8], mut pos: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let mut list_size = scratch.block.buffer().len() + scratch.block.len() * HPACK_ENTRY_OVERHEAD;
            while pos < block.len() {
                let b = block[pos];
                if b > 0x80 && b < 0xFF {
                    if !self.has_dyn_priority {
                        if let Some(parts) = scratch.block.inline_parts_mut() {
                            let (ibuf, ibuf_len, ihdrs, ihdr_len, iprov) = (parts.buf, parts.buf_len, parts.headers, parts.hdr_len, parts.prov_packed);
                            let (entries, dyn_buf, head, count) = self.dynamic.arena.ring_parts();
                            let (mask, top) = (entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                            let (start_bpos, start_hpos) = (*ibuf_len, *ihdr_len);
                            let (mut bpos, mut hpos, mut prov) = (start_bpos, start_hpos, *iprov);
                            let fast_budget = hpos <= 16 && list_size.saturating_add(FIELD_BLOCK_INLINE_BUF - start_bpos + (16 - start_hpos) * HPACK_ENTRY_OVERHEAD) <= max_list;
                            while pos < block.len() && hpos < 16 {
                                let bx = block[pos];
                                if bx <= 0x80 || bx == 0xFF { break; }
                                let idx = (bx & 0x7F) as usize;
                                let (total, nlen, flags) = if idx <= STATIC_TABLE.len() {
                                    let m = STATIC_META_U32[idx];
                                    let total = ((m >> 18) & 0x3F) as usize;
                                    if total > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                                    if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                                    let o = (m & 0xFFF) as usize;
                                    ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]);
                                    (total, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8)
                                } else {
                                    let dyn_idx = idx - STATIC_TABLE.len() - 1;
                                    ensure!(dyn_idx < count, H2Error::InvalidTableIndex);
                                    let e = entries[top.wrapping_sub(dyn_idx) & mask];
                                    let total = (e.name_len + e.val_len) as usize;
                                    if total > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                                    if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                                    copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total);
                                    (total, e.name_len as usize, e.meta & 0x0F)
                                };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                                prov |= PROV_PACK[(flags & 0x0F) as usize] << hpos;
                                bpos += total; hpos += 1; pos += 1;
                            }
                            if fast_budget { list_size += (bpos - start_bpos) + (hpos - start_hpos) * HPACK_ENTRY_OVERHEAD; }
                            (*ibuf_len, *ihdr_len, *iprov) = (bpos, hpos, prov);
                            if pos == block.len() || block[pos] <= 0x80 || block[pos] == 0xFF { continue; }
                        }
                    }
                    self.decode_indexed_run_slow(block, &mut pos, &mut list_size, max_list, scratch)?;
                    continue;
                }
                if (b & 0x80) != 0 {
                    ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                    let (index, n) = decode_int(&block[pos..], 7)?;
                    pos += n;
                    self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                    continue;
                }
                if (b & 0xE0) == 0x20 { return Err(H2Error::InvalidDynamicTableSizeUpdate); }
                let (prefix_bits, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
                let low = b & mask;
                let index = if low < mask { pos += 1; low as usize }
                else if let Some(&b1) = block.get(pos + 1) {
                    if b1 < 0x80 { pos += 2; (mask as usize) + (b1 as usize) } else { let (idx, n) = decode_int(&block[pos..], prefix_bits)?; pos += n; idx }
                } else { return Err(H2Error::CompressionError); };
                let rem_budget = max_list.saturating_sub(list_size);
                ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
                let max_kv_bytes = rem_budget - HPACK_ENTRY_OVERHEAD;
                let (name_span, name_prov, is_prio) = if index != 0 && index <= STATIC_TABLE.len() {
                    let (off, nlen, _) = STATIC_PACKED.1[index];
                    let nl = nlen as usize;
                    ensure!(nl <= max_kv_bytes, H2Error::HeaderListTooLarge);
                    (scratch.block.append_bytes_padded(&STATIC_PACKED.0, off as usize, nl), STATIC_PROV_FLAGS[index] & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), false)
                } else if index == 0 {
                    let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv_bytes).map_err(map_str_err)?;
                    pos += n;
                    let nb = span.as_slice(scratch.block.buffer());
                    let is_p = span.len == 8 && nb == b"priority";
                    let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0;
                    let non_forb = clean_n && nb != b"te" && !is_forbidden_header_name(nb);
                    (span, u8::from(clean_n) | (u8::from(non_forb) << 2), is_p)
                } else {
                    let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                    ensure!(nlen <= max_kv_bytes, H2Error::HeaderListTooLarge);
                    (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta & DYN_META_IS_PRIORITY) != 0)
                };
                let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv_bytes - name_span.len as usize).map_err(map_str_err)?;
                pos += n;
                list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
                scratch.block.push_span_header_provenance(
                    SpanHeader { name: name_span, value: val_span },
                    (name_prov & PROV_VALID_NAME) != 0,
                    (vf & HUFF_FLAG_CLEAN_VALUE) != 0,
                    (name_prov & PROV_NON_FORBIDDEN) != 0,
                    (vf & HUFF_FLAG_CLEAN_PCHAR) != 0,
                    (mode & 1) != 0,
                );
                if is_prio && scratch.priority_val.off == u32::MAX { scratch.priority_val = val_span; }
                if mode == 2 { self.insert_decoded_dyn(scratch.block.buffer(), name_span, val_span, name_prov, vf, is_prio); }
            }
            Ok(())
        }
    }
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
    }
    compact_items! {
        /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
        #[inline] pub const fn new(max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(max_table_size), exact_slots: TwoWayIndex::new(EXACT_SETS), name_slots: TwoWayIndex::new(NAME_SETS), use_huffman: true, announced_size: max_table_size, pending_min_size: None, pending_final_size: None } }
        /// Enables or disables automatic Huffman encoding of string literals.
        #[inline] pub fn set_use_huffman(&mut self, use_huffman: bool) { self.use_huffman = use_huffman; }
        /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
        pub fn set_max_table_size(&mut self, new_max: usize) {
            if new_max == self.dynamic.max_size() && new_max >= self.announced_size && self.pending_min_size.is_none() { return; }
            self.queue_size_update(new_max);
        }
        #[inline] pub(crate) fn queue_size_update(&mut self, new_max: usize) {
            self.dynamic.set_max_size(new_max);
            (self.pending_min_size, self.pending_final_size) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max));
        }
        #[inline] pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) {
            if let Some(min_sz) = self.pending_min_size {
                encode_int(min_sz, 5, 0x20, out);
                if let Some(final_sz) = self.pending_final_size {
                    if final_sz != min_sz { encode_int(final_sz, 5, 0x20, out); }
                }
            }
        }
        #[inline] pub(crate) fn commit_pending_size_updates(&mut self) {
            if let Some(min_sz) = self.pending_min_size.take() {
                self.announced_size = min_sz;
                if let Some(final_sz) = self.pending_final_size.take() {
                    if final_sz != min_sz { self.announced_size = final_sz; }
                }
            }
        }
        #[inline] fn encode_header_stateless(&self, name: &[u8], value: &[u8], mode: IndexingMode, dyn_active: bool, out: &mut Vec<u8>) {
            match mode {
                IndexingMode::Indexed => match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => {
                        if dyn_active {
                            let he = hash_static_exact(idx as u8, value);
                            if let Some(didx) = self.find_dyn_exact_static(he, idx as u8, value) { encode_int(didx, 7, 0x80, out); return; }
                        }
                        let p = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10u8 } else { 0x00 };
                        encode_int(idx, 4, p, out);
                        encode_string(value, self.use_huffman, out);
                    }
                    None => {
                        let nidx = if dyn_active {
                            let he = fast_hash_pair(name, value) as usize;
                            if let Some(didx) = self.find_dyn_exact_custom(he, name, value) { encode_int(didx, 7, 0x80, out); return; }
                            self.find_dyn_name(fast_hash_slice(name) as usize, name).unwrap_or(0)
                        } else { 0 };
                        encode_int(nidx, 4, 0x00, out);
                        if nidx == 0 { encode_string(name, self.use_huffman, out); }
                        encode_string(value, self.use_huffman, out);
                    }
                },
                IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, 0x00, out),
                IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
            }
        }
        #[cold] #[inline(never)] pub(crate) fn encode_into_stateless(&self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            self.peek_pending_size_updates(out);
            let dyn_active = !self.dynamic.is_empty();
            for &(n, v) in headers { self.encode_header_stateless(n, v, IndexingMode::Indexed, dyn_active, out); }
        }
        #[cold] #[inline(never)] pub(crate) fn encode_headers_with_modes_stateless(&self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
            self.peek_pending_size_updates(out);
            let dyn_active = !self.dynamic.is_empty();
            for &(n, v, m) in headers { self.encode_header_stateless(n, v, m, dyn_active, out); }
        }
        #[cold] #[inline(never)] fn check_dyn_static_tag(&self, buf: &[u8], tag: u64, static_idx: u8, value: &[u8]) -> Option<usize> {
            let (idx, e) = self.dynamic.get_meta_by_tag_nonzero(tag)?;
            let vs = (e.off + e.name_len) as usize;
            (e.meta == static_idx && e.val_len as usize == value.len() && eq_bytes(&buf[vs..vs + value.len()], value)).then_some(idx)
        }
        #[cold] #[inline(never)] fn check_dyn_custom_tag(&self, buf: &[u8], tag: u64, name: &[u8], value: &[u8]) -> Option<usize> {
            let (idx, e) = self.dynamic.get_meta_by_tag_nonzero(tag)?;
            if e.meta == 0 && e.name_len as usize == name.len() && e.val_len as usize == value.len() {
                let (start, vs) = (e.off as usize, e.off as usize + name.len());
                if eq_bytes(&buf[vs..vs + value.len()], value) && eq_bytes(&buf[start..vs], name) { return Some(idx); }
            }
            None
        }
        #[inline(always)] fn find_dyn_exact_static_in(&self, buf: &[u8], h_exact: usize, static_idx: u8, value: &[u8]) -> Option<usize> {
            let [t0, t1] = self.exact_slots.get(h_exact);
            if t0 != 0 {
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag_nonzero(t0) {
                    let vs = (e.off + e.name_len) as usize;
                    if e.meta == static_idx && e.val_len as usize == value.len() && eq_bytes(&buf[vs..vs + value.len()], value) { return Some(idx); }
                }
                if t1 != 0 { return self.check_dyn_static_tag(buf, t1, static_idx, value); }
            }
            None
        }
        #[inline(always)] fn find_dyn_exact_custom_in(&self, buf: &[u8], h_exact: usize, name: &[u8], value: &[u8]) -> Option<usize> {
            let [t0, t1] = self.exact_slots.get(h_exact);
            if t0 != 0 {
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag_nonzero(t0) {
                    if e.meta == 0 && e.name_len as usize == name.len() && e.val_len as usize == value.len() {
                        let (start, vs) = (e.off as usize, e.off as usize + name.len());
                        if eq_bytes(&buf[vs..vs + value.len()], value) && eq_bytes(&buf[start..vs], name) { return Some(idx); }
                    }
                }
                if t1 != 0 { return self.check_dyn_custom_tag(buf, t1, name, value); }
            }
            None
        }
        #[inline(always)] fn find_dyn_exact_static(&self, h_exact: usize, static_idx: u8, value: &[u8]) -> Option<usize> {
            self.find_dyn_exact_static_in(self.dynamic.arena.buffer(), h_exact, static_idx, value)
        }
        #[inline(always)] fn find_dyn_exact_custom(&self, h_exact: usize, name: &[u8], value: &[u8]) -> Option<usize> {
            self.find_dyn_exact_custom_in(self.dynamic.arena.buffer(), h_exact, name, value)
        }
        #[inline(always)] fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
            let buf = self.dynamic.arena.buffer();
            for tag in self.name_slots.get(h_name) {
                if tag == 0 { break; }
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                    if e.meta == 0 && e.name_len as usize == name.len() && eq_bytes(&buf[e.off as usize..e.off as usize + name.len()], name) { return Some(idx); }
                }
            }
            None
        }
        #[inline] fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
            if self.dynamic.max_size() == 0 { return; }
            let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else { return };
            let tag = abs + 1;
            self.exact_slots.insert(h_exact, tag);
            if static_idx == 0 { self.name_slots.insert(h_name, tag); }
        }
        #[inline(never)] fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(usize, usize)>, out: &mut Vec<u8>) {
            let sensitive = static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0;
            let volatile = static_idx != 0 && ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0;
            let max_sz = self.dynamic.max_size();
            let anti_thrash_cap = if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            let can_index = !sensitive && !volatile && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= anti_thrash_cap;
            if sensitive { encode_int(name_idx, 4, 0x10, out); } else if !can_index { encode_int(name_idx, 4, 0x00, out); } else { encode_int(name_idx, 6, 0x40, out); }
            if name_idx == 0 { encode_string(name, self.use_huffman, out); }
            encode_string(value, self.use_huffman, out);
            if can_index {
                let (hn, he) = hashes.unwrap_or_else(|| if static_idx != 0 { (0, hash_static_exact(static_idx, value)) } else { (fast_hash_slice(name) as usize, fast_hash_pair(name, value) as usize) });
                self.insert_dyn(hn, he, static_idx, name, value);
            }
        }
        #[inline] fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
            if let Some(min_sz) = self.pending_min_size.take() {
                encode_int(min_sz, 5, 0x20, out);
                self.announced_size = min_sz;
                if let Some(final_sz) = self.pending_final_size.take() {
                    if final_sz != min_sz {
                        encode_int(final_sz, 5, 0x20, out);
                        self.announced_size = final_sz;
                    }
                }
            }
        }
        #[inline] fn encode_literal_no_index(&self, name: &[u8], value: &[u8], prefix_mask: u8, out: &mut Vec<u8>) {
            let nidx = find_static(name, value).map(|(i, _)| i).or_else(|| (!self.dynamic.is_empty()).then(|| self.find_dyn_name(fast_hash_slice(name) as usize, name)).flatten()).unwrap_or(0);
            encode_int(nidx, 4, prefix_mask, out);
            if nidx == 0 { encode_string(name, self.use_huffman, out); }
            encode_string(value, self.use_huffman, out);
        }
        #[inline(always)] fn encode_indexed_header(&mut self, name: &[u8], value: &[u8], dyn_active: bool, out: &mut Vec<u8>) {
            match find_static(name, value) {
                Some((idx, true)) => out.push(0x80 | (idx as u8)),
                Some((idx, false)) => {
                    if dyn_active {
                        let he = hash_static_exact(idx as u8, value);
                        if let Some(didx) = self.find_dyn_exact_static(he, idx as u8, value) { encode_int(didx, 7, 0x80, out); return; }
                        self.encode_literal_field(idx, idx as u8, name, value, Some((0, he)), out);
                    } else { self.encode_literal_field(idx, idx as u8, name, value, None, out); }
                }
                None => {
                    if dyn_active {
                        let he = fast_hash_pair(name, value) as usize;
                        if let Some(didx) = self.find_dyn_exact_custom(he, name, value) { encode_int(didx, 7, 0x80, out); return; }
                        let hn = fast_hash_slice(name) as usize;
                        self.encode_literal_field(self.find_dyn_name(hn, name).unwrap_or(0), 0, name, value, Some((hn, he)), out);
                    } else { self.encode_literal_field(0, 0, name, value, None, out); }
                }
            }
        }
        #[inline(never)] fn encode_no_dyn<const HUFF: bool>(headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            for &(name, value) in headers {
                match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => {
                        let p = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10u8 } else { 0x00 };
                        if idx < 15 { out.push(p | (idx as u8)); } else { out.extend_from_slice(&[p | 0x0F, (idx - 15) as u8]); }
                        encode_string(value, HUFF, out);
                    }
                    None => { out.push(0x00); encode_string(name, HUFF, out); encode_string(value, HUFF, out); }
                }
            }
        }
        #[inline(never)] fn encode_warm_dyn(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            let buf = self.dynamic.arena.buffer();
            let (mut fast, mut flen, mut idx_pos) = ([0u8; 32], 0usize, 0usize);
            for &(n, v) in headers {
                if flen == fast.len() { break; }
                let byte = match find_static(n, v) {
                    Some((idx, true)) => 0x80 | (idx as u8),
                    Some((idx, false)) => {
                        let he = hash_static_exact(idx as u8, v);
                        match self.find_dyn_exact_static_in(buf, he, idx as u8, v) {
                            Some(didx) if didx < 127 => 0x80 | (didx as u8),
                            _ => break,
                        }
                    }
                    None => {
                        let he = fast_hash_pair(n, v) as usize;
                        match self.find_dyn_exact_custom_in(buf, he, n, v) {
                            Some(didx) if didx < 127 => 0x80 | (didx as u8),
                            _ => break,
                        }
                    }
                };
                fast[flen] = byte;
                flen += 1;
                idx_pos += 1;
            }
            if flen > 0 { out.extend_from_slice(&fast[..flen]); }
            if idx_pos < headers.len() {
                for &(n, v) in &headers[idx_pos..] { self.encode_indexed_header(n, v, true, out); }
            }
        }
        /// Encodes a slice of `(name, value)` header pairs into `out`.
        pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); }
            if self.dynamic.max_size() == 0 {
                out.reserve(headers.len() * 2);
                if self.use_huffman { Self::encode_no_dyn::<true>(headers, out); } else { Self::encode_no_dyn::<false>(headers, out); }
                return;
            }
            if !self.dynamic.is_empty() { self.encode_warm_dyn(headers, out); return; }
            out.reserve(headers.len() * 2);
            let mut dyn_active = false;
            for &(n, v) in headers {
                self.encode_indexed_header(n, v, dyn_active, out);
                if !dyn_active { dyn_active = !self.dynamic.is_empty(); }
            }
        }
        /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
        #[inline] pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) { self.encode_headers_with_modes(&[(name, value, mode)], out); }
        /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
        pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
            self.flush_pending_size_updates(out);
            out.reserve(headers.len());
            let mut dyn_active = !self.dynamic.is_empty();
            for &(name, value, mode) in headers {
                match mode {
                    IndexingMode::Indexed => { self.encode_indexed_header(name, value, dyn_active, out); dyn_active = !self.dynamic.is_empty(); }
                    IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, 0x00, out),
                    IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
                }
            }
        }
        /// Encodes a single sensitive header with the Never-Indexed representation (RFC 7541 §6.2.3).
        pub fn encode_never_indexed(&self, name: &[u8], value: &[u8], out: &mut Vec<u8>) { self.encode_literal_no_index(name, value, 0x10, out); }
    }
}
