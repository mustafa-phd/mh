//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table
//! backed by shared `marbhttp-header-secure` binary HTTP codec primitives.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{encode_string_prefixed, fast_hash_pair, fast_hash_slice, ArenaEntry, DynamicArena, FieldBlock, StringCodecError, TwoWayIndex, DYNAMIC_ENTRY_OVERHEAD};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{ByteSink, Header as SpanHeader};

pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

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

const STATIC_SPAN_HEADERS: [SpanHeader; 62] = {
    let (mut hdrs, mut i) = ([SpanHeader { name: marbhttp_header_secure::Span { off: 0, len: 0 }, value: marbhttp_header_secure::Span { off: 0, len: 0 } }; 62], 1usize);
    while i <= STATIC_TABLE.len() {
        let (off, nlen, total) = STATIC_PACKED.1[i];
        hdrs[i] = SpanHeader { name: marbhttp_header_secure::Span { off: off as u32, len: nlen as u32 }, value: marbhttp_header_secure::Span { off: (off as u32) + (nlen as u32), len: (total - nlen) as u32 } };
        i += 1;
    }
    hdrs
};

/// Bitmask of 1-based `STATIC_TABLE` regular headers (`15..=61`) guaranteed lowercase, non-underscore, and non-forbidden
/// (excludes `1..=14` pseudo-headers and `57` = `transfer-encoding`).
const STATIC_VALID_REGULAR_MASK: u64 = (((1u64 << 62) - 1) ^ ((1u64 << 15) - 1)) & !(1u64 << 57);

#[inline(always)]
const fn is_safe_static_regular(index: usize) -> bool {
    index < 64 && ((STATIC_VALID_REGULAR_MASK >> index) & 1) != 0
}

#[inline(always)]
const fn map_str_err(e: StringCodecError) -> H2Error {
    match e {
        StringCodecError::Incomplete => H2Error::CompressionError,
        StringCodecError::IntegerOverflow => H2Error::IntegerOverflow,
        StringCodecError::TooLarge => H2Error::HeaderListTooLarge,
        StringCodecError::InvalidHuffman => H2Error::InvalidHuffman,
    }
}

/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        PrefixedIntError::Incomplete => H2Error::CompressionError,
        PrefixedIntError::Overflow => H2Error::IntegerOverflow,
    })?;
    Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
}

/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
#[inline(always)]
pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let mask = ((1u16 << prefix_bits) - 1) as usize;
    if value < mask {
        out.push(prefix_mask | (value as u8));
    } else if value < mask + 128 {
        out.push(prefix_mask | (mask as u8));
        out.push((value - mask) as u8);
    } else {
        prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out);
    }
}

/// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction
/// backed by [`DynamicArena`] with zero per-entry heap allocations and O(1) ring-buffer indexing.
#[derive(Clone, Debug)]
pub struct DynamicTable {
    arena: DynamicArena<u8>,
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

    /// Looks up a 0-based dynamic entry (`0` is the most recently inserted entry).
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        self.arena.get_newest(dyn_index)
    }

    #[inline(always)]
    fn get_contiguous(&self, dyn_index: usize) -> Option<(&[u8], usize, u8)> {
        self.arena.get_newest_packed(dyn_index)
    }

    #[inline(always)]
    fn get_meta_by_tag(&self, tag: u64) -> Option<(usize, ArenaEntry<u8>)> {
        let abs = tag.checked_sub(1)?;
        let e = self.arena.get_absolute_meta(abs)?;
        let dyn_idx = (self.arena.insert_count() - 1 - abs) as usize;
        Some((STATIC_TABLE.len() + 1 + dyn_idx, e))
    }

    /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
    #[inline]
    pub fn set_max_size(&mut self, new_max: usize) {
        self.arena.set_capacity(new_max);
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    #[inline]
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        self.arena.insert(name, value, 0, true);
    }

    #[inline(always)]
    fn insert_with_static(&mut self, name: &[u8], value: &[u8], static_idx: u8) -> Option<u64> {
        self.arena.insert(name, value, static_idx, true)
    }
}

/// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
///
/// Backed by [`FieldBlock`] with 512 bytes + 24 headers stored inline on the stack (zero heap allocations
/// for standard HTTP/2 requests, spilling lazily to `Vec` only on overflow) plus a zero-copy static-only
/// fast path referencing `STATIC_PACKED` directly.
#[derive(Clone, Debug)]
pub struct HeaderBlockScratch {
    inner: FieldBlock,
    static_hdrs: [SpanHeader; 16],
    static_len: usize,
    extra_static_name_mask: u64,
    extra_static_val_mask: u64,
    static_only: bool,
}

impl Default for HeaderBlockScratch {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl HeaderBlockScratch {
    /// Creates an empty scratch buffer backed purely by inline storage (zero heap allocations).
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: FieldBlock::new(),
            static_hdrs: [SpanHeader { name: marbhttp_header_secure::Span { off: 0, len: 0 }, value: marbhttp_header_secure::Span { off: 0, len: 0 } }; 16],
            static_len: 0,
            extra_static_name_mask: 0,
            extra_static_val_mask: 0,
            static_only: false,
        }
    }

    /// Clears decoded headers while preserving any allocated capacity for reuse.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.extra_static_name_mask = 0;
        self.extra_static_val_mask = 0;
        if self.static_only {
            self.static_len = 0;
            self.static_only = false;
        } else {
            self.inner.clear();
        }
    }

    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        if !self.static_only {
            return;
        }
        self.inner.clear();
        let len = self.static_len;
        let mask = self.extra_static_name_mask;
        for i in 0..len {
            let h = self.static_hdrs[i];
            let pair = &STATIC_PACKED.0[h.name.off as usize..(h.value.off + h.value.len) as usize];
            let ok = ((mask >> i) & 1) != 0;
            self.inner.push_packed_pair(pair, h.name.len as usize, ok, ok, false);
        }
        self.static_len = 0;
        self.extra_static_name_mask = 0;
        self.extra_static_val_mask = 0;
        self.static_only = false;
    }

    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_only { &STATIC_PACKED.0 } else { self.inner.buffer() }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => if self.static_only { &self.static_hdrs[..self.static_len] } else { self.inner.headers() }, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => if self.static_only { self.static_len } else { self.inner.len() }, "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.len() == 0, "Returns `true` when no headers are stored.";
    }

    /// Returns `(name, value)` byte slices for header index `idx`.
    #[inline]
    pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let h = self.headers().get(idx)?;
        let buf = self.buffer();
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value)` byte slices.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value, never_indexed)` tuples.
    #[inline]
    pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }

    /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`, RFC 7541 §6.2.3).
    #[inline]
    pub fn is_never_indexed(&self, idx: usize) -> bool {
        if self.static_only {
            false
        } else {
            self.inner.is_never_indexed(idx)
        }
    }

    /// Appends a `(name, value)` pair directly into the scratch buffer (useful for tests/bridges).
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        self.push_raw_prefixed(name, &[], value).map(|_| ())
    }

    #[inline(always)]
    pub(crate) const fn static_masks(&self) -> (u64, u64) {
        if self.static_only {
            (self.extra_static_name_mask, self.extra_static_val_mask)
        } else {
            let (sn, sv) = self.inner.static_masks();
            (sn | self.extra_static_name_mask, sv | self.extra_static_val_mask)
        }
    }

    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_only {
            self.materialize_static();
        }
        let total = self.inner.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len());
        ensure!(total <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(self.inner.push_prefixed(name, val_prefix, value))
    }

    #[inline]
    pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_only {
            self.materialize_static();
        }
        let total = self.inner.buffer().len().saturating_add(name.len()).saturating_add(value.len());
        ensure!(total <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(self.inner.push_lower_name(name, value))
    }
}

/// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
}

impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
    #[inline]
    pub const fn new(protocol_max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size }
    }

    /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.
    #[inline]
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
    fn lookup_name(&self, index: usize) -> Result<(&[u8], u8), H2Error> {
        ensure!(index != 0, H2Error::InvalidTableIndex);
        if index <= STATIC_TABLE.len() {
            let (off, nlen, _) = STATIC_PACKED.1[index];
            let static_idx = if is_safe_static_regular(index) { index as u8 } else { 0 };
            return Ok((&STATIC_PACKED.0[off as usize..off as usize + nlen as usize], static_idx));
        }
        let (kv, nlen, static_idx) = self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
        Ok((&kv[..nlen], static_idx))
    }

    #[inline(always)]
    fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (kv, nlen, name_ok, val_ok) = if index <= STATIC_TABLE.len() {
            let (off, nlen, total) = STATIC_PACKED.1[index];
            let ok = is_safe_static_regular(index);
            (&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize, ok, ok)
        } else {
            let (kv, nlen, sidx) = self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
            (kv, nlen, sidx != 0, false)
        };
        *list_size = list_size.saturating_add(kv.len() + HPACK_ENTRY_OVERHEAD);
        ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
        scratch.inner.push_packed_pair(kv, nlen, name_ok, val_ok, false);
        Ok(())
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        if self.dynamic.is_empty() && block.len() <= 16 && max_list >= block.len() * 60 {
            let mut mask = 0u64;
            for (pos, &b) in block.iter().enumerate() {
                let idx0 = b.wrapping_sub(0x81) as usize;
                if idx0 >= STATIC_TABLE.len() {
                    ensure!(b <= 0x80 || b == 0xFF, H2Error::InvalidTableIndex);
                    scratch.static_len = pos;
                    scratch.extra_static_name_mask = mask;
                    scratch.extra_static_val_mask = mask;
                    scratch.static_only = pos > 0;
                    if pos > 0 {
                        scratch.materialize_static();
                    } else {
                        scratch.clear();
                    }
                    let used: usize = block[..pos].iter().map(|&x| STATIC_PACKED.1[(x & 0x7F) as usize].2 as usize + HPACK_ENTRY_OVERHEAD).sum();
                    return self.decode_slow(block, pos, used, max_list, scratch);
                }
                let index = idx0 + 1;
                scratch.static_hdrs[pos] = STATIC_SPAN_HEADERS[index];
                mask |= ((STATIC_VALID_REGULAR_MASK >> index) & 1) << pos;
            }
            scratch.static_len = block.len();
            scratch.extra_static_name_mask = mask;
            scratch.extra_static_val_mask = mask;
            scratch.static_only = true;
            return Ok(());
        }
        self.decode_indexed_dyn(block, scratch, max_list)
    }

    #[inline]
    fn decode_indexed_dyn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_list: usize) -> Result<(), H2Error> {
        scratch.clear();
        let dyn_buf = self.dynamic.arena.buffer();
        if !dyn_buf.is_empty() && dyn_buf.len() <= 384 && block.len() <= 24 {
            let dyn_base = scratch.inner.append_bytes(dyn_buf).off;
            let (mut pos, mut rem, mut sn, mut sv) = (0usize, max_list, 0u64, 0u64);
            while pos < block.len() {
                let b = block[pos];
                if b <= 0x80 || b == 0xFF {
                    scratch.extra_static_name_mask = sn;
                    scratch.extra_static_val_mask = sv;
                    return self.decode_slow(block, pos, max_list - rem, max_list, scratch);
                }
                let hdr_idx = pos;
                pos += 1;
                let index = (b & 0x7F) as usize;
                if index <= STATIC_TABLE.len() {
                    let (off, nlen, total) = STATIC_PACKED.1[index];
                    rem = rem.checked_sub(total as usize + HPACK_ENTRY_OVERHEAD).ok_or(H2Error::HeaderListTooLarge)?;
                    let m = ((STATIC_VALID_REGULAR_MASK >> index) & 1) << hdr_idx;
                    sn |= m;
                    sv |= m;
                    scratch.inner.push_packed_pair(&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize, false, false, false);
                } else {
                    let e = self.dynamic.arena.get_newest_meta(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                    rem = rem.checked_sub(e.name_len as usize + e.val_len as usize + HPACK_ENTRY_OVERHEAD).ok_or(H2Error::HeaderListTooLarge)?;
                    sn |= u64::from(e.meta != 0) << hdr_idx;
                    let start = dyn_base + e.off;
                    scratch.inner.push_span_header(
                        SpanHeader { name: marbhttp_header_secure::Span { off: start, len: e.name_len }, value: marbhttp_header_secure::Span { off: start + e.name_len, len: e.val_len } },
                        false,
                        false,
                        false,
                    );
                }
            }
            scratch.extra_static_name_mask = sn;
            scratch.extra_static_val_mask = sv;
            return Ok(());
        }
        let (mut pos, mut rem, mut sn, mut sv) = (0usize, max_list, 0u64, 0u64);
        while pos < block.len() {
            let b = block[pos];
            if b <= 0x80 || b == 0xFF {
                scratch.extra_static_name_mask = sn;
                scratch.extra_static_val_mask = sv;
                return self.decode_slow(block, pos, max_list - rem, max_list, scratch);
            }
            let hdr_idx = pos;
            pos += 1;
            let index = (b & 0x7F) as usize;
            let (kv, nlen) = if index <= STATIC_TABLE.len() {
                let (off, nlen, total) = STATIC_PACKED.1[index];
                if hdr_idx < 64 {
                    let m = ((STATIC_VALID_REGULAR_MASK >> index) & 1) << hdr_idx;
                    sn |= m;
                    sv |= m;
                }
                (&STATIC_PACKED.0[off as usize..off as usize + total as usize], nlen as usize)
            } else {
                let (kv, nlen, sidx) = self.dynamic.get_contiguous(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                if hdr_idx < 64 {
                    sn |= u64::from(sidx != 0) << hdr_idx;
                }
                (kv, nlen)
            };
            rem = rem.checked_sub(kv.len() + HPACK_ENTRY_OVERHEAD).ok_or(H2Error::HeaderListTooLarge)?;
            scratch.inner.push_packed_pair(kv, nlen, false, false, false);
        }
        scratch.extra_static_name_mask = sn;
        scratch.extra_static_val_mask = sv;
        Ok(())
    }

    #[inline(never)]
    fn decode_slow(&mut self, block: &[u8], mut pos: usize, mut list_size: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (mut allow_table_size_update, mut size_updates) = (pos == 0, 0u8);
        while pos < block.len() {
            let b = block[pos];
            if b > 0x80 && b < 0xFF {
                pos += 1;
                self.decode_indexed_nonzero((b & 0x7F) as usize, &mut list_size, max_list, scratch)?;
                allow_table_size_update = false;
                continue;
            }
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int(&block[pos..], 7)?;
                pos += n;
                self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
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

        let (name_span, static_idx) = if index == 0 {
            let (span, n) = scratch.inner.decode_string_into::<7, 0x80>(&input[consumed..], max_kv_bytes).map_err(map_str_err)?;
            consumed += n;
            (span, 0u8)
        } else {
            let (name, sidx) = self.lookup_name(index)?;
            ensure!(name.len() <= max_kv_bytes, H2Error::HeaderListTooLarge);
            (scratch.inner.append_bytes(name), sidx)
        };

        let (val_span, n) = scratch.inner.decode_string_into::<7, 0x80>(&input[consumed..], max_kv_bytes.saturating_sub(name_span.len as usize)).map_err(map_str_err)?;
        consumed += n;
        *list_size = list_size.saturating_add((name_span.len as usize).saturating_add(val_span.len as usize).saturating_add(HPACK_ENTRY_OVERHEAD));
        ensure!(*list_size <= max_header_list_size, H2Error::HeaderListTooLarge);

        scratch.inner.push_span_header(SpanHeader { name: name_span, value: val_span }, static_idx != 0, false, mode == 1);
        if mode == 2 {
            let buf = scratch.inner.buffer();
            self.dynamic.insert_with_static(name_span.as_slice(buf), val_span.as_slice(buf), static_idx);
        }
        Ok(consumed)
    }
}

#[inline(always)]
fn encode_string(s: &[u8], use_huffman: bool, out: &mut impl ByteSink) {
    let _ = encode_string_prefixed(s, 7, 0x80, 0x00, use_huffman, out);
}

const EXACT_SETS: usize = 64;
const NAME_SETS: usize = 32;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);

#[inline(always)]
const fn hash_static_exact(static_idx: u8, value: &[u8]) -> usize {
    (fast_hash_slice(value) ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) as usize
}

/// RFC 7541 HPACK encoder with O(1) 2-way dynamic-table hash indexing and single-pass Huffman compression.
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    exact_slots: TwoWayIndex,
    name_slots: TwoWayIndex,
    use_huffman: bool,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
    #[inline]
    pub const fn new(max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(max_table_size), exact_slots: TwoWayIndex::new(EXACT_SETS), name_slots: TwoWayIndex::new(NAME_SETS), use_huffman: true, pending_min_size: None, pending_final_size: None }
    }

    /// Enables or disables automatic Huffman encoding of string literals.
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        self.use_huffman = use_huffman;
    }

    /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
    pub fn set_max_table_size(&mut self, new_max: usize) {
        if new_max == self.dynamic.max_size() && self.pending_min_size.is_none() {
            return;
        }
        self.dynamic.set_max_size(new_max);
        self.pending_min_size = Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max)));
        self.pending_final_size = Some(new_max);
    }

    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
    }

    #[inline(always)]
    fn find_dyn_exact_static(&self, h_exact: usize, static_idx: u8, value: &[u8]) -> Option<usize> {
        let buf = self.dynamic.arena.buffer();
        for tag in self.exact_slots.get(h_exact) {
            if tag == 0 {
                break;
            }
            if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                if e.meta == static_idx && e.val_len as usize == value.len() {
                    let vs = e.off as usize + e.name_len as usize;
                    if &buf[vs..vs + value.len()] == value {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    #[inline(always)]
    fn find_dyn_exact_custom(&self, h_exact: usize, name: &[u8], value: &[u8]) -> Option<usize> {
        let buf = self.dynamic.arena.buffer();
        for tag in self.exact_slots.get(h_exact) {
            if tag == 0 {
                break;
            }
            if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                if e.meta == 0 && e.name_len as usize == name.len() && e.val_len as usize == value.len() {
                    let (start, vs) = (e.off as usize, e.off as usize + name.len());
                    if &buf[vs..vs + value.len()] == value && &buf[start..vs] == name {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    #[inline(always)]
    fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
        let buf = self.dynamic.arena.buffer();
        for tag in self.name_slots.get(h_name) {
            if tag == 0 {
                break;
            }
            if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                if e.meta == 0 && e.name_len as usize == name.len() && &buf[e.off as usize..e.off as usize + name.len()] == name {
                    return Some(idx);
                }
            }
        }
        None
    }

    #[inline]
    fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 {
            return;
        }
        let Some(abs) = self.dynamic.insert_with_static(name, value, static_idx) else { return };
        let tag = abs + 1;
        self.exact_slots.insert(h_exact, tag);
        if static_idx == 0 {
            self.name_slots.insert(h_name, tag);
        }
    }

    #[inline(never)]
    fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(usize, usize)>, out: &mut Vec<u8>) {
        let sensitive = static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0;
        let can_index = !sensitive && self.dynamic.max_size() > 0;
        if sensitive {
            encode_int(name_idx, 4, 0x10, out);
        } else if !can_index {
            encode_int(name_idx, 4, 0x00, out);
        } else {
            encode_int(name_idx, 6, 0x40, out);
        }
        if name_idx == 0 {
            encode_string(name, self.use_huffman, out);
        }
        encode_string(value, self.use_huffman, out);
        if can_index {
            let (hn, he) = hashes.unwrap_or_else(|| if static_idx != 0 { (0, hash_static_exact(static_idx, value)) } else { (fast_hash_slice(name) as usize, fast_hash_pair(name, value) as usize) });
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
            let hn = fast_hash_slice(name) as usize;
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
            Some((idx, true)) => out.push(0x80 | (idx as u8)),
            Some((idx, false)) => {
                if dyn_active {
                    let he = hash_static_exact(idx as u8, value);
                    if let Some(didx) = self.find_dyn_exact_static(he, idx as u8, value) {
                        if didx < 127 {
                            out.push(0x80 | (didx as u8));
                        } else {
                            encode_int(didx, 7, 0x80, out);
                        }
                        return;
                    }
                    self.encode_literal_field(idx, idx as u8, name, value, Some((0, he)), out);
                } else {
                    self.encode_literal_field(idx, idx as u8, name, value, None, out);
                }
            }
            None => {
                if dyn_active {
                    let he = fast_hash_pair(name, value) as usize;
                    if let Some(didx) = self.find_dyn_exact_custom(he, name, value) {
                        if didx < 127 {
                            out.push(0x80 | (didx as u8));
                        } else {
                            encode_int(didx, 7, 0x80, out);
                        }
                        return;
                    }
                    let hn = fast_hash_slice(name) as usize;
                    let nidx = self.find_dyn_name(hn, name).unwrap_or(0);
                    self.encode_literal_field(nidx, 0, name, value, Some((hn, he)), out);
                } else {
                    self.encode_literal_field(0, 0, name, value, None, out);
                }
            }
        }
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        self.flush_pending_size_updates(out);
        out.reserve(headers.len() * 2);
        if self.dynamic.max_size() == 0 {
            let use_huffman = self.use_huffman;
            for &(name, value) in headers {
                match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => {
                        let prefix = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10 } else { 0x00 };
                        encode_int(idx, 4, prefix, out);
                        encode_string(value, use_huffman, out);
                    }
                    None => {
                        out.push(0x00);
                        encode_string(name, use_huffman, out);
                        encode_string(value, use_huffman, out);
                    }
                }
            }
            return;
        }
        if !self.dynamic.is_empty() {
            for &(name, value) in headers {
                self.encode_indexed_header(name, value, true, out);
            }
        } else {
            for &(name, value) in headers {
                self.encode_indexed_header(name, value, false, out);
            }
        }
    }

    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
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
