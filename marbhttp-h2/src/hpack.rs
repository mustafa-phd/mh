//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table
//! backed by shared `marbhttp-header-secure` binary HTTP codec primitives.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{fast_hash_pair, fast_hash_slice, ArenaEntry, DynamicArena, TwoWayIndex, DYNAMIC_ENTRY_OVERHEAD};
use marbhttp_header_secure::huffman as shared_huff;
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{Header as SpanHeader, Span};

pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

const INLINE_BUF_CAP: usize = 384;
const INLINE_BUF_PAD: usize = 32;
const INLINE_HDRS_CAP: usize = 16;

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

/// Inline byte-slice equality using integer loads, eliminating external `bcmp@PLT` calls on hot HPACK paths.
#[inline(always)]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    if len >= 8 {
        let a0 = u64::from_ne_bytes(*a.first_chunk::<8>().unwrap());
        let b0 = u64::from_ne_bytes(*b.first_chunk::<8>().unwrap());
        let a1 = u64::from_ne_bytes(*a.last_chunk::<8>().unwrap());
        let b1 = u64::from_ne_bytes(*b.last_chunk::<8>().unwrap());
        if ((a0 ^ b0) | (a1 ^ b1)) != 0 {
            return false;
        }
        if len <= 16 {
            return true;
        }
        let mut i = 8usize;
        while i + 8 <= len - 8 {
            let ai = u64::from_ne_bytes(a[i..i + 8].try_into().unwrap());
            let bi = u64::from_ne_bytes(b[i..i + 8].try_into().unwrap());
            if ai != bi {
                return false;
            }
            i += 8;
        }
        return u64::from_ne_bytes(a[len - 16..len - 8].try_into().unwrap()) == u64::from_ne_bytes(b[len - 16..len - 8].try_into().unwrap());
    }
    if len >= 4 {
        let a0 = u32::from_ne_bytes(*a.first_chunk::<4>().unwrap());
        let b0 = u32::from_ne_bytes(*b.first_chunk::<4>().unwrap());
        let a1 = u32::from_ne_bytes(*a.last_chunk::<4>().unwrap());
        let b1 = u32::from_ne_bytes(*b.last_chunk::<4>().unwrap());
        return ((a0 ^ b0) | (a1 ^ b1)) == 0;
    }
    len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1])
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

#[inline(always)]
fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len <= 16 {
        if len >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        } else if len >= 4 {
            dst[..4].copy_from_slice(&src[..4]);
            dst[len - 4..len].copy_from_slice(&src[len - 4..len]);
        } else if len > 0 {
            dst[0] = src[0];
            dst[len >> 1] = src[len >> 1];
            dst[len - 1] = src[len - 1];
        }
    } else if len <= 32 {
        dst[..16].copy_from_slice(&src[..16]);
        dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
    } else {
        copy_long_cold(dst, src);
    }
}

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
            5 if eq_bytes(name, b":path") => Some(if value == b"/" {
                (4, true)
            } else if eq_bytes(value, b"/index.html") {
                (5, true)
            } else {
                (4, false)
            }),
            7 => match name[1] {
                b'm' if eq_bytes(name, b":method") => Some(if eq_bytes(value, b"GET") {
                    (2, true)
                } else if eq_bytes(value, b"POST") {
                    (3, true)
                } else {
                    (2, false)
                }),
                b's' if eq_bytes(name, b":scheme") => Some(if eq_bytes(value, b"http") {
                    (6, true)
                } else if eq_bytes(value, b"https") {
                    (7, true)
                } else {
                    (6, false)
                }),
                b's' if eq_bytes(name, b":status") => Some(match value {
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
            10 if eq_bytes(name, b":authority") => Some((1, value.is_empty())),
            _ => None,
        };
    }
    let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
    if idx != 0 && eq_bytes(STATIC_TABLE[idx - 1].0, name) {
        return Some((idx, if idx == 16 { eq_bytes(value, b"gzip, deflate") } else { value.is_empty() }));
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
    let (mut hdrs, mut i) = ([SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 62], 1usize);
    while i <= STATIC_TABLE.len() {
        let (off, nlen, total) = STATIC_PACKED.1[i];
        hdrs[i] = SpanHeader { name: Span { off: off as u32, len: nlen as u32 }, value: Span { off: (off as u32) + (nlen as u32), len: (total - nlen) as u32 } };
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
/// Stores up to 512 header bytes and 24 headers inline on the stack (zero heap allocations for standard
/// HTTP/2 requests, spilling lazily to `Vec` only on overflow) plus a zero-copy static-only fast path
/// referencing `STATIC_PACKED` directly.
#[derive(Clone, Debug)]
pub struct HeaderBlockScratch {
    inline_buf: [u8; INLINE_BUF_CAP + INLINE_BUF_PAD],
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
    inline_headers: [SpanHeader; INLINE_HDRS_CAP],
    inline_hdr_len: usize,
    heap_headers: Vec<SpanHeader>,
    static_name_mask: u64,
    static_val_mask: u64,
    never_indexed_mask: u64,
    never_indexed_extra: Vec<u64>,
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
            inline_buf: [0u8; INLINE_BUF_CAP + INLINE_BUF_PAD],
            inline_buf_len: 0,
            heap_buf: Vec::new(),
            inline_headers: [SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; INLINE_HDRS_CAP],
            inline_hdr_len: 0,
            heap_headers: Vec::new(),
            static_name_mask: 0,
            static_val_mask: 0,
            never_indexed_mask: 0,
            never_indexed_extra: Vec::new(),
            static_only: false,
        }
    }

    /// Clears decoded headers while preserving any allocated capacity for reuse.
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.inline_buf_len, self.inline_hdr_len, self.static_name_mask, self.static_val_mask, self.never_indexed_mask, self.static_only) = (0, 0, 0, 0, 0, false);
        if !self.heap_buf.is_empty() {
            self.heap_buf.clear();
        }
        if !self.heap_headers.is_empty() {
            self.heap_headers.clear();
        }
        if !self.never_indexed_extra.is_empty() {
            self.never_indexed_extra.clear();
        }
    }

    #[cold]
    #[inline(never)]
    fn spill_buf(&mut self, extra: usize) {
        self.heap_buf.reserve(self.inline_buf_len + extra);
        self.heap_buf.extend_from_slice(&self.inline_buf[..self.inline_buf_len]);
    }

    #[cold]
    #[inline(never)]
    fn spill_headers(&mut self) {
        self.heap_headers.reserve(INLINE_HDRS_CAP * 2);
        self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]);
    }

    #[cold]
    #[inline(never)]
    fn mark_never_indexed_extra(&mut self, idx: usize) {
        let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
        if self.never_indexed_extra.len() <= word {
            self.never_indexed_extra.resize(word + 1, 0);
        }
        self.never_indexed_extra[word] |= 1u64 << bit;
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

    #[inline(always)]
    fn append_bytes(&mut self, bytes: &[u8]) -> Span {
        let len = bytes.len();
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + len <= INLINE_BUF_CAP {
                copy_short_inline(&mut self.inline_buf[start..start + len], bytes);
                self.inline_buf_len = start + len;
                return Span { off: start as u32, len: len as u32 };
            }
        }
        self.append_bytes_heap(bytes)
    }

    #[cold]
    #[inline(never)]
    fn push_span_header_slow(&mut self, hdr: SpanHeader, static_name: bool, static_val: bool, never_indexed: bool) {
        let idx = if self.heap_headers.is_empty() {
            let i = self.inline_hdr_len;
            self.spill_headers();
            self.heap_headers.push(hdr);
            i
        } else {
            let i = self.heap_headers.len();
            self.heap_headers.push(hdr);
            i
        };
        if idx < 64 {
            self.static_name_mask |= u64::from(static_name) << idx;
            self.static_val_mask |= u64::from(static_val) << idx;
            self.never_indexed_mask |= u64::from(never_indexed) << idx;
        } else if never_indexed {
            self.mark_never_indexed_extra(idx);
        }
    }

    #[inline(always)]
    fn push_span_header(&mut self, hdr: SpanHeader, static_name: bool, static_val: bool, never_indexed: bool) {
        let i = self.inline_hdr_len;
        if self.heap_headers.is_empty() && i < INLINE_HDRS_CAP {
            self.inline_headers[i] = hdr;
            self.inline_hdr_len = i + 1;
            self.static_name_mask |= u64::from(static_name) << i;
            self.static_val_mask |= u64::from(static_val) << i;
            self.never_indexed_mask |= u64::from(never_indexed) << i;
            return;
        }
        self.push_span_header_slow(hdr, static_name, static_val, never_indexed);
    }

    #[inline(always)]
    fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool) {
        let len = pair.len();
        let val_len = len - name_len;
        let i = self.inline_hdr_len;
        let start = self.inline_buf_len;
        if self.heap_buf.is_empty() && start + len <= INLINE_BUF_CAP && self.heap_headers.is_empty() && i < INLINE_HDRS_CAP {
            copy_short_inline(&mut self.inline_buf[start..start + len], pair);
            self.inline_buf_len = start + len;
            self.inline_headers[i] = SpanHeader { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: val_len as u32 } };
            self.inline_hdr_len = i + 1;
            self.static_name_mask |= u64::from(static_name) << i;
            self.static_val_mask |= u64::from(static_val) << i;
            return;
        }
        let s = self.append_bytes(pair).off;
        self.push_span_header(SpanHeader { name: Span { off: s, len: name_len as u32 }, value: Span { off: s + name_len as u32, len: val_len as u32 } }, static_name, static_val, false);
    }

    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        if !self.static_only {
            return;
        }
        self.static_only = false;
        self.inline_buf_len = 0;
        if !self.heap_buf.is_empty() {
            self.heap_buf.clear();
        }
        if !self.heap_headers.is_empty() {
            self.heap_headers.clear();
        }
        let len = self.inline_hdr_len;
        for i in 0..len {
            let h = self.inline_headers[i];
            let pair = &STATIC_PACKED.0[h.name.off as usize..(h.value.off + h.value.len) as usize];
            let off = self.append_bytes(pair).off;
            self.inline_headers[i] = SpanHeader { name: Span { off, len: h.name.len }, value: Span { off: off + h.name.len, len: h.value.len } };
        }
    }

    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_only { &STATIC_PACKED.0 } else if self.heap_buf.is_empty() { &self.inline_buf[..self.inline_buf_len] } else { &self.heap_buf }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => if self.heap_headers.is_empty() { &self.inline_headers[..self.inline_hdr_len] } else { &self.heap_headers }, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => if self.heap_headers.is_empty() { self.inline_hdr_len } else { self.heap_headers.len() }, "Returns the number of decoded headers.";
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
        if self.static_only || idx >= self.len() {
            false
        } else if idx < 64 {
            (self.never_indexed_mask & (1u64 << idx)) != 0
        } else {
            self.never_indexed_extra.get((idx - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((idx - 64) & 63))) != 0)
        }
    }

    /// Appends a `(name, value)` pair directly into the scratch buffer (useful for tests/bridges).
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        self.push_raw_prefixed(name, &[], value).map(|_| ())
    }

    #[inline(always)]
    pub(crate) const fn static_masks(&self) -> (u64, u64) {
        (self.static_name_mask, self.static_val_mask)
    }

    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_only {
            self.materialize_static();
        }
        let total = self.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len());
        ensure!(total <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        let ns = self.append_bytes(name);
        let vs = if val_prefix.is_empty() {
            self.append_bytes(value)
        } else {
            let p = self.append_bytes(val_prefix);
            let v = self.append_bytes(value);
            Span { off: p.off, len: p.len + v.len }
        };
        let hdr = SpanHeader { name: ns, value: vs };
        self.push_span_header(hdr, false, false, false);
        Ok(hdr)
    }

    #[inline]
    pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_only {
            self.materialize_static();
        }
        let total = self.buffer().len().saturating_add(name.len()).saturating_add(value.len());
        ensure!(total <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        let ns = self.append_bytes(name);
        if self.heap_buf.is_empty() {
            self.inline_buf[ns.as_range()].make_ascii_lowercase();
        } else {
            self.heap_buf[ns.as_range()].make_ascii_lowercase();
        }
        let vs = self.append_bytes(value);
        let hdr = SpanHeader { name: ns, value: vs };
        self.push_span_header(hdr, false, false, false);
        Ok(hdr)
    }

    #[cold]
    #[inline(never)]
    fn decode_huffman_heap(&mut self, raw: &[u8], max_add: usize) -> Result<Span, H2Error> {
        let max_possible = raw.len().saturating_mul(8) / 5;
        if self.heap_buf.is_empty() {
            self.spill_buf(max_possible);
        }
        let start = self.heap_buf.len();
        shared_huff::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add)).map_err(|e| match e {
            shared_huff::HuffmanError::InvalidCode => H2Error::InvalidHuffman,
            shared_huff::HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge,
        })?;
        Ok(Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 })
    }

    /// Single-copy Huffman decode into inline buffer (avoids 4x inlining and `/ 5` division on the hot path).
    #[inline(never)]
    fn decode_string_into(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), H2Error> {
        let &first = buf.first().ok_or(H2Error::CompressionError)?;
        let is_huff = (first & 0x80) != 0;
        let low = first & 0x7F;
        let (len, int_len) = if low < 0x7F { (low as usize, 1) } else { decode_int(buf, 7)? };
        let end = int_len.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?;
        ensure!(buf.len() >= end, H2Error::CompressionError);
        let raw = &buf[int_len..end];
        if !is_huff {
            ensure!(raw.len() <= max_add, H2Error::HeaderListTooLarge);
            return Ok((self.append_bytes(raw), end));
        }
        // Shift-based upper bound (`raw.len() * 2 >= raw.len() * 8 / 5`) eliminates division on the hot path.
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + (raw.len() << 1) <= INLINE_BUF_CAP {
                let cap = max_add.min(INLINE_BUF_CAP - start);
                let n = shared_huff::huffman_decode_into_slice(raw, &mut self.inline_buf[start..start + cap]).map_err(|e| match e {
                    shared_huff::HuffmanError::InvalidCode => H2Error::InvalidHuffman,
                    shared_huff::HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge,
                })?;
                self.inline_buf_len = start + n;
                return Ok((Span { off: start as u32, len: n as u32 }, end));
            }
        }
        Ok((self.decode_huffman_heap(raw, max_add)?, end))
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
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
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
        scratch.push_packed_pair(kv, nlen, name_ok, val_ok);
        Ok(())
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        if self.dynamic.is_empty() && block.len() <= INLINE_HDRS_CAP && scratch.heap_headers.is_empty() && max_list >= block.len() * 60 {
            let mut mask = 0u64;
            for (pos, &b) in block.iter().enumerate() {
                let idx0 = b.wrapping_sub(0x81) as usize;
                if idx0 >= STATIC_TABLE.len() {
                    ensure!(b <= 0x80 || b == 0xFF, H2Error::InvalidTableIndex);
                    scratch.clear();
                    if pos > 0 {
                        scratch.inline_hdr_len = pos;
                        scratch.static_name_mask = mask;
                        scratch.static_val_mask = mask;
                        scratch.static_only = true;
                        scratch.materialize_static();
                    }
                    let used: usize = block[..pos].iter().map(|&x| STATIC_PACKED.1[(x & 0x7F) as usize].2 as usize + HPACK_ENTRY_OVERHEAD).sum();
                    return self.decode_loop(block, pos, used, max_list, scratch);
                }
                let index = idx0 + 1;
                scratch.inline_headers[pos] = STATIC_SPAN_HEADERS[index];
                mask |= ((STATIC_VALID_REGULAR_MASK >> index) & 1) << pos;
            }
            scratch.inline_hdr_len = block.len();
            scratch.static_name_mask = mask;
            scratch.static_val_mask = mask;
            scratch.never_indexed_mask = 0;
            scratch.static_only = true;
            return Ok(());
        }
        scratch.clear();
        self.decode_loop(block, 0, 0, max_list, scratch)
    }

    /// Single L1-cache-resident decode loop handling static/dynamic indexed, literal, and size-update entries.
    #[inline(never)]
    fn decode_loop(&mut self, block: &[u8], mut pos: usize, mut list_size: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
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
                allow_table_size_update = false;
                continue;
            }
            if (b & 0xE0) == 0x20 {
                size_updates += 1;
                ensure!(allow_table_size_update && size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max);
                continue;
            }
            // Unified literal path: 0x40 (6-bit, mode=2), 0x10 (4-bit, mode=1), 0x00 (4-bit, mode=0).
            let (prefix_bits, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
            let low = b & mask;
            let index = if low < mask {
                pos += 1;
                low as usize
            } else {
                let (idx, n) = decode_int(&block[pos..], prefix_bits)?;
                pos += n;
                idx
            };
            let rem_budget = max_list.saturating_sub(list_size);
            ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
            let max_kv_bytes = rem_budget - HPACK_ENTRY_OVERHEAD;

            let (name_span, static_idx) = if index == 0 {
                let (span, n) = scratch.decode_string_into(&block[pos..], max_kv_bytes)?;
                pos += n;
                (span, 0u8)
            } else {
                let (name, sidx) = self.lookup_name(index)?;
                ensure!(name.len() <= max_kv_bytes, H2Error::HeaderListTooLarge);
                (scratch.append_bytes(name), sidx)
            };

            let (val_span, n) = scratch.decode_string_into(&block[pos..], max_kv_bytes.saturating_sub(name_span.len as usize))?;
            pos += n;
            list_size = list_size.saturating_add((name_span.len as usize).saturating_add(val_span.len as usize).saturating_add(HPACK_ENTRY_OVERHEAD));
            ensure!(list_size <= max_list, H2Error::HeaderListTooLarge);

            scratch.push_span_header(SpanHeader { name: name_span, value: val_span }, static_idx != 0, false, mode == 1);
            if mode == 2 {
                let buf = scratch.buffer();
                self.dynamic.insert_with_static(name_span.as_slice(buf), val_span.as_slice(buf), static_idx);
            }
            allow_table_size_update = false;
        }
        Ok(())
    }
}

/// RFC 7541 Appendix B Huffman codes packed as `(code << 8) | bit_len` for direct-to-`Vec` encoding.
const HUFFMAN_CODES_ENC: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef,
    0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb,
    0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
    0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb,
    0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
    0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed,
    0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3,
    0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3,
    0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec,
    0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];
const HUFFMAN_LENS_ENC: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6,
    7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14,
    13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21,
    23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22,
    25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];
const HUFFMAN_ENC: [u64; 256] = {
    let (mut t, mut i) = ([0u64; 256], 0usize);
    while i < 256 {
        t[i] = ((HUFFMAN_CODES_ENC[i] as u64) << 8) | (HUFFMAN_LENS_ENC[i] as u64);
        i += 1;
    }
    t
};

#[inline(always)]
fn huff_encode_prefixed(s: &[u8], dst: &mut [u8]) -> Option<usize> {
    let limit = s.len();
    let (mut pos, mut acc, mut acc_bits) = (1usize, 0u64, 0u32);
    for &b in s {
        let e = HUFFMAN_ENC[b as usize];
        let bits = (e & 0xFF) as u32;
        acc = (acc << bits) | (e >> 8);
        acc_bits += bits;
        if acc_bits >= 32 {
            acc_bits -= 32;
            if pos + 4 > limit {
                return None;
            }
            dst[pos..pos + 4].copy_from_slice(&((acc >> acc_bits) as u32).to_be_bytes());
            pos += 4;
        }
    }
    let tail = (acc_bits as usize).div_ceil(8);
    if pos + tail > limit {
        return None;
    }
    while acc_bits >= 8 {
        acc_bits -= 8;
        dst[pos] = (acc >> acc_bits) as u8;
        pos += 1;
    }
    if acc_bits > 0 {
        let p = 8 - acc_bits;
        dst[pos] = ((acc << p) | ((1u64 << p) - 1)) as u8;
        pos += 1;
    }
    dst[0] = 0x80 | ((pos - 1) as u8);
    Some(pos)
}

/// Single-flush HPACK string encoder avoiding per-byte `Vec` checks and 128-byte zeroing for short strings.
#[inline(never)]
fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
    let len = s.len();
    if use_huffman && len > 1 {
        if len <= 64 {
            let mut tmp = [0u8; 64];
            if let Some(total) = huff_encode_prefixed(s, &mut tmp) {
                out.extend_from_slice(&tmp[..total]);
                return;
            }
        } else if len <= 127 {
            let mut tmp = [0u8; 128];
            if let Some(total) = huff_encode_prefixed(s, &mut tmp) {
                out.extend_from_slice(&tmp[..total]);
                return;
            }
        } else {
            let hlen = shared_huff::huffman_encoded_len(s);
            if hlen < len {
                encode_int(hlen, 7, 0x80, out);
                shared_huff::huffman_encode(s, out);
                return;
            }
        }
    }
    encode_int(len, 7, 0x00, out);
    out.extend_from_slice(s);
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
    pub(crate) fn has_pending_size_updates(&self) -> bool {
        self.pending_min_size.is_some()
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
                    if eq_bytes(&buf[vs..vs + value.len()], value) {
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
                    if eq_bytes(&buf[vs..vs + value.len()], value) && eq_bytes(&buf[start..vs], name) {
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
                if e.meta == 0 && e.name_len as usize == name.len() && eq_bytes(&buf[e.off as usize..e.off as usize + name.len()], name) {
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
