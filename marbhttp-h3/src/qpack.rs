//! RFC 9204 QPACK header compression codec (complete 99-entry static table, dynamic table,
//! encoder/decoder stream instructions, and zero-per-header-alloc [`QpackScratch`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H3Error;
use crate::huffman::{huffman_decode, huffman_decode_into_slice, huffman_encode, huffman_encoded_len};

/// RFC 9204 §3.2.1 per-entry size overhead (`32` bytes).
pub const QPACK_ENTRY_OVERHEAD: usize = 32;

/// Default QPACK dynamic table capacity (`4096` bytes).
pub const DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;

/// Complete 99-entry RFC 9204 Appendix A static table (`0..=98`).
pub const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload"),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'"),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
#[inline]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    usize::try_from(idx).ok().and_then(|i| QPACK_STATIC_TABLE.get(i).copied())
}

#[inline(always)]
const fn fast_hash_slice(s: &[u8]) -> u64 {
    let n = s.len();
    if n == 0 {
        return 0;
    }
    let a = s[0] as u64;
    let b = s[n - 1] as u64;
    let c = s[n >> 1] as u64;
    let d = s[n >> 2] as u64;
    ((n as u64) | (a << 8) | (b << 16) | (c << 24) | (d << 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[inline(always)]
const fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

struct StaticLookupTables {
    exact: [u8; 256],
    /// Low 7 bits: `first_idx + 1` (0 = empty); bit 7 (`0x80`): name has multiple static entries.
    name: [u8; 256],
}

const STATIC_TABLES: StaticLookupTables = {
    let mut exact = [0u8; 256];
    let mut name = [0u8; 256];
    let mut i = 0usize;
    while i < QPACK_STATIC_TABLE.len() {
        let (sn, sv) = QPACK_STATIC_TABLE[i];
        let hn = fast_hash_slice(sn);
        let mut h_ex = ((hn ^ fast_hash_slice(sv).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
        while exact[h_ex] != 0 {
            h_ex = (h_ex + 1) & 255;
        }
        exact[h_ex] = (i + 1) as u8;

        let mut h_nm = (hn >> 56) as usize;
        while name[h_nm] != 0 {
            let idx = ((name[h_nm] & 0x7f) - 1) as usize;
            if const_eq(QPACK_STATIC_TABLE[idx].0, sn) {
                name[h_nm] |= 0x80;
                break;
            }
            h_nm = (h_nm + 1) & 255;
        }
        if name[h_nm] == 0 {
            name[h_nm] = (i + 1) as u8;
        }
        i += 1;
    }
    StaticLookupTables { exact, name }
};

/// Searches the QPACK static table for `(name, value)`, returning `(index, exact_value_match)`.
#[inline]
pub fn static_lookup(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    let hn = fast_hash_slice(name);
    let mut h_nm = (hn >> 56) as usize;
    let (first_idx, multi) = loop {
        let slot = STATIC_TABLES.name[h_nm];
        if slot == 0 {
            return None;
        }
        let idx = ((slot & 0x7f) - 1) as usize;
        let (sn, sv) = QPACK_STATIC_TABLE[idx];
        if sn == name {
            if sv == value {
                return Some((idx, true));
            }
            break (idx, (slot & 0x80) != 0);
        }
        h_nm = (h_nm + 1) & 255;
    };
    if !multi {
        return Some((first_idx, false));
    }
    let mut h_ex = ((hn ^ fast_hash_slice(value).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
    loop {
        let slot = STATIC_TABLES.exact[h_ex];
        if slot == 0 {
            return Some((first_idx, false));
        }
        let idx = (slot - 1) as usize;
        let (sn, sv) = QPACK_STATIC_TABLE[idx];
        if sn == name && sv == value {
            return Some((idx, true));
        }
        h_ex = (h_ex + 1) & 255;
    }
}

/// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`).
///
/// Returns `(value, bytes_consumed)`.
#[inline]
pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    let mask: u8 = if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 };
    let mut val = (first & mask) as u64;
    if val < mask as u64 {
        return Ok((val, 1));
    }

    let mut shift: u32 = 0;
    let mut pos: usize = 1;
    loop {
        let Some(&b) = buf.get(pos) else {
            return Err(H3Error::Incomplete);
        };
        pos += 1;
        if shift >= 63 {
            return Err(H3Error::QpackIntegerOverflow);
        }
        let chunk = ((b & 0x7f) as u64).checked_shl(shift).ok_or(H3Error::QpackIntegerOverflow)?;
        val = val.checked_add(chunk).ok_or(H3Error::QpackIntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

/// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`
/// bits OR'd into the top bits of the first byte.
#[inline]
pub fn encode_prefixed_int(mut value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let mask: u64 = if prefix_bits == 8 { 0xff } else { (1u64 << prefix_bits) - 1 };
    if value < mask {
        out.push(first_byte_prefix | (value as u8));
        return;
    }
    out.push(first_byte_prefix | (mask as u8));
    value -= mask;
    while value >= 128 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes a QPACK string literal with an N-bit length prefix and Huffman flag at `h_bit_mask`.
#[inline]
fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    let huffman = (first & h_bit_mask) != 0;
    let (len_u64, int_len) = decode_prefixed_int(buf, prefix_bits)?;
    let len = usize::try_from(len_u64).map_err(|_| H3Error::FieldSectionTooLarge)?;
    let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
    if buf.len() < end {
        return Err(H3Error::Incomplete);
    }
    let raw = &buf[int_len..end];
    if huffman {
        huffman_decode(raw, out, max_out_len)?;
    } else {
        if out.len().saturating_add(raw.len()) > max_out_len {
            return Err(H3Error::FieldSectionTooLarge);
        }
        out.extend_from_slice(raw);
    }
    Ok(end)
}

/// Encodes a string literal using Huffman if it saves bytes, with `prefix_bits` length prefix
/// and `h_bit_mask` set in `first_byte_prefix` when Huffman-encoded.
#[inline]
fn encode_string_prefixed(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
    if use_huffman {
        let hlen = huffman_encoded_len(input);
        if hlen < input.len() {
            encode_prefixed_int(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, out);
            huffman_encode(input, out);
            return;
        }
    }
    encode_prefixed_int(input.len() as u64, prefix_bits, first_byte_prefix, out);
    out.extend_from_slice(input);
}

#[inline(always)]
fn copy_short(dst: &mut [u8], src: &[u8]) {
    let n = src.len();
    if n <= 16 {
        if n >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[n - 8..n].copy_from_slice(&src[n - 8..n]);
        } else if n >= 4 {
            dst[..4].copy_from_slice(&src[..4]);
            dst[n - 4..n].copy_from_slice(&src[n - 4..n]);
        } else if n >= 2 {
            dst[0] = src[0];
            dst[1] = src[1];
            dst[n - 1] = src[n - 1];
        } else if n == 1 {
            dst[0] = src[0];
        }
    } else {
        dst[..n].copy_from_slice(src);
    }
}

const INLINE_BUF_CAP: usize = 512;
const INLINE_HDR_CAP: usize = 24;

/// Reusable, zero-per-header-allocation scratch buffer for QPACK-decoded field sections.
///
/// Decoded header names and values are stored contiguously in an inline buffer (spilling to
/// heap only when exceeding 512 bytes or 24 headers), while `headers` holds
/// [`marbhttp_header_secure::Header`] spans indexing into the active buffer.
#[derive(Clone, Debug)]
pub struct QpackScratch {
    inline_buf: [u8; INLINE_BUF_CAP],
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
    inline_headers: [SpanHeader; INLINE_HDR_CAP],
    inline_hdr_len: usize,
    heap_headers: Vec<SpanHeader>,
}

impl Default for QpackScratch {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl QpackScratch {
    /// Creates an empty [`QpackScratch`] backed by inline storage (zero heap allocations).
    #[inline]
    pub fn new() -> Self {
        Self { inline_buf: [0u8; INLINE_BUF_CAP], inline_buf_len: 0, heap_buf: Vec::new(), inline_headers: [SpanHeader::default(); INLINE_HDR_CAP], inline_hdr_len: 0, heap_headers: Vec::new() }
    }

    /// Clears stored bytes and spans while retaining any heap allocations.
    #[inline]
    pub fn clear(&mut self) {
        self.inline_buf_len = 0;
        self.inline_hdr_len = 0;
        if !self.heap_buf.is_empty() {
            self.heap_buf.clear();
        }
        if !self.heap_headers.is_empty() {
            self.heap_headers.clear();
        }
    }

    /// Returns the contiguous backing byte buffer.
    #[inline]
    pub fn buffer(&self) -> &[u8] {
        if self.heap_buf.is_empty() {
            &self.inline_buf[..self.inline_buf_len]
        } else {
            &self.heap_buf
        }
    }

    /// Returns the decoded [`SpanHeader`] slice.
    #[inline]
    pub fn headers(&self) -> &[SpanHeader] {
        if self.heap_headers.is_empty() {
            &self.inline_headers[..self.inline_hdr_len]
        } else {
            &self.heap_headers
        }
    }

    /// Returns the number of decoded headers.
    #[inline]
    pub fn len(&self) -> usize {
        if self.heap_headers.is_empty() {
            self.inline_hdr_len
        } else {
            self.heap_headers.len()
        }
    }

    /// Returns `true` if no headers are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn buf_len(&self) -> usize {
        if self.heap_buf.is_empty() {
            self.inline_buf_len
        } else {
            self.heap_buf.len()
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
        self.heap_headers.reserve(INLINE_HDR_CAP * 2);
        self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]);
    }

    #[inline(always)]
    fn append_bytes(&mut self, bytes: &[u8]) -> Span {
        let len = bytes.len();
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + len <= INLINE_BUF_CAP {
                copy_short(&mut self.inline_buf[start..start + len], bytes);
                self.inline_buf_len = start + len;
                return Span { off: start as u32, len: len as u32 };
            }
            self.spill_buf(len);
        }
        let start = self.heap_buf.len();
        self.heap_buf.extend_from_slice(bytes);
        Span { off: start as u32, len: len as u32 }
    }

    #[inline(always)]
    fn push_span_header(&mut self, hdr: SpanHeader) {
        if self.heap_headers.is_empty() {
            if self.inline_hdr_len < INLINE_HDR_CAP {
                self.inline_headers[self.inline_hdr_len] = hdr;
                self.inline_hdr_len += 1;
                return;
            }
            self.spill_headers();
        }
        self.heap_headers.push(hdr);
    }

    #[inline]
    fn decode_string_into(&mut self, buf: &[u8], prefix_bits: u8, h_bit_mask: u8, max_add: usize) -> Result<(Span, usize), H3Error> {
        let Some(&first) = buf.first() else {
            return Err(H3Error::Incomplete);
        };
        let huffman = (first & h_bit_mask) != 0;
        let mask: u8 = if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 };
        let low = first & mask;
        let (len, int_len) = if low < mask {
            (low as usize, 1)
        } else {
            let (len_u64, n) = decode_prefixed_int(buf, prefix_bits)?;
            (usize::try_from(len_u64).map_err(|_| H3Error::FieldSectionTooLarge)?, n)
        };
        let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
        if buf.len() < end {
            return Err(H3Error::Incomplete);
        }
        let raw = &buf[int_len..end];
        if !huffman {
            if raw.len() > max_add {
                return Err(H3Error::FieldSectionTooLarge);
            }
            return Ok((self.append_bytes(raw), end));
        }
        let max_possible = (raw.len().saturating_mul(8)) / 5;
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + max_possible <= INLINE_BUF_CAP {
                let cap = max_add.min(INLINE_BUF_CAP - start);
                let n = huffman_decode_into_slice(raw, &mut self.inline_buf[start..start + cap])?;
                self.inline_buf_len = start + n;
                return Ok((Span { off: start as u32, len: n as u32 }, end));
            }
            self.spill_buf(max_possible);
        }
        let start = self.heap_buf.len();
        let max_out_len = start.saturating_add(max_add);
        huffman_decode(raw, &mut self.heap_buf, max_out_len)?;
        let n = self.heap_buf.len() - start;
        Ok((Span { off: start as u32, len: n as u32 }, end))
    }

    /// Appends a `(name, value)` pair to the scratch buffer.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        let nlen = name.len();
        let vlen = value.len();
        let (name_span, value_span) = if self.heap_buf.is_empty() && self.inline_buf_len + nlen + vlen <= INLINE_BUF_CAP {
            let ns = self.inline_buf_len;
            let vs = ns + nlen;
            copy_short(&mut self.inline_buf[ns..vs], name);
            copy_short(&mut self.inline_buf[vs..vs + vlen], value);
            self.inline_buf_len = vs + vlen;
            (Span { off: ns as u32, len: nlen as u32 }, Span { off: vs as u32, len: vlen as u32 })
        } else {
            (self.append_bytes(name), self.append_bytes(value))
        };
        self.push_span_header(SpanHeader { name: name_span, value: value_span });
    }
}

#[inline(always)]
fn hash_pair(name: &[u8], value: &[u8]) -> usize {
    let nl = name.len();
    let vl = value.len();
    let mut h = (nl as u64) | ((vl as u64) << 16);
    if nl > 0 {
        h ^= (name[0] as u64) << 32;
        h ^= (name[nl - 1] as u64) << 40;
    }
    if vl > 0 {
        h ^= (value[0] as u64) << 48;
        h ^= (value[vl - 1] as u64) << 56;
        if vl >= 4 {
            h ^= u32::from_ne_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64;
        }
    }
    h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (h >> 57) as usize
}

const DYN_INDEX_SLOTS: usize = 128;

#[derive(Clone, Debug)]
struct DynamicEntry {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl DynamicEntry {
    #[inline]
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + QPACK_ENTRY_OVERHEAD
    }
}

/// RFC 9204 §3.2 QPACK FIFO dynamic table with absolute/relative/post-base indexing.
#[derive(Clone, Debug)]
pub struct QpackDynamicTable {
    entries: VecDeque<DynamicEntry>,
    exact_index: Vec<u64>,
    size: usize,
    capacity: usize,
    max_capacity: usize,
    insert_count: u64,
    dropped_count: u64,
}

impl Default for QpackDynamicTable {
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY)
    }
}

impl QpackDynamicTable {
    /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`).
    pub fn new(max_capacity: usize) -> Self {
        Self { entries: VecDeque::new(), exact_index: Vec::new(), size: 0, capacity: max_capacity, max_capacity, insert_count: 0, dropped_count: 0 }
    }

    /// Returns the current byte size of entries in the dynamic table.
    #[inline]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns the active table capacity in bytes.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the configured maximum table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`).
    #[inline]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// Returns the total number of entries ever inserted (`Insert Count`).
    #[inline]
    pub const fn insert_count(&self) -> u64 {
        self.insert_count
    }

    /// Returns the total number of evicted entries (`Dropped Count`).
    #[inline]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Returns the number of currently resident entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the dynamic table has no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Updates the active table capacity, evicting oldest entries as needed.
    ///
    /// Returns [`H3Error::QpackTableCapacityExceeded`] if `new_capacity > max_capacity`.
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        if new_capacity > self.max_capacity {
            return Err(H3Error::QpackTableCapacityExceeded);
        }
        self.capacity = new_capacity;
        self.evict_to(new_capacity);
        Ok(())
    }

    /// Inserts `(name, value)` into the dynamic table, evicting oldest entries to fit `capacity`.
    ///
    /// Returns the new absolute index (`insert_count - 1`) on success, or
    /// [`H3Error::QpackEncoderStreamError`] if the entry exceeds `capacity`.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        if entry_size > self.capacity {
            return Err(H3Error::QpackEncoderStreamError);
        }
        self.evict_to(self.capacity - entry_size);
        self.entries.push_back(DynamicEntry { name: name.to_vec(), value: value.to_vec() });
        self.size += entry_size;
        let abs_idx = self.insert_count;
        self.insert_count += 1;
        if self.exact_index.is_empty() {
            self.exact_index.resize(DYN_INDEX_SLOTS, 0);
        }
        self.exact_index[hash_pair(name, value) & (DYN_INDEX_SLOTS - 1)] = abs_idx + 1;
        Ok(abs_idx)
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.size -= old.size();
            self.dropped_count += 1;
        }
    }

    /// Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`).
    #[inline]
    pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> {
        if abs_idx < self.dropped_count || abs_idx >= self.insert_count {
            return None;
        }
        let offset = (abs_idx - self.dropped_count) as usize;
        self.entries.get(offset).map(|e| (e.name.as_slice(), e.value.as_slice()))
    }

    /// Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`).
    #[inline]
    pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> {
        let abs = self.insert_count.checked_sub(rel_idx.checked_add(1)?)?;
        self.get_absolute(abs)
    }

    /// Retrieves an entry by field-section relative index (`abs = base - rel - 1`).
    #[inline]
    pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> {
        let abs = base.checked_sub(rel_idx.checked_add(1)?)?;
        self.get_absolute(abs)
    }

    /// Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`).
    #[inline]
    pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> {
        let abs = base.checked_add(post_idx)?;
        if abs >= required_insert_count {
            return None;
        }
        self.get_absolute(abs)
    }

    /// Searches resident dynamic entries from newest to oldest for `(name, value)`.
    ///
    /// Returns `(abs_idx, exact_value_match)`.
    #[inline]
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        if self.entries.is_empty() {
            return None;
        }
        if !self.exact_index.is_empty() {
            let slot = self.exact_index[hash_pair(name, value) & (DYN_INDEX_SLOTS - 1)];
            if slot != 0 {
                let abs = slot - 1;
                if self.get_absolute(abs) == Some((name, value)) {
                    return Some((abs, true));
                }
            }
        }
        let mut name_only: Option<u64> = None;
        for (rev_offset, entry) in self.entries.iter().rev().enumerate() {
            let abs_idx = self.insert_count - 1 - (rev_offset as u64);
            if entry.name.as_slice() == name {
                if entry.value.as_slice() == value {
                    return Some((abs_idx, true));
                }
                if name_only.is_none() {
                    name_only = Some(abs_idx);
                }
            }
        }
        name_only.map(|i| (i, false))
    }
}

/// RFC 9204 §4.3 QPACK encoder stream instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QpackEncoderInstruction {
    /// `001xxxxx`: Set Dynamic Table Capacity.
    SetDynamicTableCapacity(u64),
    /// `1Txxxxxx`: Insert With Name Reference (static if `is_static`, else dynamic relative).
    InsertWithNameRef {
        /// Whether `name_index` references the static table (`true`) or dynamic table (`false`).
        is_static: bool,
        /// Static index or encoder-stream relative dynamic index.
        name_index: u64,
        /// Header value bytes.
        value: Vec<u8>,
    },
    /// `01Hxxxxx`: Insert With Literal Name.
    InsertWithLiteralName {
        /// Header name bytes.
        name: Vec<u8>,
        /// Header value bytes.
        value: Vec<u8>,
    },
    /// `000xxxxx`: Duplicate existing dynamic table entry at encoder-relative index.
    Duplicate(u64),
}

/// Encodes a [`QpackEncoderInstruction`] into `out`.
pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) {
    match inst {
        QpackEncoderInstruction::SetDynamicTableCapacity(cap) => {
            encode_prefixed_int(*cap, 5, 0x20, out);
        }
        QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => {
            let prefix = if *is_static { 0xc0 } else { 0x80 };
            encode_prefixed_int(*name_index, 6, prefix, out);
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out);
        }
        QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
            encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out);
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out);
        }
        QpackEncoderInstruction::Duplicate(rel_idx) => {
            encode_prefixed_int(*rel_idx, 5, 0x00, out);
        }
    }
}

/// Decodes a single [`QpackEncoderInstruction`] from `buf`, enforcing `max_string_len`.
///
/// Returns `(instruction, bytes_consumed)`.
pub fn decode_encoder_instruction(buf: &[u8], max_string_len: usize) -> Result<(QpackEncoderInstruction, usize), H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    if (first & 0x80) != 0 {
        let is_static = (first & 0x40) != 0;
        let (name_index, n1) = decode_prefixed_int(buf, 6)?;
        let mut value = Vec::new();
        let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?;
        Ok((QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value }, n1 + n2))
    } else if (first & 0x40) != 0 {
        let mut name = Vec::new();
        let n1 = decode_string_prefixed(buf, 5, 0x20, &mut name, max_string_len)?;
        let mut value = Vec::new();
        let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?;
        Ok((QpackEncoderInstruction::InsertWithLiteralName { name, value }, n1 + n2))
    } else if (first & 0x20) != 0 {
        let (cap, n) = decode_prefixed_int(buf, 5)?;
        Ok((QpackEncoderInstruction::SetDynamicTableCapacity(cap), n))
    } else {
        let (rel_idx, n) = decode_prefixed_int(buf, 5)?;
        Ok((QpackEncoderInstruction::Duplicate(rel_idx), n))
    }
}

/// RFC 9204 §4.4 QPACK decoder stream instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QpackDecoderInstruction {
    /// `1xxxxxxx`: Section Acknowledgment for `stream_id`.
    SectionAck(u64),
    /// `01xxxxxx`: Stream Cancellation for `stream_id`.
    StreamCancellation(u64),
    /// `00xxxxxx`: Insert Count Increment (`increment > 0`).
    InsertCountIncrement(u64),
}

/// Encodes a [`QpackDecoderInstruction`] into `out`.
pub fn encode_decoder_instruction(inst: QpackDecoderInstruction, out: &mut Vec<u8>) {
    match inst {
        QpackDecoderInstruction::SectionAck(stream_id) => encode_prefixed_int(stream_id, 7, 0x80, out),
        QpackDecoderInstruction::StreamCancellation(stream_id) => encode_prefixed_int(stream_id, 6, 0x40, out),
        QpackDecoderInstruction::InsertCountIncrement(inc) => encode_prefixed_int(inc, 6, 0x00, out),
    }
}

/// Decodes a single [`QpackDecoderInstruction`] from `buf`.
pub fn decode_decoder_instruction(buf: &[u8]) -> Result<(QpackDecoderInstruction, usize), H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    if (first & 0x80) != 0 {
        let (stream_id, n) = decode_prefixed_int(buf, 7)?;
        Ok((QpackDecoderInstruction::SectionAck(stream_id), n))
    } else if (first & 0x40) != 0 {
        let (stream_id, n) = decode_prefixed_int(buf, 6)?;
        Ok((QpackDecoderInstruction::StreamCancellation(stream_id), n))
    } else {
        let (inc, n) = decode_prefixed_int(buf, 6)?;
        if inc == 0 {
            return Err(H3Error::QpackDecoderStreamError);
        }
        Ok((QpackDecoderInstruction::InsertCountIncrement(inc), n))
    }
}

/// Decodes RFC 9204 §4.5.1.1 Required Insert Count from wire `encoded_ric`.
#[inline]
fn decode_required_insert_count(encoded_ric: u64, max_table_capacity: usize, total_inserts: u64) -> Result<u64, H3Error> {
    if encoded_ric == 0 {
        return Ok(0);
    }
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    if max_entries == 0 {
        return Err(H3Error::QpackDecompressionFailed);
    }
    let full_range = max_entries.checked_mul(2).ok_or(H3Error::QpackDecompressionFailed)?;
    if encoded_ric > full_range {
        return Err(H3Error::QpackDecompressionFailed);
    }
    let max_value = total_inserts.saturating_add(max_entries);
    let max_wrapped = (max_value / full_range) * full_range;
    let mut ric = max_wrapped.saturating_add(encoded_ric).saturating_sub(1);
    if ric > max_value {
        if ric <= full_range {
            return Err(H3Error::QpackDecompressionFailed);
        }
        ric -= full_range;
    }
    if ric == 0 {
        return Err(H3Error::QpackDecompressionFailed);
    }
    Ok(ric)
}

/// Encodes RFC 9204 §4.5.1.1 Required Insert Count into wire `EncodedInsertCount`.
#[inline]
fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 {
    if ric == 0 {
        return 0;
    }
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    if max_entries == 0 {
        return 0;
    }
    (ric % (2 * max_entries)) + 1
}

/// RFC 9204 QPACK decoder with dynamic table, blocked-stream enforcement, and bomb guards.
#[derive(Clone, Debug)]
pub struct QpackDecoder {
    dynamic: QpackDynamicTable,
    max_blocked_streams: u64,
    blocked_streams: u64,
}

impl Default for QpackDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0)
    }
}

impl QpackDecoder {
    /// Creates a new [`QpackDecoder`] with `max_table_capacity` and `max_blocked_streams`.
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), max_blocked_streams, blocked_streams: 0 }
    }

    /// Returns a reference to the underlying [`QpackDynamicTable`].
    #[inline]
    pub const fn dynamic_table(&self) -> &QpackDynamicTable {
        &self.dynamic
    }

    /// Returns the configured `SETTINGS_QPACK_BLOCKED_STREAMS` limit.
    #[inline]
    pub const fn max_blocked_streams(&self) -> u64 {
        self.max_blocked_streams
    }

    /// Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed.
    pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        let mut pos = 0;
        let max_str = self.dynamic.max_capacity();
        while pos < buf.len() {
            let (inst, consumed) = match decode_encoder_instruction(&buf[pos..], max_str) {
                Ok(v) => v,
                Err(H3Error::Incomplete) => break,
                Err(e) => return Err(e),
            };
            match inst {
                QpackEncoderInstruction::SetDynamicTableCapacity(cap) => {
                    let cap_usize = usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?;
                    self.dynamic.set_capacity(cap_usize)?;
                }
                QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => {
                    let name: Vec<u8> = if is_static {
                        static_entry(name_index).ok_or(H3Error::QpackEncoderStreamError)?.0.to_vec()
                    } else {
                        self.dynamic.get_encoder_relative(name_index).ok_or(H3Error::QpackEncoderStreamError)?.0.to_vec()
                    };
                    self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
                    self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::Duplicate(rel_idx) => {
                    let (n, v) = self.dynamic.get_encoder_relative(rel_idx).ok_or(H3Error::QpackEncoderStreamError)?;
                    let (name, value) = (n.to_vec(), v.to_vec());
                    self.dynamic.insert(&name, &value)?;
                }
            }
            pos += consumed;
        }
        Ok(pos)
    }

    /// Decodes a QPACK-encoded HTTP/3 field section into `scratch`, enforcing
    /// `max_field_section_size` (QPACK bomb guard) and blocked-stream limits.
    ///
    /// Returns the decoded `Required Insert Count` (`> 0` means the caller should emit a
    /// [`QpackDecoderInstruction::SectionAck`] for the stream).
    #[inline]
    pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        scratch.clear();
        if block.len() < 2 {
            return Err(H3Error::QpackDecompressionFailed);
        }

        // Fast path for zero Required Insert Count & zero Delta Base (most common static/literal case).
        let (ric, base, mut pos) = if block[0] == 0 && block[1] == 0 {
            (0u64, 0u64, 2usize)
        } else {
            let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            if ric > self.dynamic.insert_count() {
                if self.blocked_streams >= self.max_blocked_streams {
                    return Err(H3Error::QpackBlockedStreamLimit);
                }
                self.blocked_streams += 1;
                return Err(H3Error::QpackBlockedStreamLimit);
            }
            let rest = &block[n1..];
            let Some(&sign_byte) = rest.first() else {
                return Err(H3Error::QpackDecompressionFailed);
            };
            let sign = (sign_byte & 0x80) != 0;
            let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let base = if !sign {
                ric.checked_add(delta_base).ok_or(H3Error::QpackDecompressionFailed)?
            } else {
                ric.checked_sub(delta_base.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?
            };
            (ric, base, n1 + n2)
        };

        let mut section_size: usize = 0;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // 1Txxxxxx: Indexed Field Line (prefix 6).
                let is_static = (b & 0x40) != 0;
                let low = b & 0x3f;
                let (idx, n) = if low < 0x3f { (low as u64, 1) } else { decode_prefixed_int(&block[pos..], 6)? };
                pos += n;
                let (name, value) = if is_static { static_entry(idx).ok_or(H3Error::QpackDecompressionFailed)? } else { self.dynamic.get_relative(base, idx).ok_or(H3Error::QpackDecompressionFailed)? };
                Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                scratch.push(name, value);
            } else if (b & 0x40) != 0 {
                // 01NTxxxx: Literal Field Line With Name Reference (prefix 4).
                let is_static = (b & 0x10) != 0;
                let low = b & 0x0f;
                let (idx, n1) = if low < 0x0f { (low as u64, 1) } else { decode_prefixed_int(&block[pos..], 4)? };
                pos += n1;
                let name = if is_static { static_entry(idx).ok_or(H3Error::QpackDecompressionFailed)?.0 } else { self.dynamic.get_relative(base, idx).ok_or(H3Error::QpackDecompressionFailed)?.0 };
                pos += Self::decode_named_literal(name, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            } else if (b & 0x20) != 0 {
                // 001NHxxx: Literal Field Line With Literal Name (prefix 3).
                let (name_span, n1) = scratch.decode_string_into(&block[pos..], 3, 0x08, max_field_section_size.saturating_sub(section_size))?;
                pos += n1;
                let (value_span, n2) = scratch.decode_string_into(&block[pos..], 7, 0x80, max_field_section_size.saturating_sub(section_size))?;
                pos += n2;
                Self::account_size(&mut section_size, name_span.len as usize, value_span.len as usize, max_field_section_size)?;
                scratch.push_span_header(SpanHeader { name: name_span, value: value_span });
            } else if (b & 0x10) != 0 {
                // 0001xxxx: Indexed Field Line With Post-Base Index (prefix 4).
                let (post_idx, n) = decode_prefixed_int(&block[pos..], 4)?;
                pos += n;
                let (name, value) = self.dynamic.get_post_base(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                scratch.push(name, value);
            } else {
                // 0000Nxxx: Literal Field Line With Post-Base Name Reference (prefix 3).
                let (post_idx, n1) = decode_prefixed_int(&block[pos..], 3)?;
                pos += n1;
                let name = self.dynamic.get_post_base(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?.0;
                pos += Self::decode_named_literal(name, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            }
        }

        Ok(ric)
    }

    #[inline(always)]
    fn decode_named_literal(name: &[u8], rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        if scratch.buf_len().saturating_add(name.len()) > max_size {
            return Err(H3Error::FieldSectionTooLarge);
        }
        let name_span = scratch.append_bytes(name);
        let (value_span, n) = scratch.decode_string_into(rest, 7, 0x80, max_size.saturating_sub(*section_size))?;
        Self::account_size(section_size, name_span.len as usize, value_span.len as usize, max_size)?;
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span });
        Ok(n)
    }

    #[inline]
    fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> {
        let entry = name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD);
        *section_size = section_size.saturating_add(entry);
        if *section_size > max_size {
            return Err(H3Error::FieldSectionTooLarge);
        }
        Ok(())
    }
}

/// RFC 9204 QPACK encoder supporting static table, dynamic table (with encoder stream output),
/// and automatic Huffman compression.
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    use_huffman: bool,
}

impl Default for QpackEncoder {
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true)
    }
}

impl QpackEncoder {
    /// Creates a new [`QpackEncoder`] with `max_table_capacity` (pass `0` for static+literal only)
    /// and optional Huffman encoding.
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), use_huffman }
    }

    /// Returns a reference to the encoder's [`QpackDynamicTable`].
    #[inline]
    pub const fn dynamic_table(&self) -> &QpackDynamicTable {
        &self.dynamic
    }

    /// Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions
    /// to `encoder_stream_out` (when `encoder_stream_out` is `Some` and capacity > 0).
    #[inline]
    pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, mut encoder_stream_out: Option<&mut Vec<u8>>) {
        let can_insert = encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
        if !can_insert && self.dynamic.insert_count() == 0 {
            // Fast single-pass static+literal encoding (no dynamic table).
            field_section_out.extend_from_slice(&[0x00, 0x00]);
            for &(name, value) in headers {
                if let Some((s_idx, exact)) = static_lookup(name, value) {
                    if exact {
                        encode_prefixed_int(s_idx as u64, 6, 0xc0, field_section_out);
                    } else {
                        encode_prefixed_int(s_idx as u64, 4, 0x50, field_section_out);
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                    }
                } else {
                    encode_string_prefixed(name, 3, 0x08, 0x20, self.use_huffman, field_section_out);
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
            }
            return;
        }

        const PLAN_LITERAL: u64 = 0;
        const PLAN_STATIC_IDX: u64 = 1 << 60;
        const PLAN_DYN_IDX: u64 = 2 << 60;
        const PLAN_STATIC_NAME: u64 = 3 << 60;
        const PLAN_DYN_NAME: u64 = 4 << 60;
        const PLAN_TAG_MASK: u64 = 0xf << 60;
        const PLAN_VAL_MASK: u64 = (1u64 << 60) - 1;

        let mut stack_plan = [PLAN_LITERAL; 16];
        let mut heap_plan = Vec::new();
        let plans: &mut [u64] = if headers.len() <= stack_plan.len() {
            &mut stack_plan[..headers.len()]
        } else {
            heap_plan.resize(headers.len(), PLAN_LITERAL);
            &mut heap_plan
        };

        let mut required_insert_count: u64 = 0;
        for (slot, &(name, value)) in plans.iter_mut().zip(headers.iter()) {
            let static_hit = static_lookup(name, value);
            if let Some((s_idx, true)) = static_hit {
                *slot = PLAN_STATIC_IDX | (s_idx as u64);
                continue;
            }
            if let Some((abs, exact)) = self.dynamic.find(name, value) {
                if exact {
                    required_insert_count = required_insert_count.max(abs + 1);
                    *slot = PLAN_DYN_IDX | abs;
                    continue;
                }
                if !can_insert {
                    if let Some((s_idx, _)) = static_hit {
                        *slot = PLAN_STATIC_NAME | (s_idx as u64);
                    } else {
                        required_insert_count = required_insert_count.max(abs + 1);
                        *slot = PLAN_DYN_NAME | abs;
                    }
                    continue;
                }
            }
            if can_insert {
                let entry_size = name.len() + value.len() + QPACK_ENTRY_OVERHEAD;
                if entry_size <= self.dynamic.capacity() {
                    if let Ok(abs) = self.dynamic.insert(name, value) {
                        if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                            if let Some((s_idx, _)) = static_hit {
                                encode_prefixed_int(s_idx as u64, 6, 0xc0, enc_out);
                                encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                            } else {
                                encode_string_prefixed(name, 5, 0x20, 0x40, self.use_huffman, enc_out);
                                encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                            }
                        }
                        required_insert_count = required_insert_count.max(abs + 1);
                        *slot = PLAN_DYN_IDX | abs;
                        continue;
                    }
                }
            }
            if let Some((s_idx, _)) = static_hit {
                *slot = PLAN_STATIC_NAME | (s_idx as u64);
            }
        }

        // Write Encoded Field Section Prefix (Base == RIC, S = 0, DeltaBase = 0).
        let base = required_insert_count;
        let encoded_ric = encode_required_insert_count(required_insert_count, self.dynamic.max_capacity());
        encode_prefixed_int(encoded_ric, 8, 0x00, field_section_out);
        encode_prefixed_int(0, 7, 0x00, field_section_out);

        for (&plan, &(name, value)) in plans.iter().zip(headers.iter()) {
            let val = plan & PLAN_VAL_MASK;
            match plan & PLAN_TAG_MASK {
                PLAN_STATIC_IDX => encode_prefixed_int(val, 6, 0xc0, field_section_out),
                PLAN_DYN_IDX => encode_prefixed_int(base - val - 1, 6, 0x80, field_section_out),
                PLAN_STATIC_NAME => {
                    encode_prefixed_int(val, 4, 0x50, field_section_out);
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
                PLAN_DYN_NAME => {
                    encode_prefixed_int(base - val - 1, 4, 0x40, field_section_out);
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
                _ => {
                    encode_string_prefixed(name, 3, 0x08, 0x20, self.use_huffman, field_section_out);
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
            }
        }
    }
}
