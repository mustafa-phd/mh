//! RFC 9204 QPACK header compression codec (99-entry static table, dynamic table,
//! encoder/decoder stream instructions, and zero-per-header-alloc [`QpackScratch`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H3Error;
use crate::huffman::{huffman_decode, huffman_decode_into_slice, huffman_encode, huffman_encoded_len};

pub_consts! {
    "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = 32;
    "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
}

macro_rules! static_entries { ($($n:literal => $v:literal);* $(;)?) => { [$(($n.as_bytes(), $v.as_bytes()),)*] }; }

/// Complete 99-entry RFC 9204 Appendix A static table (`0..=98`).
pub const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = static_entries! {
    ":authority" => ""; ":path" => "/"; "age" => "0"; "content-disposition" => ""; "content-length" => "0"; "cookie" => ""; "date" => ""; "etag" => "";
    "if-modified-since" => ""; "if-none-match" => ""; "last-modified" => ""; "link" => ""; "location" => ""; "referer" => ""; "set-cookie" => "";
    ":method" => "CONNECT"; ":method" => "DELETE"; ":method" => "GET"; ":method" => "HEAD"; ":method" => "OPTIONS"; ":method" => "POST"; ":method" => "PUT";
    ":scheme" => "http"; ":scheme" => "https"; ":status" => "103"; ":status" => "200"; ":status" => "304"; ":status" => "404"; ":status" => "503";
    "accept" => "*/*"; "accept" => "application/dns-message"; "accept-encoding" => "gzip, deflate, br"; "accept-ranges" => "bytes";
    "access-control-allow-headers" => "cache-control"; "access-control-allow-headers" => "content-type"; "access-control-allow-origin" => "*";
    "cache-control" => "max-age=0"; "cache-control" => "max-age=2592000"; "cache-control" => "max-age=604800"; "cache-control" => "no-cache"; "cache-control" => "no-store";
    "cache-control" => "public, max-age=31536000"; "content-encoding" => "br"; "content-encoding" => "gzip"; "content-type" => "application/dns-message";
    "content-type" => "application/javascript"; "content-type" => "application/json"; "content-type" => "application/x-www-form-urlencoded"; "content-type" => "image/gif";
    "content-type" => "image/jpeg"; "content-type" => "image/png"; "content-type" => "text/css"; "content-type" => "text/html; charset=utf-8";
    "content-type" => "text/plain"; "content-type" => "text/plain;charset=utf-8"; "range" => "bytes=0-"; "strict-transport-security" => "max-age=31536000";
    "strict-transport-security" => "max-age=31536000; includesubdomains"; "strict-transport-security" => "max-age=31536000; includesubdomains; preload";
    "vary" => "accept-encoding"; "vary" => "origin"; "x-content-type-options" => "nosniff"; "x-xss-protection" => "1; mode=block";
    ":status" => "100"; ":status" => "204"; ":status" => "206"; ":status" => "302"; ":status" => "400"; ":status" => "403"; ":status" => "421"; ":status" => "425"; ":status" => "500";
    "accept-language" => ""; "access-control-allow-credentials" => "FALSE"; "access-control-allow-credentials" => "TRUE"; "access-control-allow-headers" => "*";
    "access-control-allow-methods" => "get"; "access-control-allow-methods" => "get, post, options"; "access-control-allow-methods" => "options";
    "access-control-expose-headers" => "content-length"; "access-control-request-headers" => "content-type"; "access-control-request-method" => "get";
    "access-control-request-method" => "post"; "alt-svc" => "clear"; "authorization" => "";
    "content-security-policy" => "script-src 'none'; object-src 'none'; base-uri 'none'"; "early-data" => "1"; "expect-ct" => ""; "forwarded" => "";
    "if-range" => ""; "origin" => ""; "purpose" => "prefetch"; "server" => ""; "timing-allow-origin" => "*"; "upgrade-insecure-requests" => "1";
    "user-agent" => ""; "x-forwarded-for" => ""; "x-frame-options" => "deny"; "x-frame-options" => "sameorigin";
};

/// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
#[inline]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    usize::try_from(idx).ok().and_then(|i| QPACK_STATIC_TABLE.get(i).copied())
}

#[inline(always)]
const fn fast_hash_slice(s: &[u8]) -> u64 {
    let n = s.len();
    if n == 0 {
        0
    } else {
        ((n as u64) | ((s[0] as u64) << 8) | ((s[n - 1] as u64) << 16) | ((s[n >> 1] as u64) << 24) | ((s[n >> 2] as u64) << 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }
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
    name: [u8; 256],
}

const STATIC_TABLES: StaticLookupTables = {
    let (mut exact, mut name, mut i) = ([0u8; 256], [0u8; 256], 0usize);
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
            if const_eq(QPACK_STATIC_TABLE[((name[h_nm] & 0x7f) - 1) as usize].0, sn) {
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
        if QPACK_STATIC_TABLE[idx] == (name, value) {
            return Some((idx, true));
        }
        h_ex = (h_ex + 1) & 255;
    }
}

/// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`).
#[inline]
pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    let mask: u8 = if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 };
    let mut val = (first & mask) as u64;
    if val < mask as u64 {
        return Ok((val, 1));
    }
    let (mut shift, mut pos) = (0u32, 1usize);
    loop {
        let &b = buf.get(pos).ok_or(H3Error::Incomplete)?;
        pos += 1;
        bail_if!(shift >= 63, H3Error::QpackIntegerOverflow);
        let chunk = ((b & 0x7f) as u64).checked_shl(shift).ok_or(H3Error::QpackIntegerOverflow)?;
        val = val.checked_add(chunk).ok_or(H3Error::QpackIntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

/// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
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

#[inline]
fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    let (len_u64, int_len) = decode_prefixed_int(buf, prefix_bits)?;
    let len = usize::try_from(len_u64).map_err(|_| H3Error::FieldSectionTooLarge)?;
    let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
    bail_if!(buf.len() < end, H3Error::Incomplete);
    let raw = &buf[int_len..end];
    if (first & h_bit_mask) != 0 {
        huffman_decode(raw, out, max_out_len)?;
    } else {
        bail_if!(out.len().saturating_add(raw.len()) > max_out_len, H3Error::FieldSectionTooLarge);
        out.extend_from_slice(raw);
    }
    Ok(end)
}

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
            (dst[0], dst[1], dst[n - 1]) = (src[0], src[1], src[n - 1]);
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
#[derive(Clone, Debug)]
pub struct QpackScratch {
    inline_buf: [u8; INLINE_BUF_CAP],
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
    inline_headers: [SpanHeader; INLINE_HDR_CAP],
    inline_hdr_len: usize,
    heap_headers: Vec<SpanHeader>,
}

impl_default! {
    QpackScratch => Self::new();
    QpackDynamicTable => Self::new(DEFAULT_QPACK_TABLE_CAPACITY);
    QpackDecoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0);
    QpackEncoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true);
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
        (self.inline_buf_len, self.inline_hdr_len) = (0, 0);
        if !self.heap_buf.is_empty() {
            self.heap_buf.clear();
        }
        if !self.heap_headers.is_empty() {
            self.heap_headers.clear();
        }
    }

    pub_getters! {
        "Returns the contiguous backing byte buffer." => pub fn buffer(&self) -> &[u8] { if self.heap_buf.is_empty() { &self.inline_buf[..self.inline_buf_len] } else { &self.heap_buf } };
        "Returns the decoded [`SpanHeader`] slice." => pub fn headers(&self) -> &[SpanHeader] { if self.heap_headers.is_empty() { &self.inline_headers[..self.inline_hdr_len] } else { &self.heap_headers } };
        "Returns the number of decoded headers." => pub fn len(&self) -> usize { if self.heap_headers.is_empty() { self.inline_hdr_len } else { self.heap_headers.len() } };
        "Returns `true` if no headers are stored." => pub fn is_empty(&self) -> bool { self.len() == 0 };
        "Internal byte buffer length." => fn buf_len(&self) -> usize { if self.heap_buf.is_empty() { self.inline_buf_len } else { self.heap_buf.len() } };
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
        let &first = buf.first().ok_or(H3Error::Incomplete)?;
        let (huffman, mask) = ((first & h_bit_mask) != 0, if prefix_bits == 8 { 0xffu8 } else { (1u8 << prefix_bits) - 1 });
        let low = first & mask;
        let (len, int_len) = if low < mask {
            (low as usize, 1)
        } else {
            let (len_u64, n) = decode_prefixed_int(buf, prefix_bits)?;
            (usize::try_from(len_u64).map_err(|_| H3Error::FieldSectionTooLarge)?, n)
        };
        let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
        bail_if!(buf.len() < end, H3Error::Incomplete);
        let raw = &buf[int_len..end];
        if !huffman {
            bail_if!(raw.len() > max_add, H3Error::FieldSectionTooLarge);
            return Ok((self.append_bytes(raw), end));
        }
        let max_possible = (raw.len().saturating_mul(8)) / 5;
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + max_possible <= INLINE_BUF_CAP {
                let n = huffman_decode_into_slice(raw, &mut self.inline_buf[start..start + max_add.min(INLINE_BUF_CAP - start)])?;
                self.inline_buf_len = start + n;
                return Ok((Span { off: start as u32, len: n as u32 }, end));
            }
            self.spill_buf(max_possible);
        }
        let start = self.heap_buf.len();
        huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
        Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, end))
    }

    /// Appends a `(name, value)` pair to the scratch buffer.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        let (nlen, vlen) = (name.len(), value.len());
        let (name_span, value_span) = if self.heap_buf.is_empty() && self.inline_buf_len + nlen + vlen <= INLINE_BUF_CAP {
            let (ns, vs) = (self.inline_buf_len, self.inline_buf_len + nlen);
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
    let (nl, vl) = (name.len(), value.len());
    let mut h = (nl as u64) | ((vl as u64) << 16);
    if nl > 0 {
        h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40);
    }
    if vl > 0 {
        h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56);
        if vl >= 4 {
            h ^= u32::from_ne_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64;
        }
    }
    (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 57) as usize
}

const DYN_INDEX_SLOTS: usize = 128;

#[derive(Clone, Debug)]
struct DynamicEntry {
    name: Vec<u8>,
    value: Vec<u8>,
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

impl QpackDynamicTable {
    /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`).
    pub fn new(max_capacity: usize) -> Self {
        Self { entries: VecDeque::new(), exact_index: Vec::new(), size: 0, capacity: max_capacity, max_capacity, insert_count: 0, dropped_count: 0 }
    }

    pub_getters! {
        "Returns the current byte size of entries in the dynamic table." => pub const fn size(&self) -> usize { self.size };
        "Returns the active table capacity in bytes." => pub const fn capacity(&self) -> usize { self.capacity };
        "Returns the configured maximum table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`)." => pub const fn max_capacity(&self) -> usize { self.max_capacity };
        "Returns the total number of entries ever inserted (`Insert Count`)." => pub const fn insert_count(&self) -> u64 { self.insert_count };
        "Returns the total number of evicted entries (`Dropped Count`)." => pub const fn dropped_count(&self) -> u64 { self.dropped_count };
    }
    pub_getters! {
        "Returns the number of currently resident entries." => pub fn len(&self) -> usize { self.entries.len() };
        "Returns `true` if the dynamic table has no entries." => pub fn is_empty(&self) -> bool { self.entries.is_empty() };
        "Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`)." => pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { (abs_idx >= self.dropped_count && abs_idx < self.insert_count).then(|| self.entries.get((abs_idx - self.dropped_count) as usize).map(|e| (e.name.as_slice(), e.value.as_slice()))).flatten() };
        "Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`)." => pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(self.insert_count.checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section relative index (`abs = base - rel - 1`)." => pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(base.checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`)." => pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> { base.checked_add(post_idx).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a)) };
    }

    /// Updates the active table capacity, evicting oldest entries as needed.
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
        self.capacity = new_capacity;
        self.evict_to(new_capacity);
        Ok(())
    }

    /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        bail_if!(entry_size > self.capacity, H3Error::QpackEncoderStreamError);
        self.evict_to(self.capacity - entry_size);
        self.entries.push_back(DynamicEntry { name: name.to_vec(), value: value.to_vec() });
        let abs_idx = self.insert_count;
        (self.size, self.insert_count) = (self.size + entry_size, abs_idx + 1);
        if self.exact_index.is_empty() {
            self.exact_index.resize(DYN_INDEX_SLOTS, 0);
        }
        self.exact_index[hash_pair(name, value) & (DYN_INDEX_SLOTS - 1)] = abs_idx + 1;
        Ok(abs_idx)
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some(old) = self.entries.pop_front() else { break };
            (self.size, self.dropped_count) = (self.size - (old.name.len() + old.value.len() + QPACK_ENTRY_OVERHEAD), self.dropped_count + 1);
        }
    }

    /// Searches resident dynamic entries from newest to oldest for `(name, value)`, returning `(abs_idx, exact_value_match)`.
    #[inline]
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        if self.entries.is_empty() {
            return None;
        }
        if !self.exact_index.is_empty() {
            let slot = self.exact_index[hash_pair(name, value) & (DYN_INDEX_SLOTS - 1)];
            if slot != 0 && self.get_absolute(slot - 1) == Some((name, value)) {
                return Some((slot - 1, true));
            }
        }
        let mut name_only = None;
        for (rev_offset, entry) in self.entries.iter().rev().enumerate() {
            let abs_idx = self.insert_count - 1 - (rev_offset as u64);
            if entry.name.as_slice() == name {
                if entry.value.as_slice() == value {
                    return Some((abs_idx, true));
                }
                name_only.get_or_insert(abs_idx);
            }
        }
        name_only.map(|i| (i, false))
    }
}

doc_enum! {
    /// RFC 9204 §4.3 QPACK encoder stream instructions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum QpackEncoderInstruction {
        "`001xxxxx`: Set Dynamic Table Capacity." => SetDynamicTableCapacity(u64);
        "`1Txxxxxx`: Insert With Name Reference (static if `is_static`, else dynamic relative)." => InsertWithNameRef { "Whether `name_index` references the static table." => is_static: bool, "Static or encoder-relative dynamic index." => name_index: u64, "Header value bytes." => value: Vec<u8> };
        "`01Hxxxxx`: Insert With Literal Name." => InsertWithLiteralName { "Header name bytes." => name: Vec<u8>, "Header value bytes." => value: Vec<u8> };
        "`000xxxxx`: Duplicate existing dynamic table entry at encoder-relative index." => Duplicate(u64);
    }
}

/// Encodes a [`QpackEncoderInstruction`] into `out`.
pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) {
    match inst {
        QpackEncoderInstruction::SetDynamicTableCapacity(cap) => encode_prefixed_int(*cap, 5, 0x20, out),
        QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => {
            encode_prefixed_int(*name_index, 6, if *is_static { 0xc0 } else { 0x80 }, out);
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out);
        }
        QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
            encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out);
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out);
        }
        QpackEncoderInstruction::Duplicate(rel_idx) => encode_prefixed_int(*rel_idx, 5, 0x00, out),
    }
}

/// Decodes a single [`QpackEncoderInstruction`] from `buf`, enforcing `max_string_len`.
pub fn decode_encoder_instruction(buf: &[u8], max_string_len: usize) -> Result<(QpackEncoderInstruction, usize), H3Error> {
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    if (first & 0x80) != 0 {
        let ((name_index, n1), mut value) = (decode_prefixed_int(buf, 6)?, Vec::new());
        let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?;
        Ok((QpackEncoderInstruction::InsertWithNameRef { is_static: (first & 0x40) != 0, name_index, value }, n1 + n2))
    } else if (first & 0x40) != 0 {
        let (mut name, mut value) = (Vec::new(), Vec::new());
        let n1 = decode_string_prefixed(buf, 5, 0x20, &mut name, max_string_len)?;
        let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?;
        Ok((QpackEncoderInstruction::InsertWithLiteralName { name, value }, n1 + n2))
    } else if (first & 0x20) != 0 {
        decode_prefixed_int(buf, 5).map(|(cap, n)| (QpackEncoderInstruction::SetDynamicTableCapacity(cap), n))
    } else {
        decode_prefixed_int(buf, 5).map(|(rel_idx, n)| (QpackEncoderInstruction::Duplicate(rel_idx), n))
    }
}

doc_enum! {
    /// RFC 9204 §4.4 QPACK decoder stream instructions.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum QpackDecoderInstruction {
        "`1xxxxxxx`: Section Acknowledgment for `stream_id`." => SectionAck(u64);
        "`01xxxxxx`: Stream Cancellation for `stream_id`." => StreamCancellation(u64);
        "`00xxxxxx`: Insert Count Increment (`increment > 0`)." => InsertCountIncrement(u64);
    }
}

/// Encodes a [`QpackDecoderInstruction`] into `out`.
pub fn encode_decoder_instruction(inst: QpackDecoderInstruction, out: &mut Vec<u8>) {
    match inst {
        QpackDecoderInstruction::SectionAck(id) => encode_prefixed_int(id, 7, 0x80, out),
        QpackDecoderInstruction::StreamCancellation(id) => encode_prefixed_int(id, 6, 0x40, out),
        QpackDecoderInstruction::InsertCountIncrement(inc) => encode_prefixed_int(inc, 6, 0x00, out),
    }
}

/// Decodes a single [`QpackDecoderInstruction`] from `buf`.
pub fn decode_decoder_instruction(buf: &[u8]) -> Result<(QpackDecoderInstruction, usize), H3Error> {
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    if (first & 0x80) != 0 {
        decode_prefixed_int(buf, 7).map(|(id, n)| (QpackDecoderInstruction::SectionAck(id), n))
    } else if (first & 0x40) != 0 {
        decode_prefixed_int(buf, 6).map(|(id, n)| (QpackDecoderInstruction::StreamCancellation(id), n))
    } else {
        let (inc, n) = decode_prefixed_int(buf, 6)?;
        bail_if!(inc == 0, H3Error::QpackDecoderStreamError);
        Ok((QpackDecoderInstruction::InsertCountIncrement(inc), n))
    }
}

#[inline]
fn decode_required_insert_count(encoded_ric: u64, max_table_capacity: usize, total_inserts: u64) -> Result<u64, H3Error> {
    if encoded_ric == 0 {
        return Ok(0);
    }
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    let full_range = max_entries.checked_mul(2).filter(|&fr| fr > 0 && encoded_ric <= fr).ok_or(H3Error::QpackDecompressionFailed)?;
    let max_value = total_inserts.saturating_add(max_entries);
    let mut ric = ((max_value / full_range) * full_range).saturating_add(encoded_ric).saturating_sub(1);
    if ric > max_value {
        bail_if!(ric <= full_range, H3Error::QpackDecompressionFailed);
        ric -= full_range;
    }
    if ric == 0 {
        Err(H3Error::QpackDecompressionFailed)
    } else {
        Ok(ric)
    }
}

#[inline]
fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 {
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    if ric == 0 || max_entries == 0 {
        0
    } else {
        (ric % (2 * max_entries)) + 1
    }
}

/// RFC 9204 QPACK decoder with dynamic table, blocked-stream enforcement, and bomb guards.
#[derive(Clone, Debug)]
pub struct QpackDecoder {
    dynamic: QpackDynamicTable,
    max_blocked_streams: u64,
    blocked_streams: u64,
}

impl QpackDecoder {
    /// Creates a new [`QpackDecoder`] with `max_table_capacity` and `max_blocked_streams`.
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), max_blocked_streams, blocked_streams: 0 }
    }
    pub_getters! {
        "Returns a reference to the underlying [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the configured `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams };
    }

    /// Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed.
    pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        let (mut pos, max_str) = (0, self.dynamic.max_capacity());
        while pos < buf.len() {
            let (inst, consumed) = match decode_encoder_instruction(&buf[pos..], max_str) {
                Ok(v) => v,
                Err(H3Error::Incomplete) => break,
                Err(e) => return Err(e),
            };
            match inst {
                QpackEncoderInstruction::SetDynamicTableCapacity(cap) => self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?,
                QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => {
                    let name = if is_static { static_entry(name_index) } else { self.dynamic.get_encoder_relative(name_index) }.ok_or(H3Error::QpackEncoderStreamError)?.0.to_vec();
                    let _ = self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
                    let _ = self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::Duplicate(rel_idx) => {
                    let (n, v) = self.dynamic.get_encoder_relative(rel_idx).ok_or(H3Error::QpackEncoderStreamError)?;
                    let (name, value) = (n.to_vec(), v.to_vec());
                    let _ = self.dynamic.insert(&name, &value)?;
                }
            }
            pos += consumed;
        }
        Ok(pos)
    }

    /// Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning the decoded `Required Insert Count`.
    #[inline]
    pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        scratch.clear();
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        let (ric, base, mut pos) = if block[0] == 0 && block[1] == 0 {
            (0u64, 0u64, 2usize)
        } else {
            let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            if ric > self.dynamic.insert_count() {
                if self.blocked_streams < self.max_blocked_streams {
                    self.blocked_streams += 1;
                }
                return Err(H3Error::QpackBlockedStreamLimit);
            }
            let rest = &block[n1..];
            let &sign_byte = rest.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let base = if (sign_byte & 0x80) == 0 { ric.checked_add(delta_base) } else { delta_base.checked_add(1).and_then(|d| ric.checked_sub(d)) }.ok_or(H3Error::QpackDecompressionFailed)?;
            (ric, base, n1 + n2)
        };

        let mut section_size = 0usize;
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6)? };
                pos += n;
                let (name, value) = if (b & 0x40) != 0 { static_entry(idx) } else { self.dynamic.get_relative(base, idx) }.ok_or(H3Error::QpackDecompressionFailed)?;
                Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                scratch.push(name, value);
            } else if (b & 0x40) != 0 {
                let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4)? };
                pos += n1;
                let name = if (b & 0x10) != 0 { static_entry(idx) } else { self.dynamic.get_relative(base, idx) }.ok_or(H3Error::QpackDecompressionFailed)?.0;
                pos += Self::decode_named_literal(name, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            } else if (b & 0x20) != 0 {
                let (name_span, n1) = scratch.decode_string_into(&block[pos..], 3, 0x08, max_field_section_size.saturating_sub(section_size))?;
                pos += n1;
                let (value_span, n2) = scratch.decode_string_into(&block[pos..], 7, 0x80, max_field_section_size.saturating_sub(section_size))?;
                pos += n2;
                Self::account_size(&mut section_size, name_span.len as usize, value_span.len as usize, max_field_section_size)?;
                scratch.push_span_header(SpanHeader { name: name_span, value: value_span });
            } else if (b & 0x10) != 0 {
                let (post_idx, n) = decode_prefixed_int(&block[pos..], 4)?;
                pos += n;
                let (name, value) = self.dynamic.get_post_base(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                scratch.push(name, value);
            } else {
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
        bail_if!(scratch.buf_len().saturating_add(name.len()) > max_size, H3Error::FieldSectionTooLarge);
        let name_span = scratch.append_bytes(name);
        let (value_span, n) = scratch.decode_string_into(rest, 7, 0x80, max_size.saturating_sub(*section_size))?;
        Self::account_size(section_size, name_span.len as usize, value_span.len as usize, max_size)?;
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span });
        Ok(n)
    }

    #[inline]
    fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> {
        *section_size = section_size.saturating_add(name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD));
        bail_if!(*section_size > max_size, H3Error::FieldSectionTooLarge);
        Ok(())
    }
}

/// RFC 9204 QPACK encoder supporting static table, dynamic table, and automatic Huffman compression.
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    use_huffman: bool,
}

impl QpackEncoder {
    /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), use_huffman }
    }
    pub_getters! {
        "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
    }

    /// Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`.
    #[inline]
    pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, mut encoder_stream_out: Option<&mut Vec<u8>>) {
        let can_insert = encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
        if !can_insert && self.dynamic.insert_count() == 0 {
            field_section_out.extend_from_slice(&[0x00, 0x00]);
            for &(name, value) in headers {
                match static_lookup(name, value) {
                    Some((s_idx, true)) => encode_prefixed_int(s_idx as u64, 6, 0xc0, field_section_out),
                    Some((s_idx, false)) => {
                        encode_prefixed_int(s_idx as u64, 4, 0x50, field_section_out);
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                    }
                    None => {
                        encode_string_prefixed(name, 3, 0x08, 0x20, self.use_huffman, field_section_out);
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                    }
                }
            }
            return;
        }

        const TAG_SHIFT: u32 = 60;
        const VAL_MASK: u64 = (1u64 << 60) - 1;
        let (mut stack_plan, mut heap_plan) = ([0u64; 16], Vec::new());
        let plans: &mut [u64] = if headers.len() <= stack_plan.len() {
            &mut stack_plan[..headers.len()]
        } else {
            heap_plan.resize(headers.len(), 0);
            &mut heap_plan
        };

        let mut ric = 0u64;
        for (slot, &(name, value)) in plans.iter_mut().zip(headers.iter()) {
            let static_hit = static_lookup(name, value);
            if let Some((s_idx, true)) = static_hit {
                *slot = (1 << TAG_SHIFT) | (s_idx as u64);
                continue;
            }
            if let Some((abs, exact)) = self.dynamic.find(name, value) {
                if exact {
                    (ric, *slot) = (ric.max(abs + 1), (2 << TAG_SHIFT) | abs);
                    continue;
                }
                if !can_insert {
                    if let Some((s_idx, _)) = static_hit {
                        *slot = (3 << TAG_SHIFT) | (s_idx as u64);
                    } else {
                        (ric, *slot) = (ric.max(abs + 1), (4 << TAG_SHIFT) | abs);
                    }
                    continue;
                }
            }
            if can_insert && name.len() + value.len() + QPACK_ENTRY_OVERHEAD <= self.dynamic.capacity() {
                if let Ok(abs) = self.dynamic.insert(name, value) {
                    if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                        if let Some((s_idx, _)) = static_hit {
                            encode_prefixed_int(s_idx as u64, 6, 0xc0, enc_out);
                        } else {
                            encode_string_prefixed(name, 5, 0x20, 0x40, self.use_huffman, enc_out);
                        }
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                    }
                    (ric, *slot) = (ric.max(abs + 1), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
            if let Some((s_idx, _)) = static_hit {
                *slot = (3 << TAG_SHIFT) | (s_idx as u64);
            }
        }

        let base = ric;
        encode_prefixed_int(encode_required_insert_count(ric, self.dynamic.max_capacity()), 8, 0x00, field_section_out);
        encode_prefixed_int(0, 7, 0x00, field_section_out);
        for (&plan, &(name, value)) in plans.iter().zip(headers.iter()) {
            let val = plan & VAL_MASK;
            match plan >> TAG_SHIFT {
                1 => encode_prefixed_int(val, 6, 0xc0, field_section_out),
                2 => encode_prefixed_int(base - val - 1, 6, 0x80, field_section_out),
                tag => {
                    match tag {
                        3 => encode_prefixed_int(val, 4, 0x50, field_section_out),
                        4 => encode_prefixed_int(base - val - 1, 4, 0x40, field_section_out),
                        _ => encode_string_prefixed(name, 3, 0x08, 0x20, self.use_huffman, field_section_out),
                    }
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
            }
        }
    }
}
