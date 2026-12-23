//! RFC 9204 QPACK header compression codec (99-entry static table, flat-arena dynamic table,
//! encoder/decoder stream instructions, and zero-per-header-alloc [`QpackScratch`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H3Error;
use crate::huffman::{huffman_decode, huffman_decode_into_slice, huffman_encode, huffman_encode_into_slice, huffman_encoded_len};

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

const STATIC_BLOB_LEN: usize = {
    let (mut total, mut i) = (0usize, 0usize);
    while i < QPACK_STATIC_TABLE.len() {
        total += QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len();
        i += 1;
    }
    total
};

struct PackedStaticTable {
    blob: [u8; STATIC_BLOB_LEN],
    meta: [(u16, u8, u8); 99],
}

const PACKED_STATIC: PackedStaticTable = {
    let (mut blob, mut meta, mut off, mut i) = ([0u8; STATIC_BLOB_LEN], [(0u16, 0u8, 0u8); 99], 0usize, 0usize);
    while i < QPACK_STATIC_TABLE.len() {
        let (n, v) = QPACK_STATIC_TABLE[i];
        let start = off;
        let mut j = 0;
        while j < n.len() {
            blob[off] = n[j];
            off += 1;
            j += 1;
        }
        j = 0;
        while j < v.len() {
            blob[off] = v[j];
            off += 1;
            j += 1;
        }
        meta[i] = (start as u16, n.len() as u8, v.len() as u8);
        i += 1;
    }
    PackedStaticTable { blob, meta }
};

/// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
#[inline(always)]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    if idx < QPACK_STATIC_TABLE.len() as u64 {
        Some(QPACK_STATIC_TABLE[idx as usize])
    } else {
        None
    }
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

#[cold]
#[inline(never)]
fn decode_prefixed_int_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), H3Error> {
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

/// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`).
#[inline(always)]
pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    let mask: u8 = if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 };
    let val = (first & mask) as u64;
    if val < mask as u64 {
        Ok((val, 1))
    } else {
        decode_prefixed_int_multi(buf, val)
    }
}

/// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
#[inline(always)]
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
    if use_huffman && !input.is_empty() {
        if input.len() <= 128 {
            let mut tmp = [0u8; 128];
            if let Some(hlen) = huffman_encode_into_slice(input, &mut tmp[..input.len() - 1]) {
                encode_prefixed_int(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, out);
                out.extend_from_slice(&tmp[..hlen]);
                return;
            }
        } else {
            let hlen = huffman_encoded_len(input);
            if hlen < input.len() {
                encode_prefixed_int(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, out);
                huffman_encode(input, out);
                return;
            }
        }
    }
    encode_prefixed_int(input.len() as u64, prefix_bits, first_byte_prefix, out);
    out.extend_from_slice(input);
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
    static_name_mask: u64,
    static_val_mask: u64,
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
        Self {
            inline_buf: [0u8; INLINE_BUF_CAP],
            inline_buf_len: 0,
            heap_buf: Vec::new(),
            inline_headers: [SpanHeader::default(); INLINE_HDR_CAP],
            inline_hdr_len: 0,
            heap_headers: Vec::new(),
            static_name_mask: 0,
            static_val_mask: 0,
        }
    }

    /// Clears stored bytes and spans while retaining any heap allocations.
    #[inline]
    pub fn clear(&mut self) {
        (self.inline_buf_len, self.inline_hdr_len, self.static_name_mask, self.static_val_mask) = (0, 0, 0, 0);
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
        "Internal static-table provenance bitmasks `(name_mask, val_mask)`." => pub(crate) fn static_masks(&self) -> (u64, u64) { (self.static_name_mask, self.static_val_mask) };
    }

    /// Returns `(name, value)` byte slices for header index `index`.
    #[inline]
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let h = self.headers().get(index)?;
        let buf = self.buffer();
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value)` byte slices.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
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
                self.inline_buf[start..start + len].copy_from_slice(bytes);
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
    fn push_span_header(&mut self, hdr: SpanHeader, static_name: bool, static_val: bool) {
        let idx = if self.heap_headers.is_empty() {
            let i = self.inline_hdr_len;
            if i < INLINE_HDR_CAP {
                self.inline_headers[i] = hdr;
                self.inline_hdr_len = i + 1;
            } else {
                self.spill_headers();
                self.heap_headers.push(hdr);
            }
            i
        } else {
            let i = self.heap_headers.len();
            self.heap_headers.push(hdr);
            i
        };
        if idx < 64 {
            let bit = 1u64 << idx;
            if static_name {
                self.static_name_mask |= bit;
            }
            if static_val {
                self.static_val_mask |= bit;
            }
        }
    }

    #[inline(always)]
    fn decode_string_into(&mut self, buf: &[u8], prefix_bits: u8, h_bit_mask: u8, max_add: usize) -> Result<(Span, usize), H3Error> {
        let &first = buf.first().ok_or(H3Error::QpackDecompressionFailed)?;
        let (huffman, mask) = ((first & h_bit_mask) != 0, if prefix_bits == 8 { 0xffu8 } else { (1u8 << prefix_bits) - 1 });
        let low = first & mask;
        let (len, int_len) = if low < mask {
            (low as usize, 1)
        } else {
            let (len_u64, n) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e })?;
            (usize::try_from(len_u64).map_err(|_| H3Error::FieldSectionTooLarge)?, n)
        };
        let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
        bail_if!(buf.len() < end, H3Error::QpackDecompressionFailed);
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

    #[inline(always)]
    fn push_packed_static(&mut self, idx: usize) -> (usize, usize) {
        let (off, nlen, vlen) = PACKED_STATIC.meta[idx];
        let (nl, vl) = (nlen as usize, vlen as usize);
        let total = nl + vl;
        let pair = &PACKED_STATIC.blob[off as usize..off as usize + total];
        let is_regular = pair[0] != b':';
        let (ns, vs) = if self.heap_buf.is_empty() && self.inline_buf_len + total <= INLINE_BUF_CAP {
            let start = self.inline_buf_len;
            self.inline_buf[start..start + total].copy_from_slice(pair);
            self.inline_buf_len = start + total;
            (Span { off: start as u32, len: nl as u32 }, Span { off: (start + nl) as u32, len: vl as u32 })
        } else {
            if self.heap_buf.is_empty() {
                self.spill_buf(total);
            }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(pair);
            (Span { off: start as u32, len: nl as u32 }, Span { off: (start + nl) as u32, len: vl as u32 })
        };
        self.push_span_header(SpanHeader { name: ns, value: vs }, is_regular, true);
        (nl, vl)
    }

    #[inline(always)]
    fn push_internal(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool) {
        let (nlen, vlen) = (name.len(), value.len());
        let (name_span, value_span) = if self.heap_buf.is_empty() && self.inline_buf_len + nlen + vlen <= INLINE_BUF_CAP {
            let (ns, vs) = (self.inline_buf_len, self.inline_buf_len + nlen);
            self.inline_buf[ns..vs].copy_from_slice(name);
            self.inline_buf[vs..vs + vlen].copy_from_slice(value);
            self.inline_buf_len = vs + vlen;
            (Span { off: ns as u32, len: nlen as u32 }, Span { off: vs as u32, len: vlen as u32 })
        } else {
            (self.append_bytes(name), self.append_bytes(value))
        };
        self.push_span_header(SpanHeader { name: name_span, value: value_span }, static_name, static_val);
    }

    /// Appends a `(name, value)` pair to the scratch buffer.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.push_internal(name, value, false, false);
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

#[derive(Clone, Copy, Debug)]
struct DynamicEntry {
    off: u32,
    name_len: u32,
    val_len: u32,
}

impl DynamicEntry {
    #[inline(always)]
    const fn size(self) -> usize {
        (self.name_len as usize) + (self.val_len as usize) + QPACK_ENTRY_OVERHEAD
    }
}

/// Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table with absolute/relative/post-base indexing
/// and zero per-entry heap allocations.
#[derive(Clone, Debug)]
pub struct QpackDynamicTable {
    buf: Vec<u8>,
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
        Self { buf: Vec::new(), entries: VecDeque::new(), exact_index: Vec::new(), size: 0, capacity: max_capacity, max_capacity, insert_count: 0, dropped_count: 0 }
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
        "Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`)." => pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> {
            let rel = usize::try_from(abs_idx.checked_sub(self.dropped_count)?).ok()?;
            let e = self.entries.get(rel)?;
            let (start, mid) = (e.off as usize, e.off as usize + e.name_len as usize);
            Some((&self.buf[start..mid], &self.buf[mid..mid + e.val_len as usize]))
        };
        "Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`)." => pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(self.insert_count.checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section relative index (`abs = base - rel - 1`)." => pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(base.checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`)." => pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> { base.checked_add(post_idx).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a)) };
    }

    #[inline(always)]
    fn get_relative_checked(&self, base: u64, rel_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> {
        base.checked_sub(rel_idx.checked_add(1)?).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a))
    }

    /// Updates the active table capacity, evicting oldest entries as needed.
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
        self.capacity = new_capacity;
        self.evict_to(new_capacity);
        Ok(())
    }

    #[cold]
    fn compact(&mut self, dead: usize) {
        self.buf.copy_within(dead.., 0);
        self.buf.truncate(self.buf.len() - dead);
        for entry in &mut self.entries {
            entry.off -= dead as u32;
        }
    }

    #[inline]
    fn prepare_slot(&mut self, name_len: usize, val_len: usize) -> Result<usize, H3Error> {
        let entry_size = name_len.saturating_add(val_len).saturating_add(QPACK_ENTRY_OVERHEAD);
        bail_if!(entry_size > self.capacity, H3Error::QpackEncoderStreamError);
        self.evict_to(self.capacity - entry_size);
        if let Some(oldest) = self.entries.front() {
            let dead = oldest.off as usize;
            if dead >= self.capacity && dead > 0 {
                self.compact(dead);
            }
        }
        bail_if!(u32::try_from(self.buf.len()).is_err() || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err(), H3Error::QpackEncoderStreamError);
        Ok(entry_size)
    }

    #[inline]
    fn finish_insert(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize) -> u64 {
        self.entries.push_back(DynamicEntry { off, name_len: name_len as u32, val_len: val_len as u32 });
        let abs_idx = self.insert_count;
        (self.size, self.insert_count) = (self.size + entry_size, abs_idx + 1);
        if self.exact_index.is_empty() {
            self.exact_index.resize(DYN_INDEX_SLOTS, 0);
        }
        let (start, mid) = (off as usize, off as usize + name_len);
        let h = hash_pair(&self.buf[start..mid], &self.buf[mid..mid + val_len]);
        self.exact_index[h & (DYN_INDEX_SLOTS - 1)] = abs_idx + 1;
        abs_idx
    }

    /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let entry_size = self.prepare_slot(name.len(), value.len())?;
        let off = self.buf.len() as u32;
        self.buf.reserve(name.len() + value.len());
        self.buf.extend_from_slice(name);
        self.buf.extend_from_slice(value);
        Ok(self.finish_insert(off, name.len(), value.len(), entry_size))
    }

    fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
        let abs = self.insert_count.checked_sub(rel_idx.checked_add(1).ok_or(H3Error::QpackEncoderStreamError)?).ok_or(H3Error::QpackEncoderStreamError)?;
        let idx = usize::try_from(abs.checked_sub(self.dropped_count).ok_or(H3Error::QpackEncoderStreamError)?).map_err(|_| H3Error::QpackEncoderStreamError)?;
        let src = *self.entries.get(idx).ok_or(H3Error::QpackEncoderStreamError)?;
        let (name_len, val_len) = (src.name_len as usize, override_val.map_or(src.val_len as usize, <[u8]>::len));
        let entry_size = name_len.saturating_add(val_len).saturating_add(QPACK_ENTRY_OVERHEAD);
        bail_if!(entry_size > self.capacity, H3Error::QpackEncoderStreamError);
        // Copy source bytes before eviction in case src itself is evicted by this insert.
        let src_start = src.off as usize;
        let dst_off = self.buf.len();
        self.buf.reserve(name_len + val_len);
        self.buf.extend_from_within(src_start..src_start + name_len);
        match override_val {
            Some(v) => self.buf.extend_from_slice(v),
            None => self.buf.extend_from_within(src_start + name_len..src_start + name_len + val_len),
        }
        self.evict_to(self.capacity - entry_size);
        let new_off = if self.entries.is_empty() {
            self.buf.copy_within(dst_off.., 0);
            self.buf.truncate(name_len + val_len);
            0u32
        } else {
            let dead = self.entries.front().map_or(0, |e| e.off as usize);
            if dead >= self.capacity && dead > 0 {
                self.compact(dead);
                (dst_off - dead) as u32
            } else {
                dst_off as u32
            }
        };
        Ok(self.finish_insert(new_off, name_len, val_len, entry_size))
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some(old) = self.entries.pop_front() else { break };
            (self.size, self.dropped_count) = (self.size - old.size(), self.dropped_count + 1);
        }
        if self.entries.is_empty() {
            self.buf.clear();
        }
    }

    #[inline]
    fn would_evict(&self, entry_size: usize, min_abs: u64) -> bool {
        if self.size.saturating_add(entry_size) <= self.capacity {
            return false;
        }
        let target = self.capacity - entry_size;
        let (mut rem_size, mut next_drop) = (self.size, self.dropped_count);
        for e in &self.entries {
            if rem_size <= target {
                break;
            }
            if next_drop >= min_abs {
                return true;
            }
            rem_size -= e.size();
            next_drop += 1;
        }
        next_drop > min_abs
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
        let (nlen, vlen, buf, mut name_only) = (name.len() as u32, value.len() as u32, self.buf.as_slice(), None);
        for (rev_offset, e) in self.entries.iter().rev().enumerate() {
            if e.name_len != nlen {
                continue;
            }
            let (start, mid) = (e.off as usize, e.off as usize + name.len());
            if &buf[start..mid] == name {
                let abs_idx = self.insert_count - 1 - (rev_offset as u64);
                if e.val_len == vlen && &buf[mid..mid + value.len()] == value {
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
                Err(H3Error::FieldSectionTooLarge | H3Error::InvalidHuffman | H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackEncoderStreamError),
                Err(e) => return Err(e),
            };
            match inst {
                QpackEncoderInstruction::SetDynamicTableCapacity(cap) => self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?,
                QpackEncoderInstruction::InsertWithNameRef { is_static: true, name_index, value } => {
                    let name = static_entry(name_index).ok_or(H3Error::QpackEncoderStreamError)?.0;
                    let _ = self.dynamic.insert(name, &value)?;
                }
                QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index, value } => {
                    let _ = self.dynamic.insert_from_self(name_index, Some(&value))?;
                }
                QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
                    let _ = self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::Duplicate(rel_idx) => {
                    let _ = self.dynamic.insert_from_self(rel_idx, None)?;
                }
            }
            pos += consumed;
        }
        Ok(pos)
    }

    #[inline(always)]
    fn map_int_err(e: H3Error) -> H3Error {
        if e == H3Error::Incomplete {
            H3Error::QpackDecompressionFailed
        } else {
            e
        }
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
                let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? };
                pos += n;
                if (b & 0x40) != 0 {
                    bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                    let (nl, vl) = scratch.push_packed_static(idx as usize);
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                } else {
                    let (name, value) = self.dynamic.get_relative_checked(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                    Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                    scratch.push_internal(name, value, false, false);
                }
            } else if (b & 0x40) != 0 {
                let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? };
                pos += n1;
                let is_static = (b & 0x10) != 0;
                let name = if is_static { static_entry(idx) } else { self.dynamic.get_relative_checked(base, idx, ric) }.ok_or(H3Error::QpackDecompressionFailed)?.0;
                pos += Self::decode_named_literal(name, is_static && name[0] != b':', &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            } else if (b & 0x20) != 0 {
                let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                let (name_span, n1) = scratch.decode_string_into(&block[pos..], 3, 0x08, rem_budget)?;
                pos += n1;
                let val_budget = rem_budget.saturating_sub(name_span.len as usize);
                let (value_span, n2) = scratch.decode_string_into(&block[pos..], 7, 0x80, val_budget)?;
                pos += n2;
                section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, false, false);
            } else if (b & 0x10) != 0 {
                let (post_idx, n) = decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)?;
                pos += n;
                let (name, value) = self.dynamic.get_post_base(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Self::account_size(&mut section_size, name.len(), value.len(), max_field_section_size)?;
                scratch.push_internal(name, value, false, false);
            } else {
                let (post_idx, n1) = decode_prefixed_int(&block[pos..], 3).map_err(Self::map_int_err)?;
                pos += n1;
                let name = self.dynamic.get_post_base(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?.0;
                pos += Self::decode_named_literal(name, false, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            }
        }
        Ok(ric)
    }

    #[inline(always)]
    fn decode_named_literal(name: &[u8], is_static: bool, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let base_cost = section_size.saturating_add(name.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let name_span = scratch.append_bytes(name);
        let (value_span, n) = scratch.decode_string_into(rest, 7, 0x80, val_budget)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, is_static, false);
        Ok(n)
    }

    #[inline(always)]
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
            field_section_out.reserve(headers.len() * 16 + 2);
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

        let (mut ric, mut min_ref) = (0u64, u64::MAX);
        for (slot, &(name, value)) in plans.iter_mut().zip(headers.iter()) {
            let static_hit = static_lookup(name, value);
            if let Some((s_idx, true)) = static_hit {
                *slot = (1 << TAG_SHIFT) | (s_idx as u64);
                continue;
            }
            if let Some((abs, exact)) = self.dynamic.find(name, value) {
                if exact {
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
                if !can_insert {
                    if let Some((s_idx, _)) = static_hit {
                        *slot = (3 << TAG_SHIFT) | (s_idx as u64);
                    } else {
                        (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (4 << TAG_SHIFT) | abs);
                    }
                    continue;
                }
            }
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            if can_insert && entry_size <= self.dynamic.capacity() && (min_ref == u64::MAX || !self.dynamic.would_evict(entry_size, min_ref)) {
                if let Ok(abs) = self.dynamic.insert(name, value) {
                    if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                        if let Some((s_idx, _)) = static_hit {
                            encode_prefixed_int(s_idx as u64, 6, 0xc0, enc_out);
                        } else {
                            encode_string_prefixed(name, 5, 0x20, 0x40, self.use_huffman, enc_out);
                        }
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                    }
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
            if let Some((s_idx, _)) = static_hit {
                *slot = (3 << TAG_SHIFT) | (s_idx as u64);
            }
        }

        let base = ric;
        field_section_out.reserve(headers.len() * 2 + 4);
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
