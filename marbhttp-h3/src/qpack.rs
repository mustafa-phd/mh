//! RFC 9204 QPACK header compression codec (99-entry static table, flat-arena dynamic table,
//! encoder/decoder stream instructions, and zero-per-header-alloc [`QpackScratch`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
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

const STATIC_PAD: usize = 32;

struct PackedStaticTable {
    blob: [u8; STATIC_BLOB_LEN + STATIC_PAD],
    meta: [(u16, u8, u8); 99],
}

const PACKED_STATIC: PackedStaticTable = {
    let (mut blob, mut meta, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + STATIC_PAD], [(0u16, 0u8, 0u8); 99], 0usize, 0usize);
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
        let reg_flag = if n[0] != b':' { 0x80u8 } else { 0u8 };
        meta[i] = (start as u16, (n.len() as u8) | reg_flag, v.len() as u8);
        i += 1;
    }
    PackedStaticTable { blob, meta }
};

#[inline(always)]
fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
    if len <= 16 {
        dst[dst_off..dst_off + 16].copy_from_slice(&src[src_off..src_off + 16]);
    } else if len <= 32 {
        dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
    } else {
        dst[dst_off..dst_off + len].copy_from_slice(&src[src_off..src_off + len]);
    }
}

/// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
#[inline(always)]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    (idx < QPACK_STATIC_TABLE.len() as u64).then(|| QPACK_STATIC_TABLE[idx as usize])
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
#[inline(always)]
pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        PrefixedIntError::Incomplete => H3Error::Incomplete,
        PrefixedIntError::Overflow => H3Error::QpackIntegerOverflow,
    })
}

/// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
#[inline(always)]
pub fn encode_prefixed_int(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) {
    prefixed_int::encode(value, prefix_bits, first_byte_prefix, out);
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
    inline_buf: [u8; INLINE_BUF_CAP + STATIC_PAD],
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
    inline_headers: [SpanHeader; INLINE_HDR_CAP],
    inline_hdr_len: usize,
    heap_headers: Vec<SpanHeader>,
    static_name_mask: u64,
    static_val_mask: u64,
    never_indexed_mask: u64,
    never_indexed_extra: Vec<u64>,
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
            inline_buf: [0u8; INLINE_BUF_CAP + STATIC_PAD],
            inline_buf_len: 0,
            heap_buf: Vec::new(),
            inline_headers: [SpanHeader::default(); INLINE_HDR_CAP],
            inline_hdr_len: 0,
            heap_headers: Vec::new(),
            static_name_mask: 0,
            static_val_mask: 0,
            never_indexed_mask: 0,
            never_indexed_extra: Vec::new(),
        }
    }

    /// Clears stored bytes and spans while retaining any heap allocations.
    #[inline]
    pub fn clear(&mut self) {
        (self.inline_buf_len, self.inline_hdr_len, self.static_name_mask, self.static_val_mask, self.never_indexed_mask) = (0, 0, 0, 0, 0);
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

    pub_getters! {
        "Returns the contiguous backing byte buffer." => pub fn buffer(&self) -> &[u8] { if self.heap_buf.is_empty() { &self.inline_buf[..self.inline_buf_len] } else { &self.heap_buf } };
        "Returns the decoded [`SpanHeader`] slice." => pub fn headers(&self) -> &[SpanHeader] { if self.heap_headers.is_empty() { &self.inline_headers[..self.inline_hdr_len] } else { &self.heap_headers } };
        "Returns the number of decoded headers." => pub fn len(&self) -> usize { if self.heap_headers.is_empty() { self.inline_hdr_len } else { self.heap_headers.len() } };
        "Returns `true` if no headers are stored." => pub fn is_empty(&self) -> bool { self.len() == 0 };
        "Internal static-table provenance bitmasks `(name_mask, val_mask)`." => pub(crate) fn static_masks(&self) -> (u64, u64) { (self.static_name_mask, self.static_val_mask) };
        "Returns `true` if the decoded header at `index` had the QPACK never-indexed (`N`) bit set." => pub fn is_never_indexed(&self, index: usize) -> bool {
            if index < 64 { (self.never_indexed_mask & (1u64 << index)) != 0 } else { self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0) }
        };
        "Returns `(name, value)` byte slices for header index `index`." => pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
            let h = self.headers().get(index)?;
            let buf = self.buffer();
            Some((h.name.as_slice(buf), h.value.as_slice(buf)))
        };
        "Iterates over decoded `(name, value)` byte slices." => pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
            let buf = self.buffer();
            self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
        };
        "Iterates over decoded `(name, value, never_indexed)` tuples." => pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
            let buf = self.buffer();
            self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
        };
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

    #[cold]
    #[inline(never)]
    fn mark_never_indexed_extra(&mut self, idx: usize) {
        let word = (idx - 64) >> 6;
        let bit = (idx - 64) & 63;
        if self.never_indexed_extra.len() <= word {
            self.never_indexed_extra.resize(word + 1, 0);
        }
        self.never_indexed_extra[word] |= 1u64 << bit;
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
    fn append_packed_static_name(&mut self, idx: usize) -> (Span, bool) {
        let (off, nlen_flag, _) = PACKED_STATIC.meta[idx];
        let (is_regular, nl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize);
        let span = if self.heap_buf.is_empty() && self.inline_buf_len + nl <= INLINE_BUF_CAP {
            let start = self.inline_buf_len;
            copy_short_padded(&mut self.inline_buf, start, &PACKED_STATIC.blob, off as usize, nl);
            self.inline_buf_len = start + nl;
            Span { off: start as u32, len: nl as u32 }
        } else {
            if self.heap_buf.is_empty() {
                self.spill_buf(nl);
            }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(&PACKED_STATIC.blob[off as usize..off as usize + nl]);
            Span { off: start as u32, len: nl as u32 }
        };
        (span, is_regular)
    }

    #[inline(always)]
    fn push_span_header(&mut self, hdr: SpanHeader, static_name: bool, static_val: bool, never_indexed: bool) {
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
            if never_indexed {
                self.never_indexed_mask |= bit;
            }
        } else if never_indexed {
            self.mark_never_indexed_extra(idx);
        }
    }

    #[cold]
    #[inline(never)]
    fn decode_huffman_heap(&mut self, raw: &[u8], max_add: usize, max_possible: usize) -> Result<Span, H3Error> {
        if self.heap_buf.is_empty() {
            self.spill_buf(max_possible);
        }
        let start = self.heap_buf.len();
        huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
        Ok(Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 })
    }

    #[inline(always)]
    fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), H3Error> {
        let &first = buf.first().ok_or(H3Error::QpackDecompressionFailed)?;
        let huffman = (first & H_BIT_MASK) != 0;
        let mask: u8 = if PREFIX_BITS == 8 { 0xff } else { (1u8 << PREFIX_BITS) - 1 };
        let low = first & mask;
        let (len, int_len) = if low < mask {
            (low as usize, 1)
        } else {
            let (len_u64, n) = decode_prefixed_int(buf, PREFIX_BITS).map_err(|e| if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e })?;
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
        }
        Ok((self.decode_huffman_heap(raw, max_add, max_possible)?, end))
    }

    #[cold]
    #[inline(never)]
    fn push_packed_static_slow(&mut self, off: usize, nl: usize, vl: usize, is_regular: bool) {
        let total = nl + vl;
        if self.heap_buf.is_empty() {
            self.spill_buf(total);
        }
        let start = self.heap_buf.len();
        self.heap_buf.extend_from_slice(&PACKED_STATIC.blob[off..off + total]);
        let hdr = SpanHeader { name: Span { off: start as u32, len: nl as u32 }, value: Span { off: (start + nl) as u32, len: vl as u32 } };
        self.push_span_header(hdr, is_regular, true, false);
    }

    #[inline(always)]
    fn push_packed_static(&mut self, idx: usize) -> (usize, usize) {
        let (off, nlen_flag, vlen) = PACKED_STATIC.meta[idx];
        let (is_regular, nl, vl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize, vlen as usize);
        let total = nl + vl;
        let i = self.inline_hdr_len;
        if self.heap_buf.is_empty() && self.inline_buf_len + total <= INLINE_BUF_CAP && self.heap_headers.is_empty() && i < INLINE_HDR_CAP {
            let start = self.inline_buf_len;
            copy_short_padded(&mut self.inline_buf, start, &PACKED_STATIC.blob, off as usize, total);
            self.inline_buf_len = start + total;
            self.inline_headers[i] = SpanHeader { name: Span { off: start as u32, len: nl as u32 }, value: Span { off: (start + nl) as u32, len: vl as u32 } };
            self.inline_hdr_len = i + 1;
            let bit = 1u64 << i;
            self.static_val_mask |= bit;
            self.static_name_mask |= (is_regular as u64) << i;
        } else {
            self.push_packed_static_slow(off as usize, nl, vl, is_regular);
        }
        (nl, vl)
    }

    #[inline(always)]
    fn push_packed_pair(&mut self, pair: &[u8], nl: usize, vl: usize) {
        let i = self.inline_hdr_len;
        let len = pair.len();
        if self.heap_buf.is_empty() && self.inline_buf_len + len <= INLINE_BUF_CAP && self.heap_headers.is_empty() && i < INLINE_HDR_CAP {
            let start = self.inline_buf_len;
            self.inline_buf[start..start + len].copy_from_slice(pair);
            self.inline_buf_len = start + len;
            self.inline_headers[i] = SpanHeader { name: Span { off: start as u32, len: nl as u32 }, value: Span { off: (start + nl) as u32, len: vl as u32 } };
            self.inline_hdr_len = i + 1;
            return;
        }
        let start = self.append_bytes(pair).off;
        self.push_span_header(SpanHeader { name: Span { off: start, len: nl as u32 }, value: Span { off: start + nl as u32, len: vl as u32 } }, false, false, false);
    }

    #[inline(always)]
    fn push_internal(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
        let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
        self.push_span_header(SpanHeader { name: ns, value: vs }, static_name, static_val, never_indexed);
    }

    /// Appends a `(name, value)` pair to the scratch buffer.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.push_internal(name, value, false, false, false);
    }
}

#[inline(always)]
fn hash_name(name: &[u8]) -> usize {
    (fast_hash_slice(name) >> 57) as usize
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

const DYN_INDEX_BUCKETS: usize = 128;

#[derive(Clone, Copy, Debug)]
struct DynamicEntry {
    off: u32,
    name_len: u32,
    val_len: u32,
    ref_count: u32,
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
    exact_index: Vec<[u64; 2]>,
    name_index: Vec<[u64; 2]>,
    size: usize,
    capacity: usize,
    max_capacity: usize,
    insert_count: u64,
    dropped_count: u64,
}

impl QpackDynamicTable {
    /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`).
    pub fn new(max_capacity: usize) -> Self {
        Self { buf: Vec::new(), entries: VecDeque::new(), exact_index: Vec::new(), name_index: Vec::new(), size: 0, capacity: max_capacity, max_capacity, insert_count: 0, dropped_count: 0 }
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
        "Internal packed absolute lookup." => fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> { let e = self.entries.get(usize::try_from(abs_idx.checked_sub(self.dropped_count)?).ok()?)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((&self.buf[s..s + nl + vl], nl, vl)) };
        "Internal packed relative lookup." => fn get_relative_packed(&self, base: u64, rel_idx: u64, ric: u64) -> Option<(&[u8], usize, usize)> { base.checked_sub(rel_idx.checked_add(1)?).filter(|&a| a < ric).and_then(|a| self.get_absolute_packed(a)) };
        "Internal packed post-base lookup." => fn get_post_base_packed(&self, base: u64, post_idx: u64, ric: u64) -> Option<(&[u8], usize, usize)> { base.checked_add(post_idx).filter(|&a| a < ric).and_then(|a| self.get_absolute_packed(a)) };
        "Internal exact entry matcher." => fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool { self.get_absolute(abs_idx).is_some_and(|(n, v)| n == name && v == value) };
    }
    pub_getters! {
        "Internal mutable entry lookup." => fn entry_mut(&mut self, abs_idx: u64) -> Option<&mut DynamicEntry> { self.entries.get_mut(usize::try_from(abs_idx.checked_sub(self.dropped_count)?).ok()?) };
        "Internal reference increment." => fn add_ref(&mut self, abs_idx: u64) { if let Some(e) = self.entry_mut(abs_idx) { e.ref_count = e.ref_count.saturating_add(1); } };
        "Internal reference decrement." => fn release_ref(&mut self, abs_idx: u64) { if let Some(e) = self.entry_mut(abs_idx) { e.ref_count = e.ref_count.saturating_sub(1); } };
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
        self.entries.push_back(DynamicEntry { off, name_len: name_len as u32, val_len: val_len as u32, ref_count: 0 });
        let abs_idx = self.insert_count;
        (self.size, self.insert_count) = (self.size + entry_size, abs_idx + 1);
        if self.exact_index.is_empty() {
            self.exact_index.resize(DYN_INDEX_BUCKETS, [0, 0]);
            self.name_index.resize(DYN_INDEX_BUCKETS, [0, 0]);
        }
        let (start, mid) = (off as usize, off as usize + name_len);
        let (name, val) = (&self.buf[start..mid], &self.buf[mid..mid + val_len]);
        let eb = hash_pair(name, val) & (DYN_INDEX_BUCKETS - 1);
        self.exact_index[eb] = [abs_idx + 1, self.exact_index[eb][0]];
        let nb = hash_name(name) & (DYN_INDEX_BUCKETS - 1);
        self.name_index[nb] = [abs_idx + 1, self.name_index[nb][0]];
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
        bail_if!(entry_size > self.capacity || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err(), H3Error::QpackEncoderStreamError);
        // Copy source bytes before evicting entries so self-eviction never invalidates or panics.
        let src_start = src.off as usize;
        let dst_off = self.buf.len();
        self.buf.reserve(name_len + val_len);
        self.buf.extend_from_within(src_start..src_start + name_len);
        match override_val {
            Some(v) => self.buf.extend_from_slice(v),
            None => self.buf.extend_from_within(src_start + name_len..src_start + name_len + val_len),
        }
        self.evict_entries_to(self.capacity - entry_size);
        let new_off = if self.entries.is_empty() {
            self.buf.copy_within(dst_off.., 0);
            self.buf.truncate(name_len + val_len);
            0usize
        } else {
            let dead = self.entries.front().map_or(0, |e| e.off as usize);
            if dead >= self.capacity && dead > 0 {
                self.compact(dead);
                dst_off - dead
            } else {
                dst_off
            }
        };
        let off = u32::try_from(new_off).map_err(|_| H3Error::QpackEncoderStreamError)?;
        Ok(self.finish_insert(off, name_len, val_len, entry_size))
    }

    fn evict_entries_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some(old) = self.entries.pop_front() else { break };
            (self.size, self.dropped_count) = (self.size - old.size(), self.dropped_count + 1);
        }
    }

    fn evict_to(&mut self, limit: usize) {
        self.evict_entries_to(limit);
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
            if e.ref_count > 0 || next_drop >= min_abs {
                return true;
            }
            rem_size -= e.size();
            next_drop += 1;
        }
        next_drop > min_abs
    }

    /// O(1) 2-way hash lookup for an exact `(name, value)` dynamic entry.
    #[inline(always)]
    fn find_exact_fast(&self, name: &[u8], value: &[u8]) -> Option<u64> {
        if self.exact_index.is_empty() {
            return None;
        }
        let slots = self.exact_index[hash_pair(name, value) & (DYN_INDEX_BUCKETS - 1)];
        for w in slots {
            if w != 0 && self.matches_exact(w - 1, name, value) {
                return Some(w - 1);
            }
        }
        None
    }

    /// Searches resident dynamic entries from newest to oldest for `(name, value)`, returning `(abs_idx, exact_value_match)`.
    #[inline]
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        if self.entries.is_empty() {
            return None;
        }
        let mut exact_full = false;
        let mut name_only: Option<u64> = None;
        let mut name_full = false;
        if !self.exact_index.is_empty() {
            let eslots = self.exact_index[hash_pair(name, value) & (DYN_INDEX_BUCKETS - 1)];
            let mut live = 0u8;
            for w in eslots {
                if w != 0 && (w - 1) >= self.dropped_count {
                    live += 1;
                    if self.matches_exact(w - 1, name, value) {
                        return Some((w - 1, true));
                    }
                }
            }
            exact_full = live == 2;
            let nslots = self.name_index[hash_name(name) & (DYN_INDEX_BUCKETS - 1)];
            let mut nlive = 0u8;
            for w in nslots {
                if w != 0 && (w - 1) >= self.dropped_count {
                    nlive += 1;
                    if let Some((n, v)) = self.get_absolute(w - 1) {
                        if n == name {
                            if v == value {
                                return Some((w - 1, true));
                            }
                            name_only.get_or_insert(w - 1);
                        }
                    }
                }
            }
            name_full = nlive == 2;
        }
        if !exact_full && (!name_full || name_only.is_some()) {
            return name_only.map(|i| (i, false));
        }
        self.find_linear(name, value, name_only)
    }

    #[cold]
    #[inline(never)]
    fn find_linear(&self, name: &[u8], value: &[u8], mut name_only: Option<u64>) -> Option<(u64, bool)> {
        let (nlen, vlen, buf) = (name.len() as u32, value.len() as u32, self.buf.as_slice());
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

#[inline(always)]
fn decode_required_insert_count(encoded_ric: u64, max_table_capacity: usize, total_inserts: u64) -> Result<u64, H3Error> {
    if encoded_ric == 0 {
        return Ok(0);
    }
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    let full_range = max_entries.checked_mul(2).filter(|&fr| fr > 0 && encoded_ric <= fr).ok_or(H3Error::QpackDecompressionFailed)?;
    let max_value = total_inserts.saturating_add(max_entries);
    let max_wrapped = if max_value < full_range {
        0
    } else if full_range.is_power_of_two() {
        max_value & !(full_range - 1)
    } else {
        (max_value / full_range) * full_range
    };
    let mut ric = max_wrapped.saturating_add(encoded_ric).saturating_sub(1);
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

#[inline(always)]
fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 {
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    if ric == 0 || max_entries == 0 {
        return 0;
    }
    let full_range = 2 * max_entries;
    let rem = if ric < full_range {
        ric
    } else if full_range.is_power_of_two() {
        ric & (full_range - 1)
    } else {
        ric % full_range
    };
    rem + 1
}

doc_enum! {
    /// Per-header QPACK indexing policy (RFC 9204 §4.5).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum IndexingMode {
        "Allow static or dynamic table indexing (default)." => #[default] Indexed;
        "Do not insert into the dynamic table; allow intermediaries to index (`N = 0`)." => WithoutIndexing;
        "Do not insert into the dynamic table and set the QPACK `N = 1` bit forbidding indexing." => NeverIndexed;
    }
}

doc_enum! {
    /// Result of stream-aware QPACK decoding when RFC 9204 blocked-stream buffering is enabled.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum QpackDecodeStatus {
        "Field section was decoded immediately with the given `Required Insert Count`." => Decoded(u64);
        "Field section requires dynamic table entries not yet received and was buffered." => Blocked { "`Required Insert Count` needed before this stream can unblock." => required_insert_count: u64 };
    }
}

#[derive(Clone, Debug)]
struct BlockedSection {
    stream_id: u64,
    required_insert_count: u64,
    block: Vec<u8>,
    max_field_section_size: usize,
}

const MAX_BLOCKED_SECTIONS_PER_STREAM: usize = 2;
const DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM: usize = 65_536;
const MAX_DEFAULT_BLOCKED_BYTES: usize = 4 * 1024 * 1024;

/// RFC 9204 QPACK decoder with dynamic table, blocked-stream buffering, and bomb guards.
#[derive(Clone, Debug)]
pub struct QpackDecoder {
    dynamic: QpackDynamicTable,
    max_blocked_streams: u64,
    max_blocked_bytes: usize,
    blocked_bytes: usize,
    blocked: Vec<BlockedSection>,
}

impl QpackDecoder {
    /// Creates a new [`QpackDecoder`] with `max_table_capacity` and `max_blocked_streams`.
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES);
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), max_blocked_streams, max_blocked_bytes, blocked_bytes: 0, blocked: Vec::new() }
    }
    /// Overrides the maximum total buffered bytes permitted across all QPACK-blocked streams.
    #[inline]
    pub const fn with_max_blocked_bytes(mut self, max_blocked_bytes: usize) -> Self {
        self.max_blocked_bytes = max_blocked_bytes;
        self
    }
    pub_getters! {
        "Returns a reference to the underlying [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the configured `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams };
        "Returns the total number of bytes currently buffered across blocked streams." => pub const fn blocked_bytes(&self) -> usize { self.blocked_bytes };
        "Returns the configured total byte cap across blocked streams." => pub const fn max_blocked_bytes(&self) -> usize { self.max_blocked_bytes };
    }
    pub_getters! {
        "Returns the number of distinct streams currently buffered awaiting dynamic table inserts." => pub fn blocked_stream_count(&self) -> usize {
            self.blocked.iter().enumerate().filter(|(i, b)| !self.blocked[..*i].iter().any(|p| p.stream_id == b.stream_id)).count()
        };
        "Returns `true` if `stream_id` currently has a buffered blocked field section." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool {
            self.blocked.iter().any(|b| b.stream_id == stream_id)
        };
        "Returns `true` if at least one buffered blocked header block can now be decoded." => pub fn has_unblocked(&self) -> bool {
            self.blocked.iter().any(|b| b.required_insert_count <= self.dynamic.insert_count())
        };
    }
    pub_getters! {
        "Removes any buffered blocked header sections for `stream_id`, returning `true` if any existed." => pub fn cancel_stream(&mut self, stream_id: u64) -> bool {
            let before = self.blocked.len();
            let mut freed = 0usize;
            self.blocked.retain(|b| {
                if b.stream_id == stream_id {
                    freed += b.block.len();
                    false
                } else {
                    true
                }
            });
            self.blocked_bytes = self.blocked_bytes.saturating_sub(freed);
            self.blocked.len() != before
        };
        "Pops and decodes the next unblocked buffered header section into `scratch`, returning `(stream_id, required_insert_count)`." => pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> {
            let idx = self.blocked.iter().position(|b| b.required_insert_count <= self.dynamic.insert_count())?;
            let e = self.blocked.remove(idx);
            self.blocked_bytes = self.blocked_bytes.saturating_sub(e.block.len());
            Some(self.decode_field_section(&e.block, scratch, e.max_field_section_size).map(|ric| (e.stream_id, ric)))
        };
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
                    self.dynamic.insert(static_entry(name_index).ok_or(H3Error::QpackEncoderStreamError)?.0, &value)?;
                }
                QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index, value } => {
                    self.dynamic.insert_from_self(name_index, Some(&value))?;
                }
                QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
                    self.dynamic.insert(&name, &value)?;
                }
                QpackEncoderInstruction::Duplicate(rel_idx) => {
                    self.dynamic.insert_from_self(rel_idx, None)?;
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

    /// Decodes a QPACK-encoded field section for `stream_id`, buffering it if `Required Insert Count > insert_count`
    /// and within `max_blocked_streams`, per-stream, and total byte caps (returning [`H3Error::QpackBlockedStreamLimit`] if exceeded).
    #[inline]
    pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        if block[0] != 0 || block[1] != 0 {
            let (encoded_ric, _) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            if ric > self.dynamic.insert_count() {
                bail_if!(block.len() > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
                let per_stream = self.blocked.iter().filter(|b| b.stream_id == stream_id).count();
                let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
                bail_if!(
                    (per_stream == 0 && (self.blocked_stream_count() as u64) >= self.max_blocked_streams)
                        || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM
                        || self.blocked.len() >= max_entries
                        || self.blocked_bytes.saturating_add(block.len()) > self.max_blocked_bytes,
                    H3Error::QpackBlockedStreamLimit
                );
                self.blocked_bytes += block.len();
                self.blocked.push(BlockedSection { stream_id, required_insert_count: ric, block: block.to_vec(), max_field_section_size });
                return Ok(QpackDecodeStatus::Blocked { required_insert_count: ric });
            }
        }
        self.decode_field_section(block, scratch, max_field_section_size).map(QpackDecodeStatus::Decoded)
    }

    #[inline]
    fn decode_section_prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
        let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
        let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
        bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
        let rest = &block[n1..];
        let &sign_byte = rest.first().ok_or(H3Error::QpackDecompressionFailed)?;
        let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
        let base = if (sign_byte & 0x80) == 0 { ric.checked_add(delta_base) } else { delta_base.checked_add(1).and_then(|d| ric.checked_sub(d)) }.ok_or(H3Error::QpackDecompressionFailed)?;
        Ok((ric, base, n1 + n2))
    }

    #[cold]
    #[inline(never)]
    fn decode_post_base_or_dyn_literal(&self, cur: &[u8], base: u64, ric: u64, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let b = cur[0];
        if (b & 0x40) != 0 {
            let never_indexed = (b & 0x20) != 0;
            let (idx, n1) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            let (pair, nl, _) = self.dynamic.get_relative_packed(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            let n2 = Self::decode_named_literal(&pair[..nl], never_indexed, &cur[n1..], scratch, section_size, max_size)?;
            Ok(n1 + n2)
        } else if (b & 0x10) != 0 {
            let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            let (pair, nl, vl) = self.dynamic.get_post_base_packed(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            Self::account_size(section_size, nl, vl, max_size)?;
            scratch.push_packed_pair(pair, nl, vl);
            Ok(n)
        } else {
            let never_indexed = (b & 0x08) != 0;
            let (post_idx, n1) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?;
            let (pair, nl, _) = self.dynamic.get_post_base_packed(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            let n2 = Self::decode_named_literal(&pair[..nl], never_indexed, &cur[n1..], scratch, section_size, max_size)?;
            Ok(n1 + n2)
        }
    }

    /// Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning the decoded `Required Insert Count`.
    #[inline]
    pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        scratch.clear();
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        let (ric, base, mut pos) = if block[0] == 0 && block[1] == 0 { (0u64, 0u64, 2usize) } else { self.decode_section_prefix(block)? };

        let mut section_size = 0usize;
        while pos < block.len() {
            let b = block[pos];
            if (0xc0..0xff).contains(&b) {
                pos += 1;
                let (nl, vl) = scratch.push_packed_static((b & 0x3f) as usize);
                Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
            } else if (b & 0x80) != 0 {
                let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? };
                pos += n;
                if (b & 0x40) != 0 {
                    bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                    let (nl, vl) = scratch.push_packed_static(idx as usize);
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                } else {
                    let (pair, nl, vl) = self.dynamic.get_relative_packed(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                    scratch.push_packed_pair(pair, nl, vl);
                }
            } else if (b & 0x50) == 0x50 {
                let never_indexed = (b & 0x20) != 0;
                let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? };
                pos += n1;
                bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                pos += Self::decode_static_named_literal(idx as usize, never_indexed, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
            } else if (b & 0x60) == 0x20 {
                let never_indexed = (b & 0x10) != 0;
                let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                let (name_span, n1) = scratch.decode_string_into::<3, 0x08>(&block[pos..], rem_budget)?;
                pos += n1;
                let val_budget = rem_budget.saturating_sub(name_span.len as usize);
                let (value_span, n2) = scratch.decode_string_into::<7, 0x80>(&block[pos..], val_budget)?;
                pos += n2;
                section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, false, false, never_indexed);
            } else {
                pos += self.decode_post_base_or_dyn_literal(&block[pos..], base, ric, scratch, &mut section_size, max_field_section_size)?;
            }
        }
        Ok(ric)
    }

    #[inline(always)]
    fn decode_static_named_literal(idx: usize, never_indexed: bool, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let (_, nlen_flag, _) = PACKED_STATIC.meta[idx];
        let base_cost = section_size.saturating_add((nlen_flag & 0x7f) as usize).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let (name_span, is_regular) = scratch.append_packed_static_name(idx);
        let (value_span, n) = scratch.decode_string_into::<7, 0x80>(rest, val_budget)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, is_regular, false, never_indexed);
        Ok(n)
    }

    #[inline(always)]
    fn decode_named_literal(name: &[u8], never_indexed: bool, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let base_cost = section_size.saturating_add(name.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let name_span = scratch.append_bytes(name);
        let (value_span, n) = scratch.decode_string_into::<7, 0x80>(rest, val_budget)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, false, false, never_indexed);
        Ok(n)
    }

    #[inline(always)]
    fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> {
        *section_size = section_size.saturating_add(name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD));
        bail_if!(*section_size > max_size, H3Error::FieldSectionTooLarge);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct SectionRef {
    ric: u64,
    refs: Vec<u64>,
}

/// RFC 9204 QPACK encoder supporting static/dynamic tables, KRC/reference tracking,
/// decoder-stream feedback, per-header [`IndexingMode`], and automatic Huffman compression.
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    use_huffman: bool,
    known_received_count: u64,
    stream_refs: BTreeMap<u64, VecDeque<SectionRef>>,
}

impl QpackEncoder {
    /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), use_huffman, known_received_count: 0, stream_refs: BTreeMap::new() }
    }
    /// Configures the encoder's dynamic table maximum capacity (e.g. from peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY`),
    /// optionally emitting a `SetDynamicTableCapacity` instruction to `encoder_stream_out`.
    pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
        if self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity {
            return;
        }
        self.dynamic.max_capacity = max_capacity;
        let _ = self.dynamic.set_capacity(max_capacity);
        if let Some(out) = encoder_stream_out {
            encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(max_capacity as u64), self.use_huffman, out);
        }
    }

    pub_getters! {
        "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." => pub const fn known_received_count(&self) -> u64 { self.known_received_count };
    }
    pub_getters! {
        "Returns the total number of unacknowledged field sections currently tracked across all streams." => pub fn unacked_section_count(&self) -> usize { self.stream_refs.values().map(VecDeque::len).sum() };
        "Returns `true` if any unacknowledged field sections are currently tracked." => pub fn has_tracked_sections(&self) -> bool { !self.stream_refs.is_empty() };
    }

    /// Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream,
    /// updating Known Received Count and releasing dynamic-table entry references.
    pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        match inst {
            QpackDecoderInstruction::SectionAck(stream_id) => {
                let sec = self.stream_refs.get_mut(&stream_id).and_then(VecDeque::pop_front).ok_or(H3Error::QpackDecoderStreamError)?;
                if self.stream_refs.get(&stream_id).is_some_and(VecDeque::is_empty) {
                    self.stream_refs.remove(&stream_id);
                }
                sec.refs.into_iter().for_each(|abs| self.dynamic.release_ref(abs));
                self.known_received_count = self.known_received_count.max(sec.ric);
            }
            QpackDecoderInstruction::StreamCancellation(stream_id) => {
                if let Some(queue) = self.stream_refs.remove(&stream_id) {
                    queue.into_iter().flat_map(|s| s.refs).for_each(|abs| self.dynamic.release_ref(abs));
                }
            }
            QpackDecoderInstruction::InsertCountIncrement(inc) => {
                bail_if!(inc == 0, H3Error::QpackDecoderStreamError);
                let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?;
                bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError);
                self.known_received_count = next;
            }
        }
        Ok(())
    }

    /// Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed.
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        let mut pos = 0;
        while pos < buf.len() {
            match decode_decoder_instruction(&buf[pos..]) {
                Ok((inst, n)) => {
                    self.apply_decoder_instruction(inst)?;
                    pos += n;
                }
                Err(H3Error::Incomplete) => break,
                Err(H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackDecoderStreamError),
                Err(e) => return Err(e),
            }
        }
        Ok(pos)
    }

    pub_getters! {
        "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`." => pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(None, headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with dynamic-table reference tracking so referenced entries are not evicted until acknowledged." => pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(Some(stream_id), headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." => pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(None, headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." => pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(Some(stream_id), headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
    }

    #[inline]
    fn encode_inner<'a, I>(&mut self, stream_id: Option<u64>, headers: I, hdr_len: usize, field_section_out: &mut Vec<u8>, mut encoder_stream_out: Option<&mut Vec<u8>>)
    where
        I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone,
    {
        let can_insert = encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
        if !can_insert && self.dynamic.insert_count() == 0 {
            field_section_out.reserve(hdr_len * 16 + 2);
            field_section_out.extend_from_slice(&[0x00, 0x00]);
            for (name, value, mode) in headers {
                let never = mode == IndexingMode::NeverIndexed;
                match static_lookup(name, value) {
                    Some((s_idx, true)) if mode == IndexingMode::Indexed => encode_prefixed_int(s_idx as u64, 6, 0xc0, field_section_out),
                    Some((s_idx, _)) => {
                        encode_prefixed_int(s_idx as u64, 4, if never { 0x70 } else { 0x50 }, field_section_out);
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                    }
                    None => {
                        encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, self.use_huffman, field_section_out);
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                    }
                }
            }
            return;
        }

        const TAG_SHIFT: u32 = 60;
        const NEVER_BIT: u64 = 1u64 << 59;
        const VAL_MASK: u64 = (1u64 << 59) - 1;
        let (mut stack_plan, mut heap_plan) = ([0u64; 16], Vec::new());
        let plans: &mut [u64] = if hdr_len <= stack_plan.len() {
            &mut stack_plan[..hdr_len]
        } else {
            heap_plan.resize(hdr_len, 0);
            &mut heap_plan
        };

        let (mut ric, mut min_ref) = (0u64, u64::MAX);
        for (slot, (name, value, mode)) in plans.iter_mut().zip(headers.clone()) {
            if mode == IndexingMode::Indexed {
                if let Some(abs) = self.dynamic.find_exact_fast(name, value) {
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
            let static_hit = static_lookup(name, value);
            if mode != IndexingMode::Indexed {
                let nf = if mode == IndexingMode::NeverIndexed { NEVER_BIT } else { 0 };
                *slot = if let Some((s, _)) = static_hit {
                    (3 << TAG_SHIFT) | nf | (s as u64)
                } else if let Some((abs, _)) = self.dynamic.find(name, value) {
                    (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                    (4 << TAG_SHIFT) | nf | abs
                } else {
                    nf
                };
                continue;
            }
            if let Some((s, true)) = static_hit {
                *slot = (1 << TAG_SHIFT) | (s as u64);
                continue;
            }
            if let Some((abs, exact)) = self.dynamic.find(name, value) {
                if exact || !can_insert {
                    *slot = if exact {
                        (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                        (2 << TAG_SHIFT) | abs
                    } else if let Some((s, _)) = static_hit {
                        (3 << TAG_SHIFT) | (s as u64)
                    } else {
                        (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                        (4 << TAG_SHIFT) | abs
                    };
                    continue;
                }
            }
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            if can_insert && entry_size <= self.dynamic.capacity() && !self.dynamic.would_evict(entry_size, min_ref) {
                if let Ok(abs) = self.dynamic.insert(name, value) {
                    if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                        match static_hit {
                            Some((s, _)) => encode_prefixed_int(s as u64, 6, 0xc0, enc_out),
                            None => encode_string_prefixed(name, 5, 0x20, 0x40, self.use_huffman, enc_out),
                        }
                        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                    }
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
            if let Some((s, _)) = static_hit {
                *slot = (3 << TAG_SHIFT) | (s as u64);
            }
        }

        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            let refs: Vec<u64> = plans
                .iter()
                .filter(|&&p| matches!(p >> TAG_SHIFT, 2 | 4))
                .map(|&p| {
                    let abs = p & VAL_MASK;
                    self.dynamic.add_ref(abs);
                    abs
                })
                .collect();
            self.stream_refs.entry(sid).or_default().push_back(SectionRef { ric, refs });
        }

        field_section_out.reserve(hdr_len * 2 + 4);
        encode_prefixed_int(encode_required_insert_count(ric, self.dynamic.max_capacity()), 8, 0x00, field_section_out);
        encode_prefixed_int(0, 7, 0x00, field_section_out);
        for (&plan, (name, value, _)) in plans.iter().zip(headers) {
            let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
            match plan >> TAG_SHIFT {
                1 => encode_prefixed_int(val, 6, 0xc0, field_section_out),
                2 => encode_prefixed_int(ric - val - 1, 6, 0x80, field_section_out),
                tag => {
                    match tag {
                        3 => encode_prefixed_int(val, 4, if never { 0x70 } else { 0x50 }, field_section_out),
                        4 => encode_prefixed_int(ric - val - 1, 4, if never { 0x60 } else { 0x40 }, field_section_out),
                        _ => encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, self.use_huffman, field_section_out),
                    }
                    encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, field_section_out);
                }
            }
        }
    }
}
