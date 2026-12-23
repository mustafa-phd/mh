//! RFC 9204 QPACK header compression codec (99-entry static table, shared flat-arena dynamic table,
//! encoder/decoder stream instructions, KRC gating, bounded tracking, and [`QpackScratch`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::binary_http::{
    decode_string_prefixed as shared_decode_string, encode_string_prefixed as shared_encode_string, fast_hash_pair, fast_hash_slice as shared_hash_slice, DynamicArena, FieldBlock, StringCodecError, TwoWayIndex,
    DYNAMIC_ENTRY_OVERHEAD,
};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::Header as SpanHeader;

use crate::error::H3Error;

pub_consts! {
    "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
}

/// Reusable, zero-per-header-allocation inline-first scratch buffer for QPACK-decoded field sections.
pub type QpackScratch = FieldBlock;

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
        // QPACK static table contains zero forbidden connection-specific headers, so every non-pseudo name is safe.
        let reg_flag = if n[0] != b':' { 0x80u8 } else { 0u8 };
        meta[i] = (start as u16, (n.len() as u8) | reg_flag, v.len() as u8);
        i += 1;
    }
    PackedStaticTable { blob, meta }
};

/// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
#[inline(always)]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    (idx < QPACK_STATIC_TABLE.len() as u64).then(|| QPACK_STATIC_TABLE[idx as usize])
}

#[inline(always)]
const fn static_hash_slice(s: &[u8]) -> u64 {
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
        let hn = static_hash_slice(sn);
        let mut h_ex = ((hn ^ static_hash_slice(sv).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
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
    let hn = static_hash_slice(name);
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
    let mut h_ex = ((hn ^ static_hash_slice(value).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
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

#[inline(always)]
fn map_str_err_stream(e: StringCodecError) -> H3Error {
    match e {
        StringCodecError::Incomplete => H3Error::Incomplete,
        StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow,
        StringCodecError::TooLarge => H3Error::FieldSectionTooLarge,
        StringCodecError::InvalidHuffman => H3Error::InvalidHuffman,
    }
}

#[inline(always)]
fn map_str_err_section(e: StringCodecError) -> H3Error {
    match e {
        StringCodecError::Incomplete => H3Error::QpackDecompressionFailed,
        StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow,
        StringCodecError::TooLarge => H3Error::FieldSectionTooLarge,
        StringCodecError::InvalidHuffman => H3Error::InvalidHuffman,
    }
}

#[inline]
fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
    shared_decode_string(buf, prefix_bits, h_bit_mask, out, max_out_len).map_err(map_str_err_stream)
}

#[inline]
fn encode_string_prefixed(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
    let _ = shared_encode_string(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, out);
}

const DYN_INDEX_BUCKETS: usize = 128;

#[inline(always)]
fn hash_name(name: &[u8]) -> usize {
    (shared_hash_slice(name) >> 57) as usize
}

#[inline(always)]
fn hash_pair(name: &[u8], value: &[u8]) -> usize {
    (fast_hash_pair(name, value) >> 57) as usize
}

impl_default! {
    QpackDynamicTable => Self::new(DEFAULT_QPACK_TABLE_CAPACITY);
    QpackDecoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0);
    QpackEncoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true);
}

/// Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by shared [`DynamicArena`] and [`TwoWayIndex`].
#[derive(Clone, Debug)]
pub struct QpackDynamicTable {
    arena: DynamicArena<u32>,
    exact_index: TwoWayIndex,
    name_index: TwoWayIndex,
    max_capacity: usize,
}

impl QpackDynamicTable {
    /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`).
    pub fn new(max_capacity: usize) -> Self {
        Self { arena: DynamicArena::new(max_capacity), exact_index: TwoWayIndex::new(DYN_INDEX_BUCKETS), name_index: TwoWayIndex::new(DYN_INDEX_BUCKETS), max_capacity }
    }

    pub_getters! {
        "Returns the current byte size of entries in the dynamic table." => pub const fn size(&self) -> usize { self.arena.size() };
        "Returns the active table capacity in bytes." => pub const fn capacity(&self) -> usize { self.arena.capacity() };
        "Returns the configured maximum table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`)." => pub const fn max_capacity(&self) -> usize { self.max_capacity };
        "Returns the total number of entries ever inserted (`Insert Count`)." => pub const fn insert_count(&self) -> u64 { self.arena.insert_count() };
        "Returns the total number of evicted entries (`Dropped Count`)." => pub const fn dropped_count(&self) -> u64 { self.arena.dropped_count() };
        "Returns the number of currently resident entries." => pub const fn len(&self) -> usize { self.arena.len() };
        "Returns `true` if the dynamic table has no entries." => pub const fn is_empty(&self) -> bool { self.arena.is_empty() };
    }
    pub_getters! {
        "Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`)." => pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { self.arena.get_absolute(abs_idx) };
        "Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`)." => pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(self.insert_count().checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section relative index (`abs = base - rel - 1`)." => pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(base.checked_sub(rel_idx.checked_add(1)?)?) };
        "Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`)." => pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> { base.checked_add(post_idx).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a)) };
    }

    #[inline(always)]
    fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool {
        let Some(e) = self.arena.get_absolute_meta(abs_idx) else { return false };
        if (e.name_len as usize) != name.len() || (e.val_len as usize) != value.len() {
            return false;
        }
        let s = e.off as usize;
        let buf = self.arena.buffer();
        &buf[s..s + name.len()] == name && &buf[s + name.len()..s + name.len() + value.len()] == value
    }

    #[inline(always)]
    fn get_relative_packed(&self, base: u64, rel_idx: u64, ric: u64) -> Option<(&[u8], usize, usize)> {
        if rel_idx >= base {
            return None;
        }
        let abs = base - 1 - rel_idx;
        if abs >= ric {
            return None;
        }
        self.arena.get_absolute_packed(abs)
    }

    #[inline(always)]
    fn get_post_base_packed(&self, base: u64, post_idx: u64, ric: u64) -> Option<(&[u8], usize, usize)> {
        let abs = base.checked_add(post_idx)?;
        if abs >= ric {
            return None;
        }
        self.arena.get_absolute_packed(abs)
    }
    pub_getters! {
        "Internal reference increment." => fn add_ref(&mut self, abs_idx: u64) { if let Some(rc) = self.arena.meta_mut_absolute(abs_idx) { *rc = rc.saturating_add(1); } };
        "Internal reference decrement." => fn release_ref(&mut self, abs_idx: u64) { if let Some(rc) = self.arena.meta_mut_absolute(abs_idx) { *rc = rc.saturating_sub(1); } };
    }

    /// Updates the active table capacity, evicting oldest entries as needed.
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
        self.arena.set_capacity(new_capacity);
        Ok(())
    }

    #[inline]
    fn index_entry(&mut self, abs_idx: u64) {
        if let Some((name, val)) = self.arena.get_absolute(abs_idx) {
            let (eh, nh) = (hash_pair(name, val), hash_name(name));
            self.exact_index.insert(eh, abs_idx + 1);
            self.name_index.insert(nh, abs_idx + 1);
        }
    }

    /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let abs = self.arena.insert(name, value, 0, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_entry(abs);
        Ok(abs)
    }

    fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
        let abs = self.arena.insert_from_self(rel_idx, override_val, 0).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_entry(abs);
        Ok(abs)
    }

    #[inline]
    fn would_evict(&self, entry_size: usize, min_abs: u64) -> bool {
        if self.size().saturating_add(entry_size) <= self.capacity() {
            return false;
        }
        let target = self.capacity() - entry_size;
        let (mut rem_size, mut next_drop) = (self.size(), self.dropped_count());
        for e in self.arena.iter_oldest_to_newest() {
            if rem_size <= target {
                break;
            }
            if e.meta > 0 || next_drop >= min_abs {
                return true;
            }
            rem_size -= e.size();
            next_drop += 1;
        }
        next_drop > min_abs
    }

    #[inline(always)]
    fn find_exact_fast(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> {
        if self.exact_index.is_empty() {
            return None;
        }
        for w in self.exact_index.get(hash_pair(name, value)) {
            if w != 0 {
                let abs = w - 1;
                if abs < max_abs_exclusive && self.matches_exact(abs, name, value) {
                    return Some(abs);
                }
            }
        }
        None
    }

    /// Searches resident dynamic entries from newest to oldest for `(name, value)`, returning `(abs_idx, exact_value_match)`.
    #[inline]
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        self.find_bounded(name, value, u64::MAX)
    }

    #[inline]
    fn find_bounded(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<(u64, bool)> {
        if self.is_empty() || max_abs_exclusive <= self.dropped_count() {
            return None;
        }
        let dropped = self.dropped_count();
        let mut exact_full = false;
        let mut name_only: Option<u64> = None;
        let mut name_full = false;
        if !self.exact_index.is_empty() {
            let mut live = 0u8;
            for w in self.exact_index.get(hash_pair(name, value)) {
                if w != 0 && (w - 1) >= dropped {
                    let abs = w - 1;
                    live += 1;
                    if abs < max_abs_exclusive && self.matches_exact(abs, name, value) {
                        return Some((abs, true));
                    }
                }
            }
            exact_full = live == 2;
            let mut nlive = 0u8;
            for w in self.name_index.get(hash_name(name)) {
                if w != 0 && (w - 1) >= dropped {
                    let abs = w - 1;
                    nlive += 1;
                    if abs < max_abs_exclusive {
                        if let Some((n, v)) = self.get_absolute(abs) {
                            if n == name {
                                if v == value {
                                    return Some((abs, true));
                                }
                                name_only.get_or_insert(abs);
                            }
                        }
                    }
                }
            }
            name_full = nlive == 2;
        }
        if !exact_full && (!name_full || name_only.is_some()) && max_abs_exclusive >= self.insert_count() {
            return name_only.map(|i| (i, false));
        }
        self.find_linear(name, value, max_abs_exclusive, name_only)
    }

    #[cold]
    #[inline(never)]
    fn find_linear(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64, mut name_only: Option<u64>) -> Option<(u64, bool)> {
        let (nlen, vlen, buf, insert_count) = (name.len() as u32, value.len() as u32, self.arena.buffer(), self.insert_count());
        for rev_offset in 0..self.len() {
            let abs_idx = insert_count - 1 - (rev_offset as u64);
            if abs_idx >= max_abs_exclusive {
                continue;
            }
            let Some(e) = self.arena.get_newest_meta(rev_offset) else { break };
            if e.name_len != nlen {
                continue;
            }
            let (start, mid) = (e.off as usize, e.off as usize + name.len());
            if &buf[start..mid] == name {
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
pub(crate) fn drain_decoder_stream<F: FnMut(QpackDecoderInstruction) -> Result<(), H3Error>>(buf: &[u8], mut on_inst: F) -> Result<usize, H3Error> {
    let mut pos = 0;
    while pos < buf.len() {
        match decode_decoder_instruction(&buf[pos..]) {
            Ok((inst, n)) => {
                on_inst(inst)?;
                pos += n;
            }
            Err(H3Error::Incomplete) => break,
            Err(H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackDecoderStreamError),
            Err(e) => return Err(e),
        }
    }
    Ok(pos)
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
    blocked_stream_count: usize,
    blocked: Vec<BlockedSection>,
}

impl QpackDecoder {
    /// Creates a new [`QpackDecoder`] with `max_table_capacity` and `max_blocked_streams`.
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES);
        Self { dynamic: QpackDynamicTable::new(max_table_capacity), max_blocked_streams, max_blocked_bytes, blocked_bytes: 0, blocked_stream_count: 0, blocked: Vec::new() }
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
        "Returns the number of distinct streams currently buffered awaiting dynamic table inserts." => pub const fn blocked_stream_count(&self) -> usize { self.blocked_stream_count };
    }
    pub_getters! {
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
            if self.blocked.len() != before {
                self.blocked_stream_count = self.blocked_stream_count.saturating_sub(1);
                true
            } else {
                false
            }
        };
        "Pops and decodes the next unblocked buffered header section into `scratch`, returning `(stream_id, required_insert_count)`." => pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> {
            let idx = self.blocked.iter().position(|b| b.required_insert_count <= self.dynamic.insert_count())?;
            let e = self.blocked.remove(idx);
            self.blocked_bytes = self.blocked_bytes.saturating_sub(e.block.len());
            if !self.is_stream_blocked(e.stream_id) {
                self.blocked_stream_count = self.blocked_stream_count.saturating_sub(1);
            }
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
    /// or if `stream_id` already has a blocked section queued (preserving strict per-stream FIFO order),
    /// enforcing `max_blocked_streams`, per-stream, and total byte caps.
    #[inline]
    pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        let prev_ric = self.blocked.iter().rev().find(|b| b.stream_id == stream_id).map(|b| b.required_insert_count);
        let ric = if block[0] == 0 && block[1] == 0 {
            0
        } else {
            let (encoded_ric, _) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?
        };
        let eff_ric = ric.max(prev_ric.unwrap_or(0));
        if eff_ric > self.dynamic.insert_count() || prev_ric.is_some() {
            bail_if!(block.len() > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
            let per_stream = self.blocked.iter().filter(|b| b.stream_id == stream_id).count();
            let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
            bail_if!(
                (per_stream == 0 && (self.blocked_stream_count as u64) >= self.max_blocked_streams)
                    || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM
                    || self.blocked.len() >= max_entries
                    || self.blocked_bytes.saturating_add(block.len()) > self.max_blocked_bytes,
                H3Error::QpackBlockedStreamLimit
            );
            if per_stream == 0 {
                self.blocked_stream_count += 1;
            }
            self.blocked_bytes += block.len();
            self.blocked.push(BlockedSection { stream_id, required_insert_count: eff_ric, block: block.to_vec(), max_field_section_size });
            return Ok(QpackDecodeStatus::Blocked { required_insert_count: eff_ric });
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

    #[inline(always)]
    fn push_packed_static(idx: usize, scratch: &mut QpackScratch) -> (usize, usize) {
        let (off, nlen_flag, vlen) = PACKED_STATIC.meta[idx];
        let (is_regular, nl, vl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize, vlen as usize);
        let start = off as usize;
        scratch.push_packed_pair(&PACKED_STATIC.blob[start..start + nl + vl], nl, is_regular, true, false);
        (nl, vl)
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
            scratch.push_packed_pair(pair, nl, false, false, false);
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
            if (b & 0x80) != 0 {
                let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? };
                pos += n;
                if (b & 0x40) != 0 {
                    bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                    let (nl, vl) = Self::push_packed_static(idx as usize, scratch);
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                } else {
                    let (pair, nl, vl) = self.dynamic.get_relative_packed(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                    scratch.push_packed_pair(pair, nl, false, false, false);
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
                let (name_span, n1) = scratch.decode_string_into::<3, 0x08>(&block[pos..], rem_budget).map_err(map_str_err_section)?;
                pos += n1;
                let val_budget = rem_budget.saturating_sub(name_span.len as usize);
                let (value_span, n2) = scratch.decode_string_into::<7, 0x80>(&block[pos..], val_budget).map_err(map_str_err_section)?;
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
        let (off, nlen_flag, _) = PACKED_STATIC.meta[idx];
        let (is_regular, nl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize);
        let base_cost = section_size.saturating_add(nl).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let start = off as usize;
        let name_span = scratch.append_bytes(&PACKED_STATIC.blob[start..start + nl]);
        let (value_span, n) = scratch.decode_string_into::<7, 0x80>(rest, val_budget).map_err(map_str_err_section)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.push_span_header(SpanHeader { name: name_span, value: value_span }, is_regular, false, never_indexed);
        Ok(n)
    }

    #[inline(always)]
    fn decode_named_literal(name: &[u8], never_indexed: bool, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let base_cost = section_size.saturating_add(name.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let name_span = scratch.append_bytes(name);
        let (value_span, n) = scratch.decode_string_into::<7, 0x80>(rest, val_budget).map_err(map_str_err_section)?;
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

const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256;
const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4;

#[derive(Clone, Debug)]
struct SectionRef {
    ric: u64,
    refs: Vec<u64>,
}

/// RFC 9204 QPACK encoder supporting static/dynamic tables, KRC/blocked-stream gating,
/// bounded reference tracking, decoder-stream feedback, per-header [`IndexingMode`], and Huffman compression.
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    use_huffman: bool,
    known_received_count: u64,
    max_blocked_streams: u64,
    max_tracked_sections: usize,
    total_unacked_sections: usize,
    stream_refs: BTreeMap<u64, VecDeque<SectionRef>>,
}

impl QpackEncoder {
    /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self {
            dynamic: QpackDynamicTable::new(max_table_capacity),
            use_huffman,
            known_received_count: 0,
            max_blocked_streams: u64::MAX,
            max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS,
            total_unacked_sections: 0,
            stream_refs: BTreeMap::new(),
        }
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

    /// Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating.
    #[inline]
    pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) {
        self.max_blocked_streams = max_blocked_streams;
    }

    /// Configures the maximum total unacknowledged field sections tracked in `stream_refs`
    /// before falling back to static+literal (`RIC = 0`) encoding.
    #[inline]
    pub fn set_max_tracked_sections(&mut self, max_tracked_sections: usize) {
        self.max_tracked_sections = max_tracked_sections;
    }

    pub_getters! {
        "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." => pub const fn known_received_count(&self) -> u64 { self.known_received_count };
        "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams };
        "Returns the configured maximum total unacknowledged sections tracked across streams." => pub const fn max_tracked_sections(&self) -> usize { self.max_tracked_sections };
        "Returns the total number of unacknowledged field sections currently tracked across all streams." => pub const fn unacked_section_count(&self) -> usize { self.total_unacked_sections };
        "Returns `true` if any unacknowledged field sections are currently tracked." => pub const fn has_tracked_sections(&self) -> bool { self.total_unacked_sections > 0 };
    }

    /// Returns the number of tracked streams currently referencing entries above `known_received_count`.
    #[inline]
    pub fn potentially_blocked_stream_count(&self) -> u64 {
        let krc = self.known_received_count;
        self.stream_refs.values().filter(|q| q.iter().any(|s| s.ric > krc)).count() as u64
    }

    /// Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream,
    /// updating Known Received Count and releasing dynamic-table entry references.
    pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        match inst {
            QpackDecoderInstruction::SectionAck(stream_id) => {
                let sec = self.stream_refs.get_mut(&stream_id).and_then(VecDeque::pop_front).ok_or(H3Error::QpackDecoderStreamError)?;
                self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
                if self.stream_refs.get(&stream_id).is_some_and(VecDeque::is_empty) {
                    self.stream_refs.remove(&stream_id);
                }
                sec.refs.into_iter().for_each(|abs| self.dynamic.release_ref(abs));
                self.known_received_count = self.known_received_count.max(sec.ric);
            }
            QpackDecoderInstruction::StreamCancellation(stream_id) => {
                if let Some(queue) = self.stream_refs.remove(&stream_id) {
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(queue.len());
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
        drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst))
    }

    pub_getters! {
        "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`." => pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(None, headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with dynamic-table reference tracking so referenced entries are not evicted until acknowledged." => pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(Some(stream_id), headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." => pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(None, headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." => pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(Some(stream_id), headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
    }

    #[inline]
    fn encode_static_only<'a, I>(&self, headers: I, hdr_len: usize, field_section_out: &mut Vec<u8>)
    where
        I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>,
    {
        field_section_out.reserve(hdr_len * 16 + 2);
        field_section_out.extend_from_slice(&[0x00, 0x00]);
        for (name, value, mode) in headers {
            let never = mode == IndexingMode::NeverIndexed;
            match static_lookup(name, value) {
                Some((s_idx, true)) if mode == IndexingMode::Indexed => {
                    if s_idx < 63 {
                        field_section_out.push(0xc0 | (s_idx as u8));
                    } else {
                        encode_prefixed_int(s_idx as u64, 6, 0xc0, field_section_out);
                    }
                }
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
    }

    #[inline]
    fn encode_inner<'a, I>(&mut self, stream_id: Option<u64>, headers: I, hdr_len: usize, field_section_out: &mut Vec<u8>, mut encoder_stream_out: Option<&mut Vec<u8>>)
    where
        I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone,
    {
        let tracking_full = stream_id.is_some_and(|sid| self.total_unacked_sections >= self.max_tracked_sections || self.stream_refs.get(&sid).is_some_and(|q| q.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
        let can_insert = !tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
        if tracking_full || (!can_insert && self.dynamic.insert_count() == 0) {
            self.encode_static_only(headers, hdr_len, field_section_out);
            return;
        }

        let can_block = if self.max_blocked_streams == 0 {
            false
        } else if self.max_blocked_streams == u64::MAX {
            true
        } else {
            let krc = self.known_received_count;
            let already_blocked = stream_id.is_some_and(|sid| self.stream_refs.get(&sid).is_some_and(|q| q.iter().any(|s| s.ric > krc)));
            already_blocked || self.potentially_blocked_stream_count() < self.max_blocked_streams
        };
        let max_ref_abs = if can_block { u64::MAX } else { self.known_received_count };
        if !can_insert && max_ref_abs <= self.dynamic.dropped_count() {
            self.encode_static_only(headers, hdr_len, field_section_out);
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
                if let Some(abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) {
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
            let static_hit = static_lookup(name, value);
            if mode != IndexingMode::Indexed {
                let nf = if mode == IndexingMode::NeverIndexed { NEVER_BIT } else { 0 };
                *slot = if let Some((s, _)) = static_hit {
                    (3 << TAG_SHIFT) | nf | (s as u64)
                } else if let Some((abs, _)) = self.dynamic.find_bounded(name, value, max_ref_abs) {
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
            if let Some((abs, exact)) = self.dynamic.find_bounded(name, value, max_ref_abs) {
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
                    if abs < max_ref_abs {
                        (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                        continue;
                    }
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
            self.total_unacked_sections += 1;
        }

        field_section_out.reserve(hdr_len * 2 + 4);
        let enc_ric = encode_required_insert_count(ric, self.dynamic.max_capacity());
        if enc_ric < 255 {
            field_section_out.push(enc_ric as u8);
        } else {
            encode_prefixed_int(enc_ric, 8, 0x00, field_section_out);
        }
        field_section_out.push(0x00);
        for (&plan, (name, value, _)) in plans.iter().zip(headers) {
            let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
            match plan >> TAG_SHIFT {
                1 => {
                    if val < 63 {
                        field_section_out.push(0xc0 | (val as u8));
                    } else {
                        encode_prefixed_int(val, 6, 0xc0, field_section_out);
                    }
                }
                2 => {
                    let rel = ric - val - 1;
                    if rel < 63 {
                        field_section_out.push(0x80 | (rel as u8));
                    } else {
                        encode_prefixed_int(rel, 6, 0x80, field_section_out);
                    }
                }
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
