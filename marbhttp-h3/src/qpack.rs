//! RFC 9204 QPACK header compression codec (99-entry static table, shared flat-arena dynamic table,
//! O(1) hash indexing, O(1) RIC-bucketed blocked-stream wakeup, encoder/decoder stream instructions,
//! KRC gating, bounded tracking, and zero-copy [`QpackScratch`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::binary_http::{
    decode_string_prefixed as shared_decode_string, fast_hash_pair, fast_hash_slice as shared_hash_slice,
    huffman::{HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    is_forbidden_header_name, DynamicArena, FieldBlock, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR,
    PROV_VALID_VALUE,
};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H3Error;
use crate::map::U64Map;

pub_consts! {
    "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
}

const SAFE_STATIC_NAME_BIT: u32 = 1u32 << 31;
const SAFE_VAL_BIT: u32 = 1u32 << 30;
const SAFE_NON_FORBIDDEN_BIT: u32 = 1u32 << 29;
const SAFE_PCHAR_BIT: u32 = 1u32 << 28;
const SAFE_META_MASK: u32 = SAFE_STATIC_NAME_BIT | SAFE_VAL_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_PCHAR_BIT;
const REF_COUNT_MASK: u32 = (1u32 << 28) - 1;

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

const MAX_STATIC_FAST_ENTRY_SIZE: usize = {
    let (mut max_sz, mut i) = (0usize, 0usize);
    while i < 63 {
        let (n, v) = QPACK_STATIC_TABLE[i];
        let sz = n.len() + v.len() + QPACK_ENTRY_OVERHEAD;
        if sz > max_sz {
            max_sz = sz;
        }
        i += 1;
    }
    max_sz
};

struct PackedStaticTable {
    blob: [u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD],
    meta: [(u16, u8, u8); 99],
    spans: [SpanHeader; 99],
    regular_mask: u128,
}

const PACKED_STATIC: PackedStaticTable = {
    let empty_span = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
    let (mut blob, mut meta, mut spans, mut regular_mask, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 99], [empty_span; 99], 0u128, 0usize, 0usize);
    while i < QPACK_STATIC_TABLE.len() {
        let (n, v) = QPACK_STATIC_TABLE[i];
        assert!(!const_eq(n, b"connection") && !const_eq(n, b"upgrade") && !const_eq(n, b"keep-alive") && !const_eq(n, b"proxy-connection") && !const_eq(n, b"transfer-encoding") && !const_eq(n, b"te"));
        assert!(v.is_empty() || (!matches!(v[0], b' ' | b'\t') && !matches!(v[v.len() - 1], b' ' | b'\t')));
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
        let is_reg = n[0] != b':';
        if is_reg {
            regular_mask |= 1u128 << i;
        }
        let reg_flag = if is_reg { 0x80u8 } else { 0u8 };
        meta[i] = (start as u16, (n.len() as u8) | reg_flag, v.len() as u8);
        spans[i] = SpanHeader { name: Span { off: start as u32, len: n.len() as u32 }, value: Span { off: (start + n.len()) as u32, len: v.len() as u32 } };
        i += 1;
    }
    PackedStaticTable { blob, meta, spans, regular_mask }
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
    if name.len() < 3 {
        return None;
    }
    if name[0] == b':' {
        return match name.len() {
            5 if name == b":path" => Some((1, value == b"/")),
            7 => match name[1] {
                b'm' if name == b":method" => Some(match value {
                    b"GET" => (17, true),
                    b"POST" => (20, true),
                    b"HEAD" => (18, true),
                    b"PUT" => (21, true),
                    b"DELETE" => (16, true),
                    b"OPTIONS" => (19, true),
                    b"CONNECT" => (15, true),
                    _ => (15, false),
                }),
                b's' if name == b":scheme" => Some(match value {
                    b"https" => (23, true),
                    b"http" => (22, true),
                    _ => (22, false),
                }),
                b's' if name == b":status" => Some(match value {
                    b"200" => (25, true),
                    b"304" => (26, true),
                    b"404" => (27, true),
                    b"503" => (28, true),
                    b"103" => (24, true),
                    b"100" => (63, true),
                    b"204" => (64, true),
                    b"206" => (65, true),
                    b"302" => (66, true),
                    b"400" => (67, true),
                    b"403" => (68, true),
                    b"421" => (69, true),
                    b"425" => (70, true),
                    b"500" => (71, true),
                    _ => (24, false),
                }),
                _ => None,
            },
            10 if name == b":authority" => Some((0, value.is_empty())),
            _ => None,
        };
    }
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

/// Strictly valid HTTP/3 lowercase header name bytes (RFC 9110 tchar, lowercase only, no `_`).
const STRICT_LOWER_NAME: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'`' | b'|' | b'~');
        i += 1;
    }
    t
};

/// Fast SWAR check verifying every byte in `val` is printable ASCII (`0x20..=0x7e`) with no leading/trailing OWS.
#[inline(always)]
fn is_valid_strict_val(val: &[u8]) -> bool {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const LO: u64 = 0x2020_2020_2020_2020;
    const ONE: u64 = 0x0101_0101_0101_0101;
    if let (Some(&f), Some(&l)) = (val.first(), val.last()) {
        if matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t') {
            return false;
        }
    }
    let (chunks, rem) = val.as_chunks::<8>();
    for &c in chunks {
        let w = u64::from_ne_bytes(c);
        if ((w | w.wrapping_sub(LO) | w.wrapping_add(ONE)) & HIGH) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b.wrapping_sub(0x20) <= 0x5e)
}

/// Fast check verifying every byte in `val` is a strict RFC 3986 `pchar` (excluding `%` and browser-only bytes).
#[inline(always)]
fn is_valid_strict_pchar(val: &[u8]) -> bool {
    val.iter().all(|&b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?'))
}

/// Fast check verifying `name` is non-empty and strictly valid lowercase token (no uppercase, no `_`).
#[inline(always)]
fn is_valid_strict_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| STRICT_LOWER_NAME[b as usize])
}

/// Reusable, zero-per-header-allocation inline-first scratch buffer for QPACK-decoded field sections.
///
/// Includes a zero-copy static-only fast path referencing `PACKED_STATIC` directly and fused
/// validation provenance masks so `validate_h3_request`/`validate_h3_response`/`validate_h3_trailers`
/// avoid re-scanning already-validated decoded bytes.
#[derive(Clone, Debug)]
pub struct QpackScratch {
    inner: FieldBlock,
    static_hdrs: [SpanHeader; 8],
    static_len: usize,
    extra_static_name_mask: u64,
    extra_static_val_mask: u64,
    extra_pchar_val_mask: u64,
    static_only: bool,
}

impl Default for QpackScratch {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl QpackScratch {
    /// Creates an empty [`QpackScratch`] backed purely by inline storage (zero heap allocations).
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: FieldBlock::new(),
            static_hdrs: [SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 8],
            static_len: 0,
            extra_static_name_mask: 0,
            extra_static_val_mask: 0,
            extra_pchar_val_mask: 0,
            static_only: false,
        }
    }

    /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.extra_static_name_mask = 0;
        self.extra_static_val_mask = 0;
        self.extra_pchar_val_mask = 0;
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
        let pmask = self.extra_pchar_val_mask;
        for i in 0..len {
            let h = self.static_hdrs[i];
            let pair_len = (h.name.len + h.value.len) as usize;
            let ok = ((mask >> i) & 1) != 0;
            let pchar_ok = ((pmask >> i) & 1) != 0;
            let flags = if ok { PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN } else { 0 } | if pchar_ok { PROV_VALID_PCHAR } else { 0 };
            self.inner.push_packed_pair_padded(&PACKED_STATIC.blob, h.name.off as usize, pair_len, h.name.len as usize, flags);
        }
        self.static_len = 0;
        self.extra_static_name_mask = 0;
        self.extra_static_val_mask = 0;
        self.extra_pchar_val_mask = 0;
        self.static_only = false;
    }

    /// Returns the contiguous backing byte buffer.
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        if self.static_only {
            &PACKED_STATIC.blob[..STATIC_BLOB_LEN]
        } else {
            self.inner.buffer()
        }
    }

    /// Returns the decoded [`SpanHeader`] span slice.
    #[inline(always)]
    pub fn headers(&self) -> &[SpanHeader] {
        if self.static_only {
            &self.static_hdrs[..self.static_len]
        } else {
            self.inner.headers()
        }
    }

    /// Returns the number of decoded headers.
    #[inline(always)]
    pub fn len(&self) -> usize {
        if self.static_only {
            self.static_len
        } else {
            self.inner.len()
        }
    }

    /// Returns `true` if no headers are stored.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns validation provenance bitmasks `(valid_name_mask, valid_val_mask)`.
    #[inline(always)]
    pub const fn static_masks(&self) -> (u64, u64) {
        if self.static_only {
            (self.extra_static_name_mask, self.extra_static_val_mask)
        } else {
            let (sn, sv) = self.inner.static_masks();
            (sn | self.extra_static_name_mask, sv | self.extra_static_val_mask)
        }
    }

    /// Returns full per-header validation provenance bitmasks for zero-rescan validation.
    #[inline(always)]
    pub const fn validation_provenance(&self) -> ValidationProvenance {
        if self.static_only {
            ValidationProvenance { valid_name: self.extra_static_name_mask, valid_value: self.extra_static_val_mask, non_forbidden: self.extra_static_name_mask, valid_pchar: self.extra_pchar_val_mask }
        } else {
            let p = self.inner.validation_provenance();
            ValidationProvenance {
                valid_name: p.valid_name | self.extra_static_name_mask,
                valid_value: p.valid_value | self.extra_static_val_mask,
                non_forbidden: p.non_forbidden | self.extra_static_name_mask,
                valid_pchar: p.valid_pchar | self.extra_pchar_val_mask,
            }
        }
    }

    /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
    #[inline]
    pub fn is_never_indexed(&self, index: usize) -> bool {
        if self.static_only {
            false
        } else {
            self.inner.is_never_indexed(index)
        }
    }

    /// Returns `(name, value)` byte slices for header `index`.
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

    /// Iterates over decoded `(name, value, never_indexed)` tuples.
    #[inline]
    pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }

    /// Appends a `(name, value)` header pair directly into the scratch buffer.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        if self.static_only {
            self.materialize_static();
        }
        self.inner.push(name, value);
    }

    /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
    #[inline]
    pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
        if self.static_only {
            self.materialize_static();
        }
        self.inner.push_with_flags(name, value, static_name, static_val, never_indexed);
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
    marbhttp_header_secure::binary_http::encode_string_prefixed_vec(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, out);
}

/// Lazily allocated O(1) open-addressed index table mapping 64-bit hashes to `abs_idx + 1` (`0` = empty).
#[derive(Clone, Debug, Default)]
struct DynHashTable {
    /// `(hash, abs_idx + 1)`; `tag == 0` means empty slot.
    slots: Vec<(u64, u64)>,
    used: usize,
}

impl DynHashTable {
    #[inline(always)]
    const fn new() -> Self {
        Self { slots: Vec::new(), used: 0 }
    }

    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.used == 0
    }

    #[inline(always)]
    fn clear(&mut self) {
        if self.used > 0 {
            self.slots.fill((0, 0));
            self.used = 0;
        }
    }

    #[inline(always)]
    fn needs_rehash(&self, live_entries: usize) -> bool {
        self.slots.is_empty() || (self.used + 1) * 2 > self.slots.len() || (self.used > live_entries.saturating_mul(2) + 16)
    }

    #[inline]
    fn insert_raw(&mut self, hash: u64, tag: u64) {
        let mask = self.slots.len() - 1;
        let mut i = (hash as usize) & mask;
        loop {
            let (sh, st) = self.slots[i];
            if st == 0 {
                self.slots[i] = (hash, tag);
                self.used += 1;
                return;
            }
            if sh == hash {
                // Keep newest tag for identical hash; collisions with different hashes probe forward.
                self.slots[i] = (hash, tag);
                return;
            }
            i = (i + 1) & mask;
        }
    }

    #[inline(always)]
    fn lookup<F: FnMut(u64) -> bool>(&self, hash: u64, dropped: u64, max_abs_exclusive: u64, mut pred: F) -> Option<u64> {
        if self.used == 0 {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut i = (hash as usize) & mask;
        loop {
            let (sh, st) = self.slots[i];
            if st == 0 {
                return None;
            }
            if sh == hash {
                let abs = st - 1;
                if abs >= dropped && abs < max_abs_exclusive && pred(abs) {
                    return Some(abs);
                }
            }
            i = (i + 1) & mask;
        }
    }
}

impl_default! {
    QpackDynamicTable => Self::new(DEFAULT_QPACK_TABLE_CAPACITY);
    QpackDecoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0);
    QpackEncoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true);
}

/// Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by shared [`DynamicArena`] and lazily allocated O(1) hash tables.
#[derive(Clone, Debug)]
pub struct QpackDynamicTable {
    arena: DynamicArena<u32>,
    exact_index: DynHashTable,
    name_index: DynHashTable,
    max_capacity: usize,
}

impl QpackDynamicTable {
    /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`, zero heap allocations until first insert).
    #[inline]
    pub fn new(max_capacity: usize) -> Self {
        Self { arena: DynamicArena::new(max_capacity), exact_index: DynHashTable::new(), name_index: DynHashTable::new(), max_capacity }
    }

    #[inline]
    fn new_zero_capacity(max_capacity: usize) -> Self {
        let mut arena = DynamicArena::new(max_capacity);
        arena.set_capacity(0);
        Self { arena, exact_index: DynHashTable::new(), name_index: DynHashTable::new(), max_capacity }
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
    fn matches_name(&self, abs_idx: u64, name: &[u8]) -> bool {
        let Some(e) = self.arena.get_absolute_meta(abs_idx) else { return false };
        if (e.name_len as usize) != name.len() {
            return false;
        }
        let s = e.off as usize;
        &self.arena.buffer()[s..s + name.len()] == name
    }

    #[inline(always)]
    fn get_relative_padded(&self, base: u64, rel_idx: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> {
        if rel_idx >= base {
            return None;
        }
        let abs = base - 1 - rel_idx;
        if abs >= ric {
            return None;
        }
        let e = self.arena.get_absolute_meta(abs)?;
        let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
        Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta))
    }

    #[inline(always)]
    fn get_post_base_padded(&self, base: u64, post_idx: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> {
        let abs = base.checked_add(post_idx)?;
        if abs >= ric {
            return None;
        }
        let e = self.arena.get_absolute_meta(abs)?;
        let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
        Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta))
    }

    #[inline(always)]
    fn add_ref(&mut self, abs_idx: u64) {
        if let Some(meta) = self.arena.meta_mut_absolute(abs_idx) {
            let rc = (*meta & REF_COUNT_MASK).saturating_add(1).min(REF_COUNT_MASK);
            *meta = (*meta & SAFE_META_MASK) | rc;
        }
    }

    #[inline(always)]
    fn release_ref(&mut self, abs_idx: u64) {
        if let Some(meta) = self.arena.meta_mut_absolute(abs_idx) {
            let rc = (*meta & REF_COUNT_MASK).saturating_sub(1);
            *meta = (*meta & SAFE_META_MASK) | rc;
        }
    }

    /// Updates the active table capacity, evicting oldest entries as needed.
    ///
    /// Per RFC 9204 §3.2.2, shrinking capacity MUST NOT evict any currently referenced entry.
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
        if new_capacity < self.size() {
            let mut rem_size = self.size();
            for e in self.arena.iter_oldest_to_newest() {
                if rem_size <= new_capacity {
                    break;
                }
                if (e.meta & REF_COUNT_MASK) > 0 {
                    return Err(H3Error::QpackEncoderStreamError);
                }
                rem_size -= e.size();
            }
        }
        self.arena.set_capacity(new_capacity);
        if self.arena.is_empty() {
            self.exact_index.clear();
            self.name_index.clear();
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn rebuild_indices(&mut self) {
        let target_cap = (self.len().saturating_mul(4)).next_power_of_two().max(32);
        self.exact_index.slots.clear();
        self.exact_index.slots.resize(target_cap, (0, 0));
        self.exact_index.used = 0;
        self.name_index.slots.clear();
        self.name_index.slots.resize(target_cap, (0, 0));
        self.name_index.used = 0;
        let dropped = self.dropped_count();
        let buf = self.arena.buffer();
        for (i, e) in self.arena.iter_oldest_to_newest().enumerate() {
            let abs = dropped + i as u64;
            let s = e.off as usize;
            let name = &buf[s..s + e.name_len as usize];
            let val = &buf[s + e.name_len as usize..s + e.name_len as usize + e.val_len as usize];
            self.exact_index.insert_raw(fast_hash_pair(name, val), abs + 1);
            self.name_index.insert_raw(shared_hash_slice(name), abs + 1);
        }
    }

    #[inline]
    fn index_entry(&mut self, abs_idx: u64) {
        let live = self.len();
        if self.exact_index.needs_rehash(live) || self.name_index.needs_rehash(live) {
            self.rebuild_indices();
            return;
        }
        if let Some((name, val)) = self.arena.get_absolute(abs_idx) {
            let (eh, nh) = (fast_hash_pair(name, val), shared_hash_slice(name));
            self.exact_index.insert_raw(eh, abs_idx + 1);
            self.name_index.insert_raw(nh, abs_idx + 1);
        }
    }

    /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let name_ok = is_valid_strict_name(name);
        let mut meta = if name_ok { SAFE_STATIC_NAME_BIT } else { 0 };
        if name_ok && !is_forbidden_header_name(name) && name != b"te" {
            meta |= SAFE_NON_FORBIDDEN_BIT;
        }
        if is_valid_strict_val(value) {
            meta |= SAFE_VAL_BIT;
        }
        if name == b":path" && is_valid_strict_pchar(value) {
            meta |= SAFE_PCHAR_BIT;
        }
        let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_entry(abs);
        Ok(abs)
    }

    #[inline]
    fn insert_unvalidated(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let abs = self.arena.insert(name, value, 0, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_entry(abs);
        Ok(abs)
    }

    fn insert_static_name(&mut self, name: &[u8], value: &[u8], is_safe_regular: bool) -> Result<u64, H3Error> {
        let mut meta = if is_safe_regular { SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT } else { 0 };
        if is_valid_strict_val(value) {
            meta |= SAFE_VAL_BIT;
        }
        if name == b":path" && is_valid_strict_pchar(value) {
            meta |= SAFE_PCHAR_BIT;
        }
        let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_entry(abs);
        Ok(abs)
    }

    fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
        let src_abs = self.insert_count().checked_sub(rel_idx.checked_add(1).ok_or(H3Error::QpackEncoderStreamError)?);
        let src_entry = src_abs.and_then(|a| self.arena.get_absolute_meta(a));
        let src_meta = src_entry.map_or(0, |e| e.meta & SAFE_META_MASK);
        let meta = match override_val {
            Some(v) => {
                let is_path = src_entry.is_some_and(|e| {
                    let s = e.off as usize;
                    &self.arena.buffer()[s..s + e.name_len as usize] == b":path"
                });
                (src_meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT)) | if is_valid_strict_val(v) { SAFE_VAL_BIT } else { 0 } | if is_path && is_valid_strict_pchar(v) { SAFE_PCHAR_BIT } else { 0 }
            }
            None => src_meta,
        };
        let abs = self.arena.insert_from_self(rel_idx, override_val, meta).ok_or(H3Error::QpackEncoderStreamError)?;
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
            if (e.meta & REF_COUNT_MASK) > 0 || next_drop >= min_abs {
                return true;
            }
            rem_size -= e.size();
            next_drop += 1;
        }
        next_drop > min_abs
    }

    #[inline(always)]
    fn find_exact_fast(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> {
        if self.exact_index.is_empty() || max_abs_exclusive <= self.dropped_count() {
            return None;
        }
        let h = fast_hash_pair(name, value);
        self.exact_index.lookup(h, self.dropped_count(), max_abs_exclusive, |abs| self.matches_exact(abs, name, value))
    }

    /// Searches resident dynamic entries in O(1) for `(name, value)`, returning `(abs_idx, exact_value_match)`.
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
        if let Some(abs) = self.find_exact_fast(name, value, max_abs_exclusive) {
            return Some((abs, true));
        }
        let nh = shared_hash_slice(name);
        if let Some(abs) = self.name_index.lookup(nh, dropped, max_abs_exclusive, |abs| self.matches_name(abs, name)) {
            let exact = self.matches_exact(abs, name, value);
            return Some((abs, exact));
        }
        None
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
    required_insert_count: u64,
    block: Vec<u8>,
    max_field_section_size: usize,
}

#[derive(Clone, Debug)]
struct BlockedStreamState {
    sections: VecDeque<BlockedSection>,
    /// `0` when linked in `ready_list`; `> 0` when linked in `waiters_by_ric[wait_ric]`.
    wait_ric: u64,
    prev: Option<u64>,
    next: Option<u64>,
}

const MAX_BLOCKED_SECTIONS_PER_STREAM: usize = 2;
const DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM: usize = 65_536;
const MAX_DEFAULT_BLOCKED_BYTES: usize = 4 * 1024 * 1024;

/// RFC 9204 QPACK decoder with dynamic table (starting at capacity 0 per RFC 9204 §3.2.3),
/// O(1) RIC-bucketed blocked-stream buffering, and bomb guards.
#[derive(Clone, Debug)]
pub struct QpackDecoder {
    dynamic: QpackDynamicTable,
    max_blocked_streams: u64,
    max_blocked_bytes: usize,
    blocked_bytes: usize,
    total_blocked_sections: usize,
    blocked_by_stream: U64Map<BlockedStreamState>,
    waiters_by_ric: U64Map<(u64, u64)>,
    ready_list: Option<(u64, u64)>,
    ready_count: usize,
    acknowledged_insert_count: u64,
}

impl QpackDecoder {
    /// Creates a new [`QpackDecoder`] with `max_table_capacity` (initial active capacity `0` per RFC 9204 §3.2.3) and `max_blocked_streams`.
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES);
        Self {
            dynamic: QpackDynamicTable::new_zero_capacity(max_table_capacity),
            max_blocked_streams,
            max_blocked_bytes,
            blocked_bytes: 0,
            total_blocked_sections: 0,
            blocked_by_stream: U64Map::new(),
            waiters_by_ric: U64Map::new(),
            ready_list: None,
            ready_count: 0,
            acknowledged_insert_count: 0,
        }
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
        "Returns the number of distinct streams currently buffered awaiting dynamic table inserts." => pub const fn blocked_stream_count(&self) -> usize { self.blocked_by_stream.len() };
        "Returns `true` if at least one buffered blocked header block can now be decoded." => pub const fn has_unblocked(&self) -> bool { self.ready_count > 0 };
        "Returns the highest dynamic table `Insert Count` acknowledged to the peer so far." => pub const fn acknowledged_insert_count(&self) -> u64 { self.acknowledged_insert_count };
    }
    pub_getters! {
        "Returns `true` if `stream_id` currently has a buffered blocked field section." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool {
            self.blocked_by_stream.contains_key(stream_id)
        };
    }

    /// Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into `out` if the dynamic table's
    /// `insert_count` exceeds `acknowledged_insert_count`, returning the increment emitted (`0` if none).
    #[inline]
    pub fn emit_insert_count_increment(&mut self, out: &mut Vec<u8>) -> u64 {
        let ic = self.dynamic.insert_count();
        if ic > self.acknowledged_insert_count {
            let inc = ic - self.acknowledged_insert_count;
            encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(inc), out);
            self.acknowledged_insert_count = ic;
            inc
        } else {
            0
        }
    }

    /// Removes any buffered blocked header sections for `stream_id` in O(1), returning `true` if any existed.
    #[inline]
    pub fn cancel_stream(&mut self, stream_id: u64) -> bool {
        let Some(st) = self.blocked_by_stream.remove(stream_id) else {
            return false;
        };
        self.unlink_waiter(st.wait_ric, st.prev, st.next);
        let freed: usize = st.sections.iter().map(|b| b.block.len()).sum();
        self.blocked_bytes = self.blocked_bytes.saturating_sub(freed);
        self.total_blocked_sections = self.total_blocked_sections.saturating_sub(st.sections.len());
        true
    }

    #[inline]
    fn unlink_waiter(&mut self, wait_ric: u64, prev: Option<u64>, next: Option<u64>) {
        if let Some(p) = prev {
            self.blocked_by_stream.get_mut(p).unwrap().next = next;
        }
        if let Some(n) = next {
            self.blocked_by_stream.get_mut(n).unwrap().prev = prev;
        }
        if wait_ric == 0 {
            self.ready_count = self.ready_count.saturating_sub(1);
            match (prev, next) {
                (None, None) => self.ready_list = None,
                (None, Some(n)) => self.ready_list.as_mut().unwrap().0 = n,
                (Some(p), None) => self.ready_list.as_mut().unwrap().1 = p,
                (Some(_), Some(_)) => {}
            }
        } else {
            match (prev, next) {
                (None, None) => {
                    self.waiters_by_ric.remove(wait_ric);
                }
                (None, Some(n)) => self.waiters_by_ric.get_mut(wait_ric).unwrap().0 = n,
                (Some(p), None) => self.waiters_by_ric.get_mut(wait_ric).unwrap().1 = p,
                (Some(_), Some(_)) => {}
            }
        }
    }

    #[inline]
    fn enqueue_front_waiter(&mut self, stream_id: u64, ric: u64) {
        if ric <= self.dynamic.insert_count() {
            let old_tail = self.ready_list.map(|(_, t)| t);
            if let Some(t) = old_tail {
                self.blocked_by_stream.get_mut(t).unwrap().next = Some(stream_id);
                self.ready_list.as_mut().unwrap().1 = stream_id;
            } else {
                self.ready_list = Some((stream_id, stream_id));
            }
            let st = self.blocked_by_stream.get_mut(stream_id).unwrap();
            (st.wait_ric, st.prev, st.next) = (0, old_tail, None);
            self.ready_count += 1;
        } else {
            let old_tail = if let Some((_, t)) = self.waiters_by_ric.get_mut(ric) {
                let prev = *t;
                *t = stream_id;
                Some(prev)
            } else {
                self.waiters_by_ric.insert(ric, (stream_id, stream_id));
                None
            };
            if let Some(t) = old_tail {
                self.blocked_by_stream.get_mut(t).unwrap().next = Some(stream_id);
            }
            let st = self.blocked_by_stream.get_mut(stream_id).unwrap();
            (st.wait_ric, st.prev, st.next) = (ric, old_tail, None);
        }
    }

    #[inline]
    fn wake_for_insert_count(&mut self, ic: u64) {
        if let Some((head, tail)) = self.waiters_by_ric.remove(ic) {
            let mut cur = Some(head);
            while let Some(sid) = cur {
                let st = self.blocked_by_stream.get_mut(sid).unwrap();
                st.wait_ric = 0;
                self.ready_count += 1;
                cur = st.next;
            }
            if let Some((_, old_tail)) = self.ready_list {
                self.blocked_by_stream.get_mut(old_tail).unwrap().next = Some(head);
                self.blocked_by_stream.get_mut(head).unwrap().prev = Some(old_tail);
                self.ready_list.as_mut().unwrap().1 = tail;
            } else {
                self.ready_list = Some((head, tail));
            }
        }
    }

    /// Pops and decodes the next unblocked buffered header section into `scratch` in O(1),
    /// returning `(stream_id, decode_result)` so callers can clean up stream metadata even on decode error.
    pub(crate) fn pop_unblocked_with_stream(&mut self, scratch: &mut QpackScratch) -> Option<(u64, Result<u64, H3Error>)> {
        let (stream_id, _) = self.ready_list?;
        let (wait_ric, prev, next) = {
            let st = self.blocked_by_stream.get(stream_id)?;
            (st.wait_ric, st.prev, st.next)
        };
        self.unlink_waiter(wait_ric, prev, next);
        let (e, next_ric) = {
            let st = self.blocked_by_stream.get_mut(stream_id)?;
            let e = st.sections.pop_front()?;
            (e, st.sections.front().map(|n| n.required_insert_count))
        };
        self.blocked_bytes = self.blocked_bytes.saturating_sub(e.block.len());
        self.total_blocked_sections = self.total_blocked_sections.saturating_sub(1);
        if let Some(nric) = next_ric {
            self.enqueue_front_waiter(stream_id, nric);
        } else {
            self.blocked_by_stream.remove(stream_id);
        }
        let res = self.decode_field_section(&e.block, scratch, e.max_field_section_size);
        Some((stream_id, res))
    }

    /// Pops and decodes the next unblocked buffered header section into `scratch` in O(1), returning `(stream_id, required_insert_count)`.
    #[inline]
    pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> {
        let (sid, res) = self.pop_unblocked_with_stream(scratch)?;
        Some(res.map(|ric| (sid, ric)))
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
                    let (name, _) = static_entry(name_index).ok_or(H3Error::QpackEncoderStreamError)?;
                    self.dynamic.insert_static_name(name, &value, name[0] != b':')?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
                }
                QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index, value } => {
                    self.dynamic.insert_from_self(name_index, Some(&value))?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
                }
                QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
                    self.dynamic.insert(&name, &value)?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
                }
                QpackEncoderInstruction::Duplicate(rel_idx) => {
                    self.dynamic.insert_from_self(rel_idx, None)?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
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

    #[cold]
    #[inline(never)]
    fn buffer_blocked_section(&mut self, stream_id: u64, block: &[u8], eff_ric: u64, per_stream: usize, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(block.len() > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
        let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
        bail_if!(
            (per_stream == 0 && (self.blocked_by_stream.len() as u64) >= self.max_blocked_streams)
                || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM
                || self.total_blocked_sections >= max_entries
                || self.blocked_bytes.saturating_add(block.len()) > self.max_blocked_bytes,
            H3Error::QpackBlockedStreamLimit
        );
        self.blocked_bytes += block.len();
        self.total_blocked_sections += 1;
        let sec = BlockedSection { required_insert_count: eff_ric, block: block.to_vec(), max_field_section_size };
        self.blocked_by_stream.get_or_insert_with(stream_id, || BlockedStreamState { sections: VecDeque::new(), wait_ric: 0, prev: None, next: None }).sections.push_back(sec);
        if per_stream == 0 {
            self.enqueue_front_waiter(stream_id, eff_ric);
        }
        Ok(QpackDecodeStatus::Blocked { required_insert_count: eff_ric })
    }

    /// Decodes a QPACK-encoded field section for `stream_id`, buffering it if `Required Insert Count > insert_count`
    /// or if `stream_id` already has a blocked section queued (preserving strict per-stream FIFO order),
    /// enforcing `max_blocked_streams`, per-stream, and total byte caps in O(1).
    #[inline]
    pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        let prev_q = self.blocked_by_stream.get(stream_id).map(|st| &st.sections);
        let prev_ric = prev_q.and_then(|q| q.back().map(|b| b.required_insert_count));
        let per_stream = prev_q.map_or(0, VecDeque::len);
        let ric = if block[0] == 0 && block[1] == 0 {
            0
        } else {
            let (encoded_ric, _) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?
        };
        let eff_ric = ric.max(prev_ric.unwrap_or(0));
        if eff_ric > self.dynamic.insert_count() || prev_ric.is_some() {
            return self.buffer_blocked_section(stream_id, block, eff_ric, per_stream, max_field_section_size);
        }
        self.decode_field_section(block, scratch, max_field_section_size).map(QpackDecodeStatus::Decoded)
    }

    #[cold]
    #[inline(never)]
    fn decode_section_prefix_slow(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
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
    fn decode_section_prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
        let b0 = block[0];
        let b1 = block[1];
        if b0 < 0xff && b1 < 0x7f {
            let ric = decode_required_insert_count(b0 as u64, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
            let base = ric.checked_add(b1 as u64).ok_or(H3Error::QpackDecompressionFailed)?;
            return Ok((ric, base, 2));
        }
        self.decode_section_prefix_slow(block)
    }

    #[inline(always)]
    const fn meta_to_prov_flags(meta: u32) -> u8 {
        let m = (meta >> 28) as u8;
        ((m >> 3) & 1) | (((m >> 2) & 1) << 1) | (((m >> 1) & 1) << 2) | ((m & 1) << 3)
    }

    #[inline(always)]
    fn push_packed_static(idx: usize, scratch: &mut QpackScratch) -> (usize, usize) {
        let (off, nlen_flag, vlen) = PACKED_STATIC.meta[idx];
        let (is_regular, nl, vl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize, vlen as usize);
        let start = off as usize;
        let flags = PROV_VALID_VALUE | if is_regular { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if idx == 1 { PROV_VALID_PCHAR } else { 0 };
        scratch.inner.push_packed_pair_padded(&PACKED_STATIC.blob, start, nl + vl, nl, flags);
        (nl, vl)
    }

    #[inline]
    fn decode_str_7(rest: &[u8], scratch: &mut QpackScratch, max_out: usize) -> Result<(Span, usize, u8), H3Error> {
        scratch.inner.decode_string_with_flags::<7, 0x80>(rest, max_out).map_err(map_str_err_section)
    }

    #[inline]
    fn decode_str_3(rest: &[u8], scratch: &mut QpackScratch, max_out: usize) -> Result<(Span, usize, u8), H3Error> {
        scratch.inner.decode_string_with_flags::<3, 0x08>(rest, max_out).map_err(map_str_err_section)
    }

    #[cold]
    #[inline(never)]
    fn decode_post_base_or_dyn_literal(&self, cur: &[u8], base: u64, ric: u64, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let b = cur[0];
        if (b & 0x40) != 0 {
            let never_indexed = (b & 0x20) != 0;
            let (idx, n1) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            let (padded, off, _, nl, meta) = self.dynamic.get_relative_padded(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            let flags = Self::meta_to_prov_flags(meta) | if never_indexed { PROV_NEVER_INDEXED } else { 0 };
            let n2 = Self::decode_named_literal_padded(padded, (off, nl), flags, &cur[n1..], scratch, section_size, max_size)?;
            Ok(n1 + n2)
        } else if (b & 0x10) != 0 {
            let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            let (padded, off, total, nl, meta) = self.dynamic.get_post_base_padded(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            let vl = total - nl;
            Self::account_size(section_size, nl, vl, max_size)?;
            scratch.inner.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta));
            Ok(n)
        } else {
            let never_indexed = (b & 0x08) != 0;
            let (post_idx, n1) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?;
            let (padded, off, _, nl, meta) = self.dynamic.get_post_base_padded(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
            let flags = Self::meta_to_prov_flags(meta) | if never_indexed { PROV_NEVER_INDEXED } else { 0 };
            let n2 = Self::decode_named_literal_padded(padded, (off, nl), flags, &cur[n1..], scratch, section_size, max_size)?;
            Ok(n1 + n2)
        }
    }

    #[cold]
    #[inline(never)]
    fn fallback_from_static_fast(&mut self, block: &[u8], pos: usize, count: usize, mask: u64, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        scratch.static_len = count;
        scratch.extra_static_name_mask = mask;
        scratch.extra_static_val_mask = mask;
        scratch.extra_pchar_val_mask = 0;
        scratch.static_only = count > 0;
        let used = if count > 0 {
            scratch.materialize_static();
            block[2..2 + pos]
                .iter()
                .map(|&x| {
                    let (_, nf, vl) = PACKED_STATIC.meta[(x & 0x3f) as usize];
                    ((nf & 0x7f) as usize) + (vl as usize) + QPACK_ENTRY_OVERHEAD
                })
                .sum()
        } else {
            scratch.clear();
            0
        };
        self.decode_general(&block[2 + pos..], 0, 0, used, scratch, max_field_section_size)
    }

    /// Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning the decoded `Required Insert Count`.
    #[inline]
    pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        // Zero-copy static-only fast path (matches HPACK static decode speed).
        if block[0] == 0 && block[1] == 0 {
            let body = &block[2..];
            if body.len() <= 8 && max_field_section_size >= body.len() * MAX_STATIC_FAST_ENTRY_SIZE {
                let (mut mask, mut i, mut pos) = (0u64, 0usize, 0usize);
                while pos < body.len() {
                    let b = body[pos];
                    if (0xc0..0xff).contains(&b) {
                        let idx = (b & 0x3f) as usize;
                        scratch.static_hdrs[i] = PACKED_STATIC.spans[idx];
                        mask |= (((PACKED_STATIC.regular_mask >> idx) as u64) & 1) << i;
                        i += 1;
                        pos += 1;
                    } else {
                        return self.fallback_from_static_fast(block, pos, i, mask, scratch, max_field_section_size);
                    }
                }
                scratch.static_len = i;
                scratch.extra_static_name_mask = mask;
                scratch.extra_static_val_mask = mask;
                scratch.extra_pchar_val_mask = 0;
                scratch.static_only = true;
                return Ok(0);
            }
            scratch.clear();
            return self.decode_general(&block[2..], 0, 0, 0, scratch, max_field_section_size);
        }
        self.decode_with_prefix(block, scratch, max_field_section_size)
    }

    #[inline(never)]
    fn decode_with_prefix(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        scratch.clear();
        let (ric, base, pos) = self.decode_section_prefix(block)?;
        // Bulk-copy warm dynamic table fast path for indexed-only blocks.
        let dyn_buf = self.dynamic.arena.buffer();
        let tail = &block[pos..];
        let max_fast_entry = (dyn_buf.len() + QPACK_ENTRY_OVERHEAD).max(MAX_STATIC_FAST_ENTRY_SIZE);
        if !dyn_buf.is_empty() && dyn_buf.len() <= 384 && tail.len() <= 24 && max_field_section_size >= tail.len().saturating_mul(max_fast_entry) {
            let dyn_base = scratch.inner.append_bytes(dyn_buf).off;
            let (mut p, mut section_size) = (pos, 0usize);
            let (mut sn_m, mut sv_m, mut nf_m, mut pv_m, mut bit) = (0u64, 0u64, 0u64, 0u64, 1u64);
            let max_rel = base.min(ric);
            while p < block.len() {
                let b = block[p];
                if (b & 0x80) == 0 || (b & 0x3f) == 0x3f {
                    bail_if!(section_size > max_field_section_size, H3Error::FieldSectionTooLarge);
                    scratch.inner.or_provenance_masks(sn_m, sv_m, nf_m, pv_m);
                    let res = self.decode_general(&block[p..], ric, base, section_size, scratch, max_field_section_size)?;
                    if res > self.acknowledged_insert_count {
                        self.acknowledged_insert_count = res;
                    }
                    return Ok(res);
                }
                let idx = (b & 0x3f) as u64;
                p += 1;
                if (b & 0x40) != 0 {
                    let (nl, vl) = Self::push_packed_static(idx as usize, scratch);
                    section_size += nl + vl + QPACK_ENTRY_OVERHEAD;
                } else {
                    if idx >= base {
                        return Err(H3Error::QpackDecompressionFailed);
                    }
                    let abs = base - 1 - idx;
                    if abs >= max_rel {
                        return Err(H3Error::QpackDecompressionFailed);
                    }
                    let e = self.dynamic.arena.get_absolute_meta(abs).ok_or(H3Error::QpackDecompressionFailed)?;
                    section_size += (e.name_len as usize) + (e.val_len as usize) + QPACK_ENTRY_OVERHEAD;
                    let start = dyn_base + e.off;
                    if (e.meta & SAFE_STATIC_NAME_BIT) != 0 {
                        sn_m |= bit;
                    }
                    if (e.meta & SAFE_VAL_BIT) != 0 {
                        sv_m |= bit;
                    }
                    if (e.meta & SAFE_NON_FORBIDDEN_BIT) != 0 {
                        nf_m |= bit;
                    }
                    if (e.meta & SAFE_PCHAR_BIT) != 0 {
                        pv_m |= bit;
                    }
                    scratch.inner.push_span_header_provenance(SpanHeader { name: Span { off: start, len: e.name_len }, value: Span { off: start + e.name_len, len: e.val_len } }, false, false, false, false, false);
                }
                bit <<= 1;
            }
            bail_if!(section_size > max_field_section_size, H3Error::FieldSectionTooLarge);
            scratch.inner.or_provenance_masks(sn_m, sv_m, nf_m, pv_m);
            if ric > self.acknowledged_insert_count {
                self.acknowledged_insert_count = ric;
            }
            return Ok(ric);
        }
        let res = self.decode_general(&block[pos..], ric, base, 0, scratch, max_field_section_size)?;
        if res > self.acknowledged_insert_count {
            self.acknowledged_insert_count = res;
        }
        Ok(res)
    }

    #[inline(never)]
    fn decode_general(&mut self, block: &[u8], ric: u64, base: u64, mut section_size: usize, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        let mut pos = 0usize;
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
                    let (padded, off, total, nl, meta) = self.dynamic.get_relative_padded(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                    let vl = total - nl;
                    Self::account_size(&mut section_size, nl, vl, max_field_section_size)?;
                    scratch.inner.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta));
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
                let (name_span, n1, nflags) = Self::decode_str_3(&block[pos..], scratch, rem_budget)?;
                pos += n1;
                let val_budget = rem_budget.saturating_sub(name_span.len as usize);
                let (value_span, n2, vflags) = Self::decode_str_7(&block[pos..], scratch, val_budget)?;
                pos += n2;
                section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                scratch.inner.push_span_header_provenance(
                    SpanHeader { name: name_span, value: value_span },
                    (nflags & HUFF_FLAG_CLEAN_NAME) != 0,
                    (vflags & HUFF_FLAG_CLEAN_VALUE) != 0,
                    false,
                    (vflags & HUFF_FLAG_CLEAN_PCHAR) != 0,
                    never_indexed,
                );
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
        let name_span = scratch.inner.append_bytes_padded(&PACKED_STATIC.blob, start, nl);
        let (value_span, n, vflags) = Self::decode_str_7(rest, scratch, val_budget)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.inner.push_span_header_provenance(SpanHeader { name: name_span, value: value_span }, is_regular, (vflags & HUFF_FLAG_CLEAN_VALUE) != 0, is_regular, (vflags & HUFF_FLAG_CLEAN_PCHAR) != 0, never_indexed);
        Ok(n)
    }

    #[inline(always)]
    fn decode_named_literal_padded(src_padded: &[u8], (src_off, nl): (usize, usize), flags: u8, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let base_cost = section_size.saturating_add(nl).saturating_add(QPACK_ENTRY_OVERHEAD);
        let val_budget = max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?;
        let name_span = scratch.inner.append_bytes_padded(src_padded, src_off, nl);
        let (value_span, n, vflags) = Self::decode_str_7(rest, scratch, val_budget)?;
        *section_size = base_cost + (value_span.len as usize);
        scratch.inner.push_span_header_provenance(
            SpanHeader { name: name_span, value: value_span },
            (flags & PROV_VALID_NAME) != 0,
            (vflags & HUFF_FLAG_CLEAN_VALUE) != 0,
            (flags & PROV_NON_FORBIDDEN) != 0,
            (vflags & HUFF_FLAG_CLEAN_PCHAR) != 0,
            (flags & PROV_NEVER_INDEXED) != 0,
        );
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
const INLINE_SECTION_REFS: usize = 8;

#[derive(Clone, Debug)]
struct SectionRef {
    ric: u64,
    inline_refs: [u64; INLINE_SECTION_REFS],
    inline_len: u8,
    extra_refs: Vec<u64>,
}

impl SectionRef {
    #[inline(always)]
    fn new(ric: u64) -> Self {
        Self { ric, inline_refs: [0; INLINE_SECTION_REFS], inline_len: 0, extra_refs: Vec::new() }
    }
    #[inline(always)]
    fn push(&mut self, abs: u64) {
        let len = self.inline_len as usize;
        if len < INLINE_SECTION_REFS {
            self.inline_refs[len] = abs;
            self.inline_len = (len + 1) as u8;
        } else {
            self.extra_refs.push(abs);
        }
    }
    #[inline(always)]
    fn release_all(self, dynamic: &mut QpackDynamicTable) {
        for &abs in &self.inline_refs[..self.inline_len as usize] {
            dynamic.release_ref(abs);
        }
        for abs in self.extra_refs {
            dynamic.release_ref(abs);
        }
    }
}

#[derive(Clone, Debug, Default)]
struct StreamRefState {
    first: Option<SectionRef>,
    more: VecDeque<SectionRef>,
    max_ric: u64,
}

impl StreamRefState {
    #[inline(always)]
    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.more.len()
    }
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    #[inline(always)]
    fn push_back(&mut self, sec: SectionRef) {
        if self.first.is_none() {
            self.first = Some(sec);
        } else {
            self.more.push_back(sec);
        }
    }
    #[inline(always)]
    fn pop_front(&mut self) -> Option<SectionRef> {
        let sec = self.first.take()?;
        if !self.more.is_empty() {
            self.first = self.more.pop_front();
        }
        Some(sec)
    }
    #[inline(always)]
    fn recompute_max_ric(&self) -> u64 {
        let mut m = self.first.as_ref().map_or(0, |s| s.ric);
        for s in &self.more {
            m = m.max(s.ric);
        }
        m
    }
}

#[inline(always)]
fn is_sensitive_header(name: &[u8]) -> bool {
    match name.len() {
        6 => name.eq_ignore_ascii_case(b"cookie"),
        10 => name.eq_ignore_ascii_case(b"set-cookie"),
        13 => name.eq_ignore_ascii_case(b"authorization"),
        19 => name.eq_ignore_ascii_case(b"proxy-authorization"),
        _ => false,
    }
}

#[inline(always)]
fn default_indexing_mode(name: &[u8]) -> IndexingMode {
    if is_sensitive_header(name) {
        IndexingMode::NeverIndexed
    } else {
        IndexingMode::Indexed
    }
}

/// RFC 9204 QPACK encoder supporting static/dynamic tables, O(1) KRC/blocked-stream gating,
/// bounded reference tracking, decoder-stream feedback, `Duplicate`, per-header [`IndexingMode`], and Huffman compression.
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    use_huffman: bool,
    capacity_announced: bool,
    has_sensitive_dynamic: bool,
    known_received_count: u64,
    max_blocked_streams: u64,
    max_tracked_sections: usize,
    total_unacked_sections: usize,
    stream_refs: U64Map<StreamRefState>,
    blocked_streams_count: u64,
    ric_buckets: BTreeMap<u64, u64>,
}

impl QpackEncoder {
    /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
    #[inline]
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self {
            dynamic: QpackDynamicTable::new(max_table_capacity),
            use_huffman,
            capacity_announced: max_table_capacity == 0,
            has_sensitive_dynamic: false,
            known_received_count: 0,
            max_blocked_streams: u64::MAX,
            max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS,
            total_unacked_sections: 0,
            stream_refs: U64Map::new(),
            blocked_streams_count: 0,
            ric_buckets: BTreeMap::new(),
        }
    }

    #[inline]
    fn ensure_capacity_announced(&mut self, encoder_stream_out: &mut Vec<u8>) {
        if !self.capacity_announced && self.dynamic.capacity() > 0 {
            encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, encoder_stream_out);
            self.capacity_announced = true;
        }
    }

    /// Configures the encoder's dynamic table maximum capacity (e.g. from peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY`),
    /// optionally emitting a `SetDynamicTableCapacity` instruction to `encoder_stream_out`.
    ///
    /// Per RFC 9204 §3.2.2, if shrinking would evict currently referenced entries, capacity is left unchanged
    /// and no wire instruction is emitted.
    pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
        if self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity {
            if let Some(out) = encoder_stream_out {
                self.ensure_capacity_announced(out);
            }
            return;
        }
        let prev_max = self.dynamic.max_capacity;
        self.dynamic.max_capacity = max_capacity;
        if self.dynamic.set_capacity(max_capacity).is_err() {
            self.dynamic.max_capacity = prev_max;
            return;
        }
        if let Some(out) = encoder_stream_out {
            encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(max_capacity as u64), self.use_huffman, out);
            self.capacity_announced = true;
        } else {
            self.capacity_announced = max_capacity == 0;
        }
    }

    /// Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx`,
    /// returning the new absolute index of the duplicated entry.
    pub fn duplicate(&mut self, abs_idx: u64, encoder_stream_out: &mut Vec<u8>) -> Result<u64, H3Error> {
        let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?;
        let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        bail_if!(entry_size > self.dynamic.capacity() || self.dynamic.would_evict(entry_size, abs_idx), H3Error::QpackEncoderStreamError);
        let rel_idx = self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?;
        self.ensure_capacity_announced(encoder_stream_out);
        let new_abs = self.dynamic.insert_from_self(rel_idx, None)?;
        encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, encoder_stream_out);
        Ok(new_abs)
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
        "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)." => pub const fn potentially_blocked_stream_count(&self) -> u64 { self.blocked_streams_count };
    }

    #[inline]
    fn update_blocked_bucket(&mut self, old_max: u64, new_max: u64) {
        let krc = self.known_received_count;
        if old_max > krc {
            self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1);
            if let Some(c) = self.ric_buckets.get_mut(&old_max) {
                *c -= 1;
                if *c == 0 {
                    self.ric_buckets.remove(&old_max);
                }
            }
        }
        if new_max > krc {
            self.blocked_streams_count += 1;
            *self.ric_buckets.entry(new_max).or_insert(0) += 1;
        }
    }

    #[inline]
    fn advance_krc(&mut self, new_krc: u64) {
        if new_krc <= self.known_received_count {
            return;
        }
        self.known_received_count = new_krc;
        while self.blocked_streams_count > 0 {
            let Some(entry) = self.ric_buckets.first_entry() else { break };
            if *entry.key() > new_krc {
                break;
            }
            let cnt = entry.remove();
            self.blocked_streams_count = self.blocked_streams_count.saturating_sub(cnt);
        }
    }

    /// Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream,
    /// updating Known Received Count and releasing dynamic-table entry references in O(1).
    pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        match inst {
            QpackDecoderInstruction::SectionAck(stream_id) => {
                let (sec, old_max, new_max, remove_stream) = {
                    let st = self.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?;
                    let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?;
                    let old_max = st.max_ric;
                    let new_max = st.recompute_max_ric();
                    st.max_ric = new_max;
                    (sec, old_max, new_max, st.is_empty())
                };
                if remove_stream {
                    self.stream_refs.remove(stream_id);
                }
                self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
                if old_max != new_max {
                    self.update_blocked_bucket(old_max, new_max);
                }
                let ric = sec.ric;
                sec.release_all(&mut self.dynamic);
                self.advance_krc(ric);
            }
            QpackDecoderInstruction::StreamCancellation(stream_id) => {
                if let Some(st) = self.stream_refs.remove(stream_id) {
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.len());
                    if st.max_ric > 0 {
                        self.update_blocked_bucket(st.max_ric, 0);
                    }
                    if let Some(sec) = st.first {
                        sec.release_all(&mut self.dynamic);
                    }
                    for sec in st.more {
                        sec.release_all(&mut self.dynamic);
                    }
                }
            }
            QpackDecoderInstruction::InsertCountIncrement(inc) => {
                bail_if!(inc == 0, H3Error::QpackDecoderStreamError);
                let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?;
                bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError);
                self.advance_krc(next);
            }
        }
        Ok(())
    }

    /// Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed.
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst))
    }

    /// Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`.
    #[inline]
    pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        if encoder_stream_out.is_none() && !self.dynamic.is_empty() && headers.len() <= 16 && self.max_blocked_streams == u64::MAX && self.try_encode_warm_indexed_inner(None, headers, field_section_out) {
            return;
        }
        self.encode_inner(None, headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out);
    }

    /// Encodes `headers` for `stream_id` with dynamic-table reference tracking so referenced entries are not evicted until acknowledged.
    #[inline]
    pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        if encoder_stream_out.is_none()
            && !self.dynamic.is_empty()
            && headers.len() <= 16
            && self.total_unacked_sections < self.max_tracked_sections
            && self.try_encode_warm_indexed_inner(Some(stream_id), headers, field_section_out)
        {
            return;
        }
        self.encode_inner(Some(stream_id), headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out);
    }

    #[inline(always)]
    fn try_encode_warm_indexed_inner(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>) -> bool {
        let max_ref_abs = if let Some(sid) = stream_id {
            let existing_st = self.stream_refs.get(sid);
            if existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) {
                return false;
            }
            if self.max_blocked_streams == u64::MAX {
                u64::MAX
            } else if self.max_blocked_streams == 0 {
                self.known_received_count
            } else {
                let krc = self.known_received_count;
                let already_blocked = existing_st.is_some_and(|st| st.max_ric > krc);
                if already_blocked || self.blocked_streams_count < self.max_blocked_streams {
                    u64::MAX
                } else {
                    krc
                }
            }
        } else {
            u64::MAX
        };
        const STATIC_BIT: u64 = 1u64 << 63;
        let mut plans = [0u64; 16];
        let mut ric = 0u64;
        let check_sens = self.has_sensitive_dynamic;
        for (slot, &(name, value)) in plans[..headers.len()].iter_mut().zip(headers) {
            if check_sens && is_sensitive_header(name) {
                return false;
            }
            if let Some(abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) {
                ric = ric.max(abs + 1);
                *slot = abs;
            } else if let Some((s, true)) = static_lookup(name, value) {
                if s == 5 || s == 14 {
                    return false;
                }
                *slot = STATIC_BIT | (s as u64);
            } else {
                return false;
            }
        }
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            let mut sec = SectionRef::new(ric);
            for &p in &plans[..headers.len()] {
                if (p & STATIC_BIT) == 0 {
                    self.dynamic.add_ref(p);
                    sec.push(p);
                }
            }
            let (old_max, new_max) = {
                let st = self.stream_refs.get_or_insert_with(sid, StreamRefState::default);
                let old_max = st.max_ric;
                st.push_back(sec);
                st.max_ric = old_max.max(ric);
                (old_max, st.max_ric)
            };
            if new_max != old_max {
                self.update_blocked_bucket(old_max, new_max);
            }
            self.total_unacked_sections += 1;
        }
        let enc_ric = encode_required_insert_count(ric, self.dynamic.max_capacity());
        field_section_out.reserve(headers.len() * 2 + 4);
        if enc_ric < 255 {
            field_section_out.push(enc_ric as u8);
        } else {
            encode_prefixed_int(enc_ric, 8, 0x00, field_section_out);
        }
        field_section_out.push(0x00);
        for &p in &plans[..headers.len()] {
            if (p & STATIC_BIT) != 0 {
                let s = p & !STATIC_BIT;
                if s < 63 {
                    field_section_out.push(0xc0 | (s as u8));
                } else {
                    encode_prefixed_int(s, 6, 0xc0, field_section_out);
                }
            } else {
                let rel = ric - p - 1;
                if rel < 63 {
                    field_section_out.push(0x80 | (rel as u8));
                } else {
                    encode_prefixed_int(rel, 6, 0x80, field_section_out);
                }
            }
        }
        true
    }

    pub_getters! {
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
        let tracking_full = stream_id.is_some_and(|sid| self.total_unacked_sections >= self.max_tracked_sections || self.stream_refs.get(sid).is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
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
            let already_blocked = stream_id.is_some_and(|sid| self.stream_refs.get(sid).is_some_and(|st| st.max_ric > krc));
            already_blocked || self.blocked_streams_count < self.max_blocked_streams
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
            let static_hit = static_lookup(name, value);
            if mode == IndexingMode::Indexed {
                if let Some((s, true)) = static_hit {
                    *slot = (1 << TAG_SHIFT) | (s as u64);
                    continue;
                }
                if let Some(abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) {
                    (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs);
                    continue;
                }
            }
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
            if !can_insert {
                if let Some((s, _)) = static_hit {
                    *slot = (3 << TAG_SHIFT) | (s as u64);
                    continue;
                }
                if let Some((abs, _)) = self.dynamic.find_bounded(name, value, max_ref_abs) {
                    (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                    *slot = (4 << TAG_SHIFT) | abs;
                }
                continue;
            }
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            if can_insert && entry_size <= self.dynamic.capacity() && !self.dynamic.would_evict(entry_size, min_ref) {
                if let Ok(abs) = self.dynamic.insert_unvalidated(name, value) {
                    if is_sensitive_header(name) {
                        self.has_sensitive_dynamic = true;
                    }
                    if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                        if !self.capacity_announced {
                            encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, enc_out);
                            self.capacity_announced = true;
                        }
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
            let mut sec = SectionRef::new(ric);
            for &p in plans.iter() {
                if matches!(p >> TAG_SHIFT, 2 | 4) {
                    let abs = p & VAL_MASK;
                    self.dynamic.add_ref(abs);
                    sec.push(abs);
                }
            }
            let (old_max, new_max) = {
                let st = self.stream_refs.get_or_insert_with(sid, StreamRefState::default);
                let old_max = st.max_ric;
                st.push_back(sec);
                st.max_ric = old_max.max(ric);
                (old_max, st.max_ric)
            };
            if new_max != old_max {
                self.update_blocked_bucket(old_max, new_max);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_cancel_stream_unlinks_waiters_and_ready_list_in_o1() {
        let mut enc = QpackEncoder::new(4096, true);
        let mut dec = QpackDecoder::new(4096, 8);
        let mut sc = QpackScratch::new();
        let (mut enc_stream, mut block) = (Vec::new(), Vec::new());
        enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dos.example"), (b":path", b"/x"), (b"x-custom", b"v1")], &mut block, Some(&mut enc_stream));

        // Phase 1: Repeatedly block while waiting on RIC and cancel -> waiters_by_ric must stay empty.
        for i in 0..2000u64 {
            let sid = i * 4;
            let st = dec.decode_field_section_or_block(sid, &block, &mut sc, 65_536).unwrap();
            assert!(matches!(st, QpackDecodeStatus::Blocked { .. }));
            assert!(dec.cancel_stream(sid));
        }
        assert!(dec.waiters_by_ric.is_empty());
        assert!(dec.ready_list.is_none());
        assert_eq!(dec.blocked_stream_count(), 0);

        // Phase 2: Block, advance insert_count so stream moves to ready_list, then cancel before pop.
        let mut enc2 = QpackEncoder::new(4096, true);
        let (mut es2, mut b2) = (Vec::new(), Vec::new());
        enc2.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"r.example"), (b":path", b"/r"), (b"x-r", b"1")], &mut b2, Some(&mut es2));
        assert!(matches!(dec.decode_field_section_or_block(0, &b2, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
        dec.feed_encoder_stream(&es2).unwrap();
        assert!(dec.ready_list.is_some());
        assert!(dec.cancel_stream(0));
        assert!(dec.waiters_by_ric.is_empty());
        assert!(dec.ready_list.is_none());
        assert_eq!(dec.blocked_stream_count(), 0);
        assert!(dec.pop_unblocked_with_stream(&mut sc).is_none());
    }
}
