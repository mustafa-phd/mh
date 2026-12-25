//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table backed by `marbhttp-header-secure`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{
    copy_short_padded, encode_string_prefixed_vec, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, BinaryRequestHead,
    DynamicArena, FieldBlock, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
};
use marbhttp_header_secure::huffman::{
    huffman_decode_into_slice_checked, huffman_encode_into_slice, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR,
};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{host_valid, parse_content_length, Header as SpanHeader, SecureConfig, Span};

pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;

pub_consts! {
    "Per-entry RFC 7541 §4.1 overhead in bytes." => HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes)." => DEFAULT_HEADER_TABLE_SIZE: usize = 4096;
}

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
    const STATIC_FAST_CAP: usize = 6; const DYN_META_IS_PRIORITY: u8 = 1 << 7; const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
    const HASH_INIT_CAP: usize = 256; const HUFF_SLOTS: usize = 32; const HUFF_RAW_MAX: usize = 44; const HUFF_DEC_MAX: usize = 80; const HF_HOST: u8 = 1 << 7;
    const _: () = { let bits = [HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_LOWER_TCHAR, HF_HOST]; let (mut seen, mut i) = (0u8, 0usize); while i < bits.len() { assert!(bits[i].is_power_of_two() && (seen & bits[i]) == 0); seen |= bits[i]; i += 1; } assert!(core::mem::size_of::<HuffCache>() <= 4096); };
    const RK_REG: u8 = 0; const RK_METHOD: u8 = 1; const RK_SCHEME: u8 = 2; const RK_AUTH: u8 = 3; const RK_PATH: u8 = 4; const RK_CL: u8 = 5; const RK_OTHER: u8 = 6;
    const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
    const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
    #[inline(always)] fn is_sensitive_header(n: &[u8]) -> bool { match n.len() { 6 => n.eq_ignore_ascii_case(b"cookie"), 9 => n.eq_ignore_ascii_case(b"x-api-key"), 10 => n.eq_ignore_ascii_case(b"set-cookie"), 13 => n.eq_ignore_ascii_case(b"authorization"), 19 => n.eq_ignore_ascii_case(b"proxy-authorization"), _ => false } }
    #[inline(always)] fn eq_bytes_eq_len(a: &[u8], b: &[u8]) -> bool {
        let len = a.len();
        if len >= 8 {
            if ((u64::from_ne_bytes(*a.first_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.first_chunk::<8>().unwrap())) | (u64::from_ne_bytes(*a.last_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.last_chunk::<8>().unwrap()))) != 0 { return false; }
            let mut i = 8;
            while i + 8 < len { if u64::from_ne_bytes(*a[i..].first_chunk::<8>().unwrap()) != u64::from_ne_bytes(*b[i..].first_chunk::<8>().unwrap()) { return false; } i += 8; }
            return true;
        }
        if len >= 4 { return ((u32::from_ne_bytes(*a.first_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.first_chunk::<4>().unwrap())) | (u32::from_ne_bytes(*a.last_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.last_chunk::<4>().unwrap()))) == 0; }
        len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1])
    }
    #[inline(always)] fn eq_bytes(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && eq_bytes_eq_len(a, b) }
    #[inline(always)] fn huff_idx(raw: &[u8]) -> usize {
        let n = raw.len();
        let k = if n >= 8 { u64::from_ne_bytes(*raw.first_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*raw.last_chunk::<8>().unwrap()) }
            else if n >= 4 { (u32::from_ne_bytes(*raw.first_chunk::<4>().unwrap()) as u64) | ((u32::from_ne_bytes(*raw.last_chunk::<4>().unwrap()) as u64) << 32) }
            else { (raw[0] as u64) | ((raw[n - 1] as u64) << 8) };
        (((k ^ (n as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 59) as usize
    }
    #[derive(Clone, Copy, Debug)] struct HuffSlot { raw_len: u8, dec_len: u8, flags: u8, _pad: u8, raw: [u8; HUFF_RAW_MAX], dec: [u8; HUFF_DEC_MAX] }
    type HuffCache = [HuffSlot; HUFF_SLOTS]; const EMPTY_HUFF_SLOT: HuffSlot = HuffSlot { raw_len: 0, dec_len: 0, flags: 0, _pad: 0, raw: [0; HUFF_RAW_MAX], dec: [0; HUFF_DEC_MAX] };
    #[cold] #[inline(never)] fn decode_int_cold(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> { decode_int(buf, prefix_bits) }
    #[inline(always)] fn split_hpack_str(buf: &[u8]) -> Result<(usize, usize, bool), H2Error> {
        let &first = buf.first().ok_or(H2Error::CompressionError)?; let low = first & 0x7F;
        let (len, int_len) = if low < 0x7F { (low as usize, 1) } else if buf.len() >= 2 && buf[1] < 0x80 { (0x7F + (buf[1] as usize), 2) } else { decode_int_cold(buf, 7)? };
        ensure!(buf.len() >= int_len.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?, H2Error::CompressionError); Ok((int_len, len, (first & 0x80) != 0))
    }
    #[inline(always)] const fn static_name_slot(name: &[u8]) -> usize { let l = name.len(); (((((name[0] as u32) | ((name[1] as u32) << 8) | ((name[l - 2] as u32) << 16) | ((name[l - 1] as u32) << 24)) ^ ((l as u32) << 5)).wrapping_mul(1429) >> 14) & 127) as usize }
    const STATIC_NAME_HASH: [u8; 128] = { let (mut t, mut i) = ([0u8; 128], 14usize); while i < STATIC_TABLE.len() { let s = static_name_slot(STATIC_TABLE[i].0); assert!(t[s] == 0); t[s] = (i + 1) as u8; i += 1; } t };
    #[inline(always)] fn find_static_pseudo(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        match name.len() {
            5 if name == b":path" => Some(if value == b"/" { (4, true) } else if eq_bytes(value, b"/index.html") { (5, true) } else { (4, false) }),
            7 => match name[2] {
                b'e' if name == b":method" => Some(if value == b"GET" { (2, true) } else if value == b"POST" { (3, true) } else { (2, false) }),
                b'c' if name == b":scheme" => Some(if value == b"http" { (6, true) } else if value == b"https" { (7, true) } else { (6, false) }),
                b't' if name == b":status" => Some(match value { b"200" => (8, true), b"204" => (9, true), b"206" => (10, true), b"304" => (11, true), b"400" => (12, true), b"404" => (13, true), b"500" => (14, true), _ => (8, false) }),
                _ => None,
            },
            10 if eq_bytes(name, b":authority") => Some((1, value.is_empty())), _ => None,
        }
    }
    #[cold] #[inline(never)] fn find_static_non_pseudo_exact(name: &[u8], value: &[u8]) -> Option<u8> {
        if value.is_empty() {
            if name.len() < 3 { return None; }
            let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
            return (idx != 0 && idx != 16 && eq_bytes(STATIC_TABLE[idx - 1].0, name)).then_some(0x80 | (idx as u8));
        }
        (value.len() == 13 && name.len() == 15 && eq_bytes(value, b"gzip, deflate") && eq_bytes(name, b"accept-encoding")).then_some(0x80 | 16)
    }
    #[inline(always)] fn find_static_exact_warm(name: &[u8], value: &[u8]) -> Option<u8> {
        let vl = value.len();
        if !name.is_empty() && name[0] == b':' { if vl <= 11 { return match find_static_pseudo(name, value) { Some((idx, true)) => Some(0x80 | (idx as u8)), _ => None }; } return None; }
        if vl == 0 || vl == 13 { return find_static_non_pseudo_exact(name, value); }
        None
    }
    #[inline(always)] fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if name.len() < 3 { return None; } else if name[0] == b':' { return find_static_pseudo(name, value); }
        let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
        (idx != 0 && eq_bytes(STATIC_TABLE[idx - 1].0, name)).then(|| (idx, if idx == 16 { eq_bytes(value, b"gzip, deflate") } else { value.is_empty() }))
    }
    const STATIC_ARENA_LEN: usize = { let (mut s, mut i) = (0usize, 0usize); while i < STATIC_TABLE.len() { s += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len(); i += 1; } s };
    const STATIC_PACKED: ([u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(u16, u8, u8); 62]) = {
        let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 62], 0usize, 0usize);
        while i < STATIC_TABLE.len() { let (k, v) = STATIC_TABLE[i]; let (mut j, mut m) = (0usize, 0usize); while j < k.len() { buf[off + j] = k[j]; j += 1; } while m < v.len() { buf[off + k.len() + m] = v[m]; m += 1; } let t = k.len() + v.len(); meta[i + 1] = (off as u16, k.len() as u8, t as u8); off += t; i += 1; }
        (buf, meta)
    };
    const STATIC_SPAN_HEADERS: [SpanHeader; 64] = { let (mut h, mut i) = ([SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 64], 0usize); while i < STATIC_TABLE.len() { let (o, nl, t) = STATIC_PACKED.1[i + 1]; h[i] = SpanHeader { name: Span { off: o as u32, len: nl as u32 }, value: Span { off: (o as u32) + (nl as u32), len: (t - nl) as u32 } }; i += 1; } h };
    const PROV_PACK: [u64; 16] = { let (mut t, mut f) = ([0u64; 16], 0usize); while f < 16 { t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48); f += 1; } t };
    const STATIC_PROV_FLAGS: [u8; 64] = { let (mut f, mut i) = ([0u8; 64], 1usize); while i <= STATIC_TABLE.len() { f[i] = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 }; i += 1; } f };
    const STATIC_META_U32: [u32; 64] = {
        let (mut m, mut i) = ([0u32; 64], 1usize);
        while i <= STATIC_TABLE.len() { let ((o, nl, t), rk) = (STATIC_PACKED.1[i], match i { 1 => RK_AUTH, 2 | 3 => RK_METHOD, 4 | 5 => RK_PATH, 6 | 7 => RK_SCHEME, 28 => RK_CL, 8..=14 | 38 | 57 => RK_OTHER, _ => RK_REG }); m[i] = (o as u32) | ((nl as u32) << 12) | ((t as u32) << 18) | ((STATIC_PROV_FLAGS[i] as u32) << 24) | ((rk as u32) << 28); i += 1; }
        m
    };
    #[inline(always)] const fn map_str_err(e: StringCodecError) -> H2Error { match e { StringCodecError::IntegerOverflow => H2Error::IntegerOverflow, StringCodecError::TooLarge => H2Error::HeaderListTooLarge, StringCodecError::InvalidHuffman => H2Error::InvalidHuffman, _ => H2Error::CompressionError } }
    /// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
    #[inline] pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> { let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Overflow => H2Error::IntegerOverflow, _ => H2Error::CompressionError })?; Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n)) }
    /// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
    #[inline(always)] pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) { prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out); }
    #[inline(always)] fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
        let slen = s.len();
        if slen < 127 {
            if use_huffman && slen > 2 {
                let start = out.len(); out.resize(start + slen, 0);
                if let Some(hlen) = huffman_encode_into_slice(s, &mut out[start + 1..]) { out[start] = 0x80 | (hlen as u8); out.truncate(start + 1 + hlen); return; }
                out.push(0); out[start] = slen as u8; out[start + 1..].copy_from_slice(s); return;
            }
            out.reserve(1 + slen); out.push(slen as u8); out.extend_from_slice(s); return;
        }
        encode_string_prefixed_vec(s, 7, 0x80, 0x00, use_huffman, out);
    }
    #[derive(Clone, Debug)] struct DynHashIndex { slots: Vec<u32>, used: usize }
    #[derive(Clone, Copy, Debug, Default)] struct ExactSlot { tag: u32, off: u32, nl_vl: u32, hash: u32 }
    #[derive(Clone, Debug)] struct ExactHashIndex { slots: Vec<ExactSlot>, used: usize }
    /// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction.
    #[derive(Clone, Debug)] pub struct DynamicTable { arena: DynamicArena<u8> }
    /// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
    #[derive(Clone, Debug)] pub struct HeaderBlockScratch { block: FieldBlock, static_headers: [SpanHeader; STATIC_FAST_CAP], static_indices: [u8; STATIC_FAST_CAP], static_len: u8, priority_val: Span, rk_packed: u64, max_name_len: u16, rk_valid: bool, never_indexed_mask: u16 }
    /// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
    #[derive(Clone, Debug)] pub struct HpackDecoder { dynamic: DynamicTable, protocol_max_table_size: usize, required_table_size_update: Option<usize>, has_dyn_priority: bool, huff_cache: Option<Box<HuffCache>> }
    /// RFC 7541 HPACK encoder with compact O(1) open-addressed dynamic-table hash indexing and single-pass Huffman compression.
    #[derive(Clone, Debug)] pub struct HpackEncoder { dynamic: DynamicTable, exact_slots: ExactHashIndex, name_slots: DynHashIndex, last_data_len: usize, use_huffman: bool, announced_size: usize, pending_min_size: Option<usize>, pending_final_size: Option<usize> }
}

impl ExactHashIndex {
    compact_items! {
        #[inline] const fn new() -> Self { Self { slots: Vec::new(), used: 0 } }
        #[inline] fn clear(&mut self) { if self.used > 0 { self.slots.fill(ExactSlot::default()); self.used = 0; } }
        #[cold] #[inline(never)] fn init(&mut self, cap: usize) { self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), ExactSlot::default()); self.used = 0; }
        #[inline(always)] fn insert(&mut self, slot: ExactSlot, dropped: u32, count: u32) -> bool { if self.slots.is_empty() { self.init(HASH_INIT_CAP); } let (mask, mut i) = (self.slots.len() - 1, (slot.hash as usize) & (self.slots.len() - 1)); loop { let cur = self.slots[i].tag; if cur == 0 { self.slots[i] = slot; self.used += 1; return self.used * 4 >= self.slots.len() * 3; } else if cur.wrapping_sub(1).wrapping_sub(dropped) >= count { self.slots[i] = slot; return false; } i = (i + 1) & mask; } }
    }
}

impl DynHashIndex {
    compact_items! {
        #[inline] const fn new() -> Self { Self { slots: Vec::new(), used: 0 } }
        #[inline] fn clear(&mut self) { if self.used > 0 { self.slots.fill(0); self.used = 0; } }
        #[cold] #[inline(never)] fn init(&mut self, cap: usize) { self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), 0); self.used = 0; }
        #[inline(always)] fn insert(&mut self, hash: usize, tag: u32, dropped: u32, count: u32) -> bool { if self.slots.is_empty() { self.init(HASH_INIT_CAP); } let (mask, mut i) = (self.slots.len() - 1, hash & (self.slots.len() - 1)); loop { let cur = self.slots[i]; if cur == 0 { self.slots[i] = tag; self.used += 1; return self.used * 4 >= self.slots.len() * 3; } else if cur.wrapping_sub(1).wrapping_sub(dropped) >= count { self.slots[i] = tag; return false; } i = (i + 1) & mask; } }
    }
}

impl DynamicTable {
    pub_getters! {
        #[inline] const size(&self) -> usize => self.arena.size(), "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] const max_size(&self) -> usize => self.arena.capacity(), "Current maximum byte capacity.";
        #[inline] const len(&self) -> usize => self.arena.len(), "Number of entries currently stored.";
        #[inline] const is_empty(&self) -> bool => self.arena.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }
    compact_items! {
        /// Creates an empty dynamic table with `max_size` bytes.
        #[inline] pub const fn new(max_size: usize) -> Self { Self { arena: DynamicArena::new(max_size) } }
        /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
        #[inline] pub fn set_max_size(&mut self, new_max: usize) { self.arena.set_capacity(new_max); }
        /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
        #[inline] pub fn insert(&mut self, name: &[u8], value: &[u8]) { self.arena.insert(name, value, 0, true); }
        #[inline] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u8) -> Option<u64> { self.arena.insert(name, value, meta, true) }
        /// Looks up a 0-based dynamic entry (`0` is most recently inserted).
        #[inline] pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> { self.arena.get_newest(dyn_index) }
        #[inline(always)] fn get_entry_padded(&self, dyn_index: usize) -> Option<(&[u8], usize, usize, usize, u8)> { let e = self.arena.get_newest_meta(dyn_index)?; Some((self.arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta)) }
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
        /// Creates an empty scratch buffer backed purely by inline storage.
        #[inline] pub const fn new() -> Self { const ZH: SpanHeader = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; Self { block: FieldBlock::new(), static_headers: [ZH; STATIC_FAST_CAP], static_indices: [0; STATIC_FAST_CAP], static_len: 0, priority_val: SPAN_NONE, rk_packed: 0, max_name_len: 0, rk_valid: false, never_indexed_mask: 0 } }
        /// Clears decoded headers while preserving allocated capacity.
        #[inline(always)] pub fn clear(&mut self) { (self.static_len, self.priority_val, self.rk_valid, self.never_indexed_mask) = (0, SPAN_NONE, false, 0); self.block.clear(); }
        #[cold] #[inline(never)] fn materialize_static(&mut self) { let n = self.static_len as usize; if n == 0 { return; } (self.static_len, self.rk_valid, self.never_indexed_mask) = (0, false, 0); self.block.clear(); for i in 0..n { let idx = self.static_indices[i] as usize; let (off, nlen, total) = STATIC_PACKED.1[idx]; self.block.push_packed_pair_padded(&STATIC_PACKED.0, off as usize, total as usize, nlen as usize, STATIC_PROV_FLAGS[idx]); } }
        /// Returns `(name, value)` byte slices for header index `idx`.
        #[inline] pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(idx)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`).
        #[inline] pub fn is_never_indexed(&self, idx: usize) -> bool { self.static_len == 0 && ((idx < 16 && ((self.never_indexed_mask >> idx) & 1) != 0) || self.block.is_never_indexed(idx)) }
        /// Appends a `(name, value)` pair directly into the scratch buffer.
        #[inline(always)] pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> { self.push_raw_prefixed(name, &[], value).map(|_| ()) }
        #[inline(always)] pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
            if self.static_len == 0 { return self.block.validation_provenance(); }
            let mut p = 0u64; for (i, &idx) in self.static_indices[..self.static_len as usize].iter().enumerate() { p |= PROV_PACK[(STATIC_PROV_FLAGS[(idx & 63) as usize] & 0x0F) as usize] << i; }
            ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
        }
        #[inline(always)] pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
            if self.static_len != 0 || !self.rk_valid { return None; }
            let (hdrs, buf, prov, rk_p) = (self.block.headers(), self.block.buffer(), self.block.validation_provenance(), self.rk_packed);
            let n = hdrs.len(); if n < 4 || n > cfg.max_headers || (self.max_name_len as usize) > cfg.max_name || buf.len() > cfg.max_value { return None; }
            let (m_sp, s_sp, a_sp, p_sp, a_i, p_i) = if (rk_p & 0xFFFF) == 0x4321 { let [h0, h1, h2, h3, ..] = hdrs else { return None }; (h0.value, h1.value, h2.value, h3.value, 2usize, 3usize) } else {
                let (mut idx, mut seen, mut p4) = ([0usize; 4], 0u8, (rk_p & 0xFFFF) as u16);
                for i in 0..4 { let r = (p4 & 0xF) as u8; p4 >>= 4; if r == 0 || r > 4 { return None; } let b = 1u8 << (r - 1); if (seen & b) != 0 { return None; } seen |= b; idx[(r - 1) as usize] = i; }
                (hdrs[idx[0]].value, hdrs[idx[1]].value, hdrs[idx[2]].value, hdrs[idx[3]].value, idx[2], idx[3])
            };
            let rest = rk_p >> 16; let cl_idx = if rest == 0 { None } else { let tz = rest.trailing_zeros() & !3; if (rest >> tz) != 5 { return None; } Some(4 + ((tz >> 2) as usize)) };
            let mut reg_mask = ((1u64 << n) - 1) & !0xFu64; if let Some(ci) = cl_idx { reg_mask &= !(1u64 << ci); }
            if (prov.valid_value & reg_mask) != reg_mask || ((prov.valid_pchar >> p_i) & 1) == 0 || (p_sp.len as usize) > cfg.max_target { return None; }
            let path = p_sp.as_slice(buf); if path.first() != Some(&b'/') || path.get(1) == Some(&b'/') || (((prov.valid_pchar >> a_i) & 1) == 0 && !host_valid(a_sp.as_slice(buf))) { return None; }
            let content_length = if let Some(ci) = cl_idx { Some(parse_content_length(hdrs[ci].value.as_slice(buf)).filter(|&v| v <= cfg.max_content_length)?) } else { None };
            Some(BinaryRequestHead { method: m_sp, scheme: Some(s_sp), authority: Some(a_sp), path: Some(p_sp), protocol: None, host: None, priority: None, content_length, regular_start: 4, header_count: n })
        }
        #[inline(always)] pub(crate) const fn priority_value(&self) -> Option<Span> { if self.priority_val.off == u32::MAX { None } else { Some(self.priority_val) } }
        #[inline] pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> { if self.static_len != 0 { self.materialize_static(); } self.rk_valid = false; ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge); Ok(self.block.push_prefixed(name, val_prefix, value)) }
        #[inline] pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> { if self.static_len != 0 { self.materialize_static(); } self.rk_valid = false; ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge); Ok(self.block.push_lower_name(name, value)) }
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
        #[inline] pub const fn new(protocol_max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: None, has_dyn_priority: false, huff_cache: None } }
        /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced.
        #[inline] pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
            self.protocol_max_table_size = max_size;
            if max_size < self.dynamic.max_size() { self.dynamic.set_max_size(max_size); self.required_table_size_update = Some(self.required_table_size_update.map_or(max_size, |m| m.min(max_size))); }
            else if let Some(req) = self.required_table_size_update { self.required_table_size_update = Some(req.min(max_size)); }
        }
        #[inline] pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) { self.protocol_max_table_size = self.protocol_max_table_size.max(max_size); if max_size > self.dynamic.max_size() { self.dynamic.set_max_size(max_size); } }
        #[cold] #[inline(never)] fn alloc_huff_cache(slot: &mut Option<Box<HuffCache>>) -> &mut HuffCache { slot.insert(alloc::vec![EMPTY_HUFF_SLOT; HUFF_SLOTS].into_boxed_slice().try_into().ok().unwrap()) }
        #[cold] #[inline(never)] fn huff_decode_slow(cache: Option<(&mut HuffCache, usize)>, raw: &[u8], dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize, check_host: bool) -> Result<Option<(usize, u8)>, H2Error> {
            let (dlen, mut flags) = match huffman_decode_into_slice_checked(raw, &mut dst[buf_len..FIELD_BLOCK_INLINE_BUF]) { Ok(v) => v, Err(HuffmanError::OutputTooLarge) => return Ok(None), Err(HuffmanError::InvalidCode) => return Err(H2Error::InvalidHuffman) };
            if check_host && host_valid(&dst[buf_len..buf_len + dlen]) { flags |= HF_HOST; }
            if let Some((c, idx)) = cache && dlen <= 64 { let s = &mut c[idx]; (s.raw_len, s.dec_len, s.flags) = (raw.len() as u8, dlen as u8, flags); s.raw[..raw.len()].copy_from_slice(raw); s.dec[..dlen].copy_from_slice(&dst[buf_len..buf_len + dlen]); }
            Ok(Some((dlen, flags)))
        }
        #[inline(always)] fn huff_decode_cached(huff_cache: &mut Option<Box<HuffCache>>, raw: &[u8], dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize, check_host: bool) -> Result<Option<(usize, u8)>, H2Error> {
            let rlen = raw.len();
            if rlen <= HUFF_RAW_MAX {
                let cache = match huff_cache.as_deref_mut() { Some(c) => c, None => Self::alloc_huff_cache(huff_cache) };
                let idx = huff_idx(raw); let s = &cache[idx];
                if s.raw_len as usize == rlen && eq_bytes_eq_len(&s.raw[..rlen], raw) {
                    let dlen = s.dec_len as usize; if buf_len + dlen > FIELD_BLOCK_INLINE_BUF { return Ok(None); }
                    dst[buf_len..buf_len + 32].copy_from_slice(&s.dec[..32]); if dlen > 32 { dst[buf_len + 32..buf_len + 64].copy_from_slice(&s.dec[32..64]); }
                    return Ok(Some((dlen, s.flags)));
                }
                return Self::huff_decode_slow(Some((cache, idx)), raw, dst, buf_len, check_host);
            }
            Self::huff_decode_slow(None, raw, dst, buf_len, check_host)
        }
        #[inline(always)] fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (padded, off, total, nlen, meta) = if index <= STATIC_TABLE.len() { let m = STATIC_META_U32[index]; (&STATIC_PACKED.0[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8) } else { self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)? };
            *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
            scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
            if self.has_dyn_priority && (meta & DYN_META_IS_PRIORITY) != 0 && scratch.priority_val.off == u32::MAX && let Some(h) = scratch.block.headers().last() { scratch.priority_val = h.value; } Ok(())
        }
        /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
        #[inline(always)] pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
            let max_list = max_header_list_size.min(u32::MAX as usize);
            if self.required_table_size_update.is_none() & self.dynamic.is_empty() & !block.is_empty() & (block.len() <= STATIC_FAST_CAP) & (max_list >= STATIC_FAST_CAP * 60) {
                let mut ok = true;
                for ((dst_h, dst_i), &b) in scratch.static_headers.iter_mut().zip(&mut scratch.static_indices).zip(block) {
                    let idx0 = b.wrapping_sub(0x81); ok &= idx0 < 61; (*dst_h, *dst_i) = (STATIC_SPAN_HEADERS[(idx0 & 63) as usize], idx0.wrapping_add(1));
                }
                if ok { (scratch.static_len, scratch.priority_val, scratch.rk_valid, scratch.never_indexed_mask) = (block.len() as u8, SPAN_NONE, false, 0); return Ok(()); }
            }
            scratch.clear(); self.decode_loop(block, max_list, scratch)
        }
        #[cold] #[inline(never)] fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
            let (mut pos, mut updates) = (0usize, 0u8);
            while pos < block.len() && (block[pos] & 0xE0) == 0x20 {
                updates += 1; ensure!(updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?; pos += n; ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max); if self.required_table_size_update.is_some_and(|req| new_max <= req) { self.required_table_size_update = None; }
            }
            ensure!(self.required_table_size_update.is_none(), H2Error::InvalidDynamicTableSizeUpdate); Ok(pos)
        }
        #[cold] #[inline(never)] fn insert_dyn_cold(dynamic: &mut DynamicTable, has_dyn_priority: &mut bool, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
            let ((name_prov, vf, name_known, is_prio), mut rk, (nb, vb)) = (((packed & 0xFF) as u8, ((packed >> 8) & 0xFF) as u8, (packed & (1 << 16)) != 0, (packed & (1 << 17)) != 0), ((packed >> 20) & 7) as u8, (name_span.as_slice(buf), val_span.as_slice(buf)));
            let (nc, nf) = if name_known { ((name_prov & PROV_VALID_NAME) != 0, (name_prov & PROV_NON_FORBIDDEN) != 0) } else {
                let c = (name_prov & PROV_VALID_NAME) != 0 || is_valid_strict_header_name(nb);
                let f = (name_prov & PROV_NON_FORBIDDEN) != 0 || (c && nb != b"te" && !is_forbidden_header_name(nb));
                if !c && nb == b":path" { rk = RK_PATH; } else if !c && nb == b":authority" { rk = RK_AUTH; } else if c && f { rk = if nb.len() == 4 && nb == b"host" { RK_OTHER } else if nb.len() == 14 && nb == b"content-length" { RK_CL } else { RK_REG }; }
                (c, f)
            };
            let (vc, pc) = ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_valid_strict_header_value(vb), if rk == RK_AUTH { (vf & HF_HOST) != 0 || host_valid(vb) } else { (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (rk == RK_PATH && is_valid_strict_pchar(vb)) });
            if is_prio { *has_dyn_priority = true; }
            let meta = u8::from(nc) | (u8::from(vc) << 1) | (u8::from(nf) << 2) | (u8::from(pc) << 3) | ((rk & 7) << 4) | (u8::from(is_prio) << 7);
            if val_span.off == name_span.off + name_span.len { let s = name_span.off as usize; dynamic.arena.insert_packed(&buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta, true); }
            else { dynamic.insert_with_meta(nb, vb, meta); }
        }
        #[inline(never)] fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (mut pos, mut list_size, mut rk_packed, mut max_nl) = (if self.required_table_size_update.is_some() || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) { self.decode_leading_size_updates(block)? } else { 0 }, 0usize, 0u64, 0u16);
            let (mut bpos, mut hpos, mut prov) = (0usize, 0usize, 0u64);
            if !self.has_dyn_priority && pos < block.len() && block[pos] > 0x80 && block[pos] < 0xFF && let Some(parts) = scratch.block.inline_parts_mut() {
                let (ibuf, ibuf_len, ihdrs, ihdr_len, iprov) = (parts.buf, parts.buf_len, parts.headers, parts.hdr_len, parts.prov_packed);
                let (entries, dyn_buf, head, count) = self.dynamic.arena.ring_parts();
                let (mask, top, fast_budget) = (entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1), FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD <= max_list);
                while pos < block.len() && hpos < 16 {
                    let bx = block[pos]; if bx <= 0x80 || bx == 0xFF { break; }
                    let idx = (bx & 0x7F) as usize;
                    let (total, nlen, flags, rk) = if idx <= STATIC_TABLE.len() {
                        let m = STATIC_META_U32[idx]; let total = ((m >> 18) & 0x3F) as usize; if total > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                        if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                        let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]);
                        (total, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8)
                    } else {
                        let dyn_idx = idx - STATIC_TABLE.len() - 1; ensure!(dyn_idx < count, H2Error::InvalidTableIndex);
                        let e = entries[top.wrapping_sub(dyn_idx) & mask]; let total = (e.name_len + e.val_len) as usize; if total > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                        if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                        let o = e.off as usize; copy_short_padded(ibuf, bpos, dyn_buf, o, total);
                        (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                    };
                    ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                    prov |= PROV_PACK[(flags & 0x0F) as usize] << hpos; rk_packed |= (rk as u64) << (hpos * 4); max_nl = max_nl.max(nlen as u16); bpos += total; hpos += 1; pos += 1;
                }
                if fast_budget { list_size = bpos + hpos * HPACK_ENTRY_OVERHEAD; }
                (*ibuf_len, *ihdr_len, *iprov) = (bpos, hpos, prov);
                if pos == block.len() { (scratch.rk_packed, scratch.max_name_len, scratch.rk_valid) = (rk_packed, max_nl, true); return Ok(()); }
            }
            if !self.has_dyn_priority && max_list >= FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD { return self.decode_literals_inline(block, (pos, bpos, hpos), (prov, rk_packed, max_nl), max_list, scratch); }
            self.decode_loop_slow(block, (pos, list_size, max_list), scratch)
        }
        #[inline(never)] fn decode_literals_inline(&mut self, block: &[u8], (mut pos, mut bpos, mut hpos): (usize, usize, usize), (mut prov, mut rk_packed, mut max_nl): (u64, u64, u16), max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            const FORBIDDEN_FIRST: u32 = (1 << (b'c' - b'a')) | (1 << (b'k' - b'a')) | (1 << (b'p' - b'a')) | (1 << (b't' - b'a')) | (1 << (b'u' - b'a'));
            let Some(parts) = scratch.block.inline_parts_mut() else { return self.decode_loop_slow(block, (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list), scratch); };
            let (ibuf, ibuf_len, ihdrs, ihdr_len, iprov) = (parts.buf, parts.buf_len, parts.headers, parts.hdr_len, parts.prov_packed);
            let Self { dynamic, huff_cache, has_dyn_priority, .. } = self;
            let (mut ni_mask, mut prio_val) = (0u16, SPAN_NONE);
            while pos < block.len() && hpos < 16 {
                let b = block[pos];
                if (b & 0x80) != 0 {
                    if b == 0x80 || b == 0xFF { break; }
                    let idx = (b & 0x7F) as usize;
                    let (total, nlen, flags, rk) = if idx <= STATIC_TABLE.len() {
                        let m = STATIC_META_U32[idx]; let total = ((m >> 18) & 0x3F) as usize; if total > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                        let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]);
                        (total, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8)
                    } else {
                        let (padded, off, total, nl, meta) = dynamic.get_entry_padded(idx - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                        if total > FIELD_BLOCK_INLINE_BUF - bpos { break; } copy_short_padded(ibuf, bpos, padded, off, total);
                        (total, nl, meta & 0x0F, (meta >> 4) & 7)
                    };
                    ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                    prov |= PROV_PACK[(flags & 0x0F) as usize] << hpos; rk_packed |= (rk as u64) << (hpos * 4); max_nl = max_nl.max(nlen as u16); bpos += total; hpos += 1; pos += 1; continue;
                }
                ensure!((b & 0xE0) != 0x20, H2Error::InvalidDynamicTableSizeUpdate);
                let (prefix_bits, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
                let low = b & mask;
                let (index, n_idx) = if low < mask { (low as usize, 1usize) } else if let Some(&b1) = block.get(pos + 1) { if b1 < 0x80 { ((mask as usize) + (b1 as usize), 2usize) } else { decode_int_cold(&block[pos..], prefix_bits)? } } else { return Err(H2Error::CompressionError); };
                let (name_off, nlen, name_prov, name_known, rk, is_prio, n_name) = if index != 0 && index <= STATIC_TABLE.len() {
                    let m = STATIC_META_U32[index]; let nl = ((m >> 12) & 0x3F) as usize; if nl > FIELD_BLOCK_INLINE_BUF - bpos { break; }
                    let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]); let raw_rk = ((m >> 28) & 7) as u8;
                    (bpos, nl, ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false, 0usize)
                } else if index == 0 {
                    let (il, rl, is_huff) = split_hpack_str(&block[pos + n_idx..])?;
                    let (dlen, nf) = if !is_huff { if rl > FIELD_BLOCK_INLINE_BUF - bpos { break; } ibuf[bpos..bpos + rl].copy_from_slice(&block[pos + n_idx + il..pos + n_idx + il + rl]); (rl, 0u8) }
                        else if rl == 0 { (0, 0) } else { let Some(res) = Self::huff_decode_cached(huff_cache, &block[pos + n_idx + il..pos + n_idx + il + rl], ibuf, bpos, false)? else { break }; res };
                    let (nb, clean_n) = (&ibuf[bpos..bpos + dlen], (nf & HUFF_FLAG_CLEAN_NAME) != 0);
                    let non_forb = clean_n && dlen > 0 && { let f = nb[0].wrapping_sub(b'a'); (f >= 26 || (FORBIDDEN_FIRST & (1u32 << f)) == 0) || (nb != b"te" && !is_forbidden_header_name(nb)) };
                    let rk = if non_forb { if dlen == 4 && nb == b"host" { RK_OTHER } else if dlen == 14 && nb == b"content-length" { RK_CL } else { RK_REG } } else { RK_OTHER };
                    (bpos, dlen, u8::from(clean_n) | (u8::from(non_forb) << 2), clean_n, rk, dlen == 8 && nb == b"priority", il + rl)
                } else {
                    let (padded, off, _, nl, meta) = dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                    if nl > FIELD_BLOCK_INLINE_BUF - bpos { break; } copy_short_padded(ibuf, bpos, padded, off, nl);
                    (bpos, nl, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0, 0usize)
                };
                let vpos = pos + n_idx + n_name; let (il_v, rl_v, v_huff) = split_hpack_str(&block[vpos..])?; let vstart = name_off + nlen;
                let (vlen, vf) = if !v_huff { if rl_v > FIELD_BLOCK_INLINE_BUF - vstart { break; } ibuf[vstart..vstart + rl_v].copy_from_slice(&block[vpos + il_v..vpos + il_v + rl_v]); (rl_v, 0u8) }
                    else if rl_v == 0 { (0, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR) } else { let Some(res) = Self::huff_decode_cached(huff_cache, &block[vpos + il_v..vpos + il_v + rl_v], ibuf, vstart, rk == RK_AUTH)? else { break }; res };
                let (name_span, val_span) = (Span { off: name_off as u32, len: nlen as u32 }, Span { off: vstart as u32, len: vlen as u32 });
                ihdrs[hpos] = SpanHeader { name: name_span, value: val_span };
                let flags = name_prov | ((vf & 1) << 1) | if rk == RK_AUTH { (vf & HF_HOST) >> 4 } else { (vf & 4) << 1 };
                prov |= PROV_PACK[(flags & 0x0F) as usize] << hpos; rk_packed |= (rk as u64) << (hpos * 4); max_nl = max_nl.max(nlen as u16); ni_mask |= ((mode & 1) as u16) << hpos;
                if is_prio && prio_val.off == u32::MAX { prio_val = val_span; }
                bpos = vstart + vlen; hpos += 1; pos = vpos + il_v + rl_v;
                if mode == 2 {
                    if name_known {
                        let meta_prov = if v_huff { flags & 0x0F } else { let vb = &ibuf[vstart..bpos]; (name_prov | (u8::from(is_valid_strict_header_value(vb)) << 1) | (u8::from(if rk == RK_AUTH { host_valid(vb) } else { rk == RK_PATH && is_valid_strict_pchar(vb) }) << 3)) & 0x0F };
                        if is_prio { *has_dyn_priority = true; }
                        dynamic.arena.insert_packed(&ibuf[name_off..bpos], nlen, meta_prov | ((rk & 7) << 4) | (u8::from(is_prio) << 7), true);
                    } else { Self::insert_dyn_cold(dynamic, has_dyn_priority, ibuf, name_span, val_span, (name_prov as u32) | ((vf as u32) << 8) | (u32::from(is_prio) << 17) | ((rk as u32) << 20)); }
                }
            }
            (*ibuf_len, *ihdr_len, *iprov) = (bpos, hpos, prov); (scratch.never_indexed_mask, scratch.priority_val) = (ni_mask, prio_val);
            if pos == block.len() { (scratch.rk_packed, scratch.max_name_len, scratch.rk_valid) = (rk_packed, max_nl, true); return Ok(()); }
            self.decode_loop_slow(block, (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list), scratch)
        }
        #[cold] #[inline(never)] fn decode_loop_slow(&mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            while pos < block.len() {
                let b = block[pos];
                if (b & 0x80) != 0 {
                    ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                    let (index, n) = if b < 0xFF { ((b & 0x7F) as usize, 1) } else { decode_int(&block[pos..], 7)? }; pos += n;
                    self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?; continue;
                }
                ensure!((b & 0xE0) != 0x20, H2Error::InvalidDynamicTableSizeUpdate);
                let (prefix_bits, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
                let low = b & mask; let index = if low < mask { pos += 1; low as usize } else { let (idx, n) = decode_int(&block[pos..], prefix_bits)?; pos += n; idx };
                let rem_budget = max_list.saturating_sub(list_size); ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge); let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
                let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_TABLE.len() {
                    let m = STATIC_META_U32[index]; let nl = ((m >> 12) & 0x3F) as usize; ensure!(nl <= max_kv, H2Error::HeaderListTooLarge); let raw_rk = ((m >> 28) & 7) as u8;
                    (scratch.block.append_bytes_padded(&STATIC_PACKED.0, (m & 0xFFF) as usize, nl), ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
                } else if index == 0 {
                    let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?; pos += n;
                    let (nb, clean_n) = (span.as_slice(scratch.block.buffer()), (nf & HUFF_FLAG_CLEAN_NAME) != 0);
                    let non_forb = clean_n && nb != b"te" && !is_forbidden_header_name(nb);
                    let rk = if non_forb { if nb.len() == 4 && nb == b"host" { RK_OTHER } else if nb.len() == 14 && nb == b"content-length" { RK_CL } else { RK_REG } } else { RK_OTHER };
                    (span, u8::from(clean_n) | (u8::from(non_forb) << 2), clean_n, rk, span.len == 8 && nb == b"priority")
                } else {
                    let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?; ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge);
                    (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
                };
                let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?; pos += n;
                list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
                scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, (vf & HUFF_FLAG_CLEAN_VALUE) != 0, (name_prov & PROV_NON_FORBIDDEN) != 0, (vf & HUFF_FLAG_CLEAN_PCHAR) != 0, (mode & 1) != 0);
                if is_prio && scratch.priority_val.off == u32::MAX { scratch.priority_val = val_span; }
                if mode == 2 { Self::insert_dyn_cold(&mut self.dynamic, &mut self.has_dyn_priority, scratch.block.buffer(), name_span, val_span, (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20)); }
            }
            scratch.rk_valid = false; Ok(())
        }
    }
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! { #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table."; }
    compact_items! {
        /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
        #[inline] pub const fn new(max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(max_table_size), exact_slots: ExactHashIndex::new(), name_slots: DynHashIndex::new(), last_data_len: 0, use_huffman: true, announced_size: max_table_size, pending_min_size: None, pending_final_size: None } }
        /// Enables or disables automatic Huffman encoding of string literals.
        #[inline] pub fn set_use_huffman(&mut self, use_huffman: bool) { self.use_huffman = use_huffman; }
        /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
        pub fn set_max_table_size(&mut self, new_max: usize) { if new_max != self.dynamic.max_size() || new_max < self.announced_size || self.pending_min_size.is_some() { self.queue_size_update(new_max); } }
        #[inline] pub(crate) fn queue_size_update(&mut self, new_max: usize) { self.dynamic.set_max_size(new_max); if self.dynamic.is_empty() { self.exact_slots.clear(); self.name_slots.clear(); self.last_data_len = 0; } (self.pending_min_size, self.pending_final_size) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max)); }
        #[inline] pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) { if let Some(m) = self.pending_min_size { encode_int(m, 5, 0x20, out); if let Some(f) = self.pending_final_size && f != m { encode_int(f, 5, 0x20, out); } } }
        #[inline] pub(crate) fn commit_pending_size_updates(&mut self) { if let Some(m) = self.pending_min_size.take() { self.announced_size = self.pending_final_size.take().unwrap_or(m); } }
        #[inline] fn encode_header_stateless(&self, name: &[u8], value: &[u8], mode: IndexingMode, dyn_active: bool, out: &mut Vec<u8>) {
            let buf = self.dynamic.arena.buffer();
            match mode {
                IndexingMode::Indexed => match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => { if dyn_active && let Some(didx) = self.find_dyn_exact(buf, fast_hash_pair(name, value) as usize, idx as u8, name, value) { encode_int(didx, 7, 0x80, out); return; } encode_int(idx, 4, if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10 } else { 0x00 }, out); encode_string(value, self.use_huffman, out); }
                    None => { if is_sensitive_header(name) { self.encode_literal_no_index(name, value, 0x10, out); return; } let nidx = if dyn_active { if let Some(didx) = self.find_dyn_exact(buf, fast_hash_pair(name, value) as usize, 0, name, value) { encode_int(didx, 7, 0x80, out); return; } self.find_dyn_name(fast_hash_slice(name) as usize, name).unwrap_or(0) } else { 0 }; encode_int(nidx, 4, 0x00, out); if nidx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out); }
                },
                IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, if is_sensitive_header(name) { 0x10 } else { 0x00 }, out),
                IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
            }
        }
        #[cold] #[inline(never)] pub(crate) fn encode_into_stateless(&self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) { self.peek_pending_size_updates(out); let d = !self.dynamic.is_empty(); for &(n, v) in headers { self.encode_header_stateless(n, v, IndexingMode::Indexed, d, out); } }
        #[cold] #[inline(never)] pub(crate) fn encode_headers_with_modes_stateless(&self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) { self.peek_pending_size_updates(out); let d = !self.dynamic.is_empty(); for &(n, v, m) in headers { self.encode_header_stateless(n, v, m, d, out); } }
        #[cold] #[inline(never)] fn rebuild_indexes(&mut self) {
            let (count, inserted, dropped) = (self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count());
            let need = (count * 2).max(HASH_INIT_CAP).next_power_of_two();
            self.exact_slots.slots.clear(); self.exact_slots.init(need); self.name_slots.slots.clear(); self.name_slots.init(need); self.last_data_len = self.dynamic.arena.buffer().len();
            for rel in 0..count {
                if let Some((name, val)) = self.dynamic.get(rel) && let Some(e) = self.dynamic.arena.get_newest_meta(rel) {
                    let tag = (inserted - rel as u64) as u32;
                    if name.len() <= u16::MAX as usize && val.len() <= u16::MAX as usize { self.exact_slots.insert(ExactSlot { tag, off: e.off, nl_vl: (name.len() as u32) | ((val.len() as u32) << 16), hash: fast_hash_pair(name, val) as u32 }, dropped as u32, count as u32); }
                    if e.meta == 0 { self.name_slots.insert(fast_hash_slice(name) as usize, tag, dropped as u32, count as u32); }
                }
            }
        }
        #[inline(always)] fn find_dyn_exact(&self, buf: &[u8], he: usize, _static_idx: u8, name: &[u8], value: &[u8]) -> Option<usize> {
            let slots = self.exact_slots.slots.as_slice(); if slots.is_empty() || name.len() > u16::MAX as usize || value.len() > u16::MAX as usize { return None; }
            let (mask, dropped, count, inserted) = (slots.len() - 1, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32, self.dynamic.arena.insert_count() as u32);
            let (h32, want_nl_vl, nl, vl, mut i) = (he as u32, (name.len() as u32) | ((value.len() as u32) << 16), name.len(), value.len(), he & mask);
            loop {
                let s = slots[i]; if s.tag == 0 { return None; }
                if s.hash == h32 && s.nl_vl == want_nl_vl && s.tag.wrapping_sub(1).wrapping_sub(dropped) < count { let e = &buf[s.off as usize..s.off as usize + nl + vl]; if eq_bytes_eq_len(&e[nl..], value) && eq_bytes_eq_len(&e[..nl], name) { return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(s.tag)) as usize); } }
                i = (i + 1) & mask;
            }
        }
        #[inline] fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
            let slots = self.name_slots.slots.as_slice(); if slots.is_empty() { return None; }
            let (buf, (entries, head, count), mask) = (self.dynamic.arena.buffer(), self.dynamic.arena.entry_ring_parts(), slots.len() - 1);
            let (emask, dropped, inserted, mut i) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32, h_name & mask);
            loop {
                let tag = slots[i]; if tag == 0 { return None; }
                let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
                if rel < count { let e = entries[head.wrapping_add(rel) & emask]; if e.meta == 0 && (e.name_len as usize) == name.len() && &buf[e.off as usize..e.off as usize + name.len()] == name { return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(tag)) as usize); } }
                i = (i + 1) & mask;
            }
        }
        #[inline] fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
            if self.dynamic.max_size() == 0 { return; } let prev_dl = self.last_data_len;
            let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else { if self.dynamic.is_empty() { self.exact_slots.clear(); self.name_slots.clear(); self.last_data_len = 0; } return; };
            let (tag, dropped, count, new_off) = ((abs + 1) as u32, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32, self.dynamic.arena.get_newest_meta(0).map_or(0, |e| e.off));
            self.last_data_len = self.dynamic.arena.buffer().len(); if tag == 0 || (new_off as usize) != prev_dl { self.rebuild_indexes(); return; }
            let mut need_rebuild = name.len() <= u16::MAX as usize && value.len() <= u16::MAX as usize && self.exact_slots.insert(ExactSlot { tag, off: new_off, nl_vl: (name.len() as u32) | ((value.len() as u32) << 16), hash: h_exact as u32 }, dropped, count);
            if static_idx == 0 { need_rebuild |= self.name_slots.insert(h_name, tag, dropped, count); }
            if need_rebuild { self.rebuild_indexes(); }
        }
        #[inline(never)] fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(usize, usize)>, out: &mut Vec<u8>) {
            let (sens, vol, max_sz) = ((static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0) || (static_idx == 0 && is_sensitive_header(name)), static_idx != 0 && ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0, self.dynamic.max_size());
            let can_index = !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            if sens { encode_int(name_idx, 4, 0x10, out); } else if !can_index { encode_int(name_idx, 4, 0x00, out); } else { encode_int(name_idx, 6, 0x40, out); }
            if name_idx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out);
            if can_index { let (hn, he) = hashes.unwrap_or_else(|| (if static_idx != 0 { 0 } else { fast_hash_slice(name) as usize }, fast_hash_pair(name, value) as usize)); self.insert_dyn(hn, he, static_idx, name, value); }
        }
        #[cold] #[inline(never)] fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) { self.peek_pending_size_updates(out); self.commit_pending_size_updates(); }
        #[inline] fn encode_literal_no_index(&self, name: &[u8], value: &[u8], prefix_mask: u8, out: &mut Vec<u8>) { let nidx = find_static(name, value).map(|(i, _)| i).or_else(|| (!self.dynamic.is_empty()).then(|| self.find_dyn_name(fast_hash_slice(name) as usize, name)).flatten()).unwrap_or(0); encode_int(nidx, 4, prefix_mask, out); if nidx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out); }
        #[inline(always)] fn encode_indexed_header(&mut self, name: &[u8], value: &[u8], dyn_active: bool, out: &mut Vec<u8>) {
            match find_static(name, value) {
                Some((idx, true)) => out.push(0x80 | (idx as u8)),
                Some((idx, false)) if dyn_active => { let he = fast_hash_pair(name, value) as usize; if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, idx as u8, name, value) { encode_int(didx, 7, 0x80, out); return; } self.encode_literal_field(idx, idx as u8, name, value, Some((0, he)), out); }
                Some((idx, false)) => self.encode_literal_field(idx, idx as u8, name, value, None, out),
                None if dyn_active => { let he = fast_hash_pair(name, value) as usize; if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, 0, name, value) { encode_int(didx, 7, 0x80, out); return; } let hn = fast_hash_slice(name) as usize; self.encode_literal_field(self.find_dyn_name(hn, name).unwrap_or(0), 0, name, value, Some((hn, he)), out); }
                None => self.encode_literal_field(0, 0, name, value, None, out),
            }
        }
        #[inline(never)] fn encode_no_dyn<const HUFF: bool>(headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            for &(name, value) in headers {
                match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => { let p = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10u8 } else { 0x00 }; if idx < 15 { out.push(p | (idx as u8)); } else { out.extend_from_slice(&[p | 0x0F, (idx - 15) as u8]); } encode_string(value, HUFF, out); }
                    None => { out.push(if is_sensitive_header(name) { 0x10 } else { 0x00 }); encode_string(name, HUFF, out); encode_string(value, HUFF, out); }
                }
            }
        }
        #[cold] #[inline(never)] fn encode_warm_dyn_tail(&mut self, mut rest: &[(&[u8], &[u8])], miss_he: Option<usize>, out: &mut Vec<u8>) {
            if let Some(he) = miss_he && let Some((&(n, v), tail)) = rest.split_first() {
                match find_static(n, v) { Some((idx, true)) => out.push(0x80 | (idx as u8)), Some((idx, false)) => self.encode_literal_field(idx, idx as u8, n, v, Some((0, he)), out), None => { let hn = fast_hash_slice(n) as usize; self.encode_literal_field(self.find_dyn_name(hn, n).unwrap_or(0), 0, n, v, Some((hn, he)), out); } }
                rest = tail;
            }
            for &(n, v) in rest { self.encode_indexed_header(n, v, true, out); }
        }
        #[inline(never)] fn encode_warm_dyn(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            if self.exact_slots.slots.is_empty() { self.encode_warm_dyn_tail(headers, None, out); return; }
            let (buf, mut fast, mut flen, mut miss_he) = (self.dynamic.arena.buffer(), [0u8; 32], 0usize, None);
            for &(n, v) in headers {
                if flen == fast.len() { break; }
                let byte = if let Some(b) = find_static_exact_warm(n, v) { b } else { let he = fast_hash_pair(n, v) as usize; match self.find_dyn_exact(buf, he, 0, n, v) { Some(didx) if didx < 127 => 0x80 | (didx as u8), Some(_) => break, None => { miss_he = Some(he); break; } } };
                fast[flen] = byte; flen += 1;
            }
            if flen > 0 { out.extend_from_slice(&fast[..flen]); }
            if flen < headers.len() { self.encode_warm_dyn_tail(&headers[flen..], miss_he, out); }
        }
        #[inline] pub(crate) fn try_encode_warm_indexed(&self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
            if self.pending_min_size.is_some() || self.dynamic.is_empty() || headers.len() > dst.len() { return None; }
            let buf = self.dynamic.arena.buffer();
            for (i, &(n, v)) in headers.iter().enumerate() { dst[i] = if let Some(b) = find_static_exact_warm(n, v) { b } else { match self.find_dyn_exact(buf, fast_hash_pair(n, v) as usize, 0, n, v) { Some(didx) if didx < 127 => 0x80 | (didx as u8), _ => return None } }; }
            Some(headers.len())
        }
        /// Encodes a slice of `(name, value)` header pairs into `out`.
        pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); }
            if self.dynamic.max_size() == 0 { out.reserve(headers.len() * 2); if self.use_huffman { Self::encode_no_dyn::<true>(headers, out); } else { Self::encode_no_dyn::<false>(headers, out); } return; }
            if !self.dynamic.is_empty() { self.encode_warm_dyn(headers, out); return; }
            out.reserve(headers.len() * 2); let mut dyn_active = false;
            for &(n, v) in headers { self.encode_indexed_header(n, v, dyn_active, out); if !dyn_active { dyn_active = !self.dynamic.is_empty(); } }
        }
        /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
        #[inline] pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) { self.encode_headers_with_modes(&[(name, value, mode)], out); }
        /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
        pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
            if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); }
            out.reserve(headers.len()); let mut dyn_active = !self.dynamic.is_empty();
            for &(name, value, mode) in headers { match mode { IndexingMode::Indexed => { self.encode_indexed_header(name, value, dyn_active, out); dyn_active = !self.dynamic.is_empty(); } IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, if is_sensitive_header(name) { 0x10 } else { 0x00 }, out), IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out) } }
        }
        /// Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first.
        #[inline] pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) { if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); } self.encode_literal_no_index(name, value, 0x10, out); }
    }
}
