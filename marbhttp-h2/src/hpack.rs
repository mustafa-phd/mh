//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table backed by `marbhttp-header-secure`.

use crate::{error::H2Error, sched::next_seed32};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::{
    binary_http::{
        copy_short_inline, copy_short_padded, encode_string_prefixed, eq_bytes_swar, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_sensitive_header, is_valid_strict_header_name,
        is_valid_strict_header_value, is_valid_strict_pchar, BinaryRequestHead, DynamicArena, FieldBlock, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS,
        FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, huffman_encode_into_slice, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    parse_content_length,
    prefixed_int::{self, PrefixedIntError},
    ByteSink, Header as SpanHeader, SecureConfig, SinkOverflow, SliceSink, Span,
};

pub_consts! {
    "Per-entry RFC 7541 §4.1 overhead in bytes." => HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes)." => DEFAULT_HEADER_TABLE_SIZE: usize = 4096;
}

macro_rules! static_tbl { ($($k:literal => $v:literal;)*) => { [$(($k, $v),)*] }; }

const STATIC_RAW: [(&[u8], &[u8]); 61] = static_tbl! {
    b":authority" => b""; b":method" => b"GET"; b":method" => b"POST"; b":path" => b"/"; b":path" => b"/index.html"; b":scheme" => b"http"; b":scheme" => b"https"; b":status" => b"200"; b":status" => b"204";
    b":status" => b"206"; b":status" => b"304"; b":status" => b"400"; b":status" => b"404"; b":status" => b"500"; b"accept-charset" => b""; b"accept-encoding" => b"gzip, deflate"; b"accept-language" => b"";
    b"accept-ranges" => b""; b"accept" => b""; b"access-control-allow-origin" => b""; b"age" => b""; b"allow" => b""; b"authorization" => b""; b"cache-control" => b""; b"content-disposition" => b"";
    b"content-encoding" => b""; b"content-language" => b""; b"content-length" => b""; b"content-location" => b""; b"content-range" => b""; b"content-type" => b""; b"cookie" => b""; b"date" => b"";
    b"etag" => b""; b"expect" => b""; b"expires" => b""; b"from" => b""; b"host" => b""; b"if-match" => b""; b"if-modified-since" => b""; b"if-none-match" => b""; b"if-range" => b"";
    b"if-unmodified-since" => b""; b"last-modified" => b""; b"link" => b""; b"location" => b""; b"max-forwards" => b""; b"proxy-authenticate" => b""; b"proxy-authorization" => b""; b"range" => b"";
    b"referer" => b""; b"refresh" => b""; b"retry-after" => b""; b"server" => b""; b"set-cookie" => b""; b"strict-transport-security" => b""; b"transfer-encoding" => b""; b"user-agent" => b"";
    b"vary" => b""; b"via" => b""; b"www-authenticate" => b"";
};

const STATIC_ARENA_LEN: usize = {
    let (mut s, mut i) = (0usize, 0usize);
    while i < STATIC_RAW.len() {
        s += STATIC_RAW[i].0.len() + STATIC_RAW[i].1.len();
        i += 1;
    }
    s
};
const STATIC_PACKED_INIT: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = {
    let (mut buf, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], 0usize, 0usize);
    while i < STATIC_RAW.len() {
        let (k, v) = STATIC_RAW[i];
        let (mut j, mut m) = (0usize, 0usize);
        while j < k.len() {
            buf[off + j] = k[j];
            j += 1;
        }
        while m < v.len() {
            buf[off + k.len() + m] = v[m];
            m += 1;
        }
        off += k.len() + v.len();
        i += 1;
    }
    buf
};
static STATIC_PACKED_BUF: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = STATIC_PACKED_INIT;
const STATIC_META_INIT: [u32; 64] = {
    let (mut m, mut off, mut i) = ([0u32; 64], 0usize, 1usize);
    while i <= STATIC_RAW.len() {
        let (k, v) = STATIC_RAW[i - 1];
        let (nl, t) = (k.len(), k.len() + v.len());
        let pf = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 };
        let rk = match i {
            1 => RK_AUTH,
            2 | 3 => RK_METHOD,
            4 | 5 => RK_PATH,
            6 | 7 => RK_SCHEME,
            28 => RK_CL,
            8..=14 | 38 | 57 => RK_OTHER,
            _ => RK_REG,
        };
        m[i] = (off as u32) | ((nl as u32) << 12) | ((t as u32) << 18) | ((pf as u32) << 24) | ((rk as u32) << 28);
        off += t;
        i += 1;
    }
    m
};
static STATIC_META_U32: [u32; 64] = STATIC_META_INIT;

/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = {
    let (mut t, mut i) = ([(&[] as &[u8], &[] as &[u8]); 61], 0usize);
    while i < 61 {
        let m = STATIC_META_INIT[i + 1];
        let (off, nl, tot) = ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 18) & 0x3F) as usize);
        t[i] = (STATIC_PACKED_INIT.split_at(off).1.split_at(nl).0, STATIC_PACKED_INIT.split_at(off + nl).1.split_at(tot - nl).0);
        i += 1;
    }
    t
};

const STATIC_FAST_CAP: usize = 6;
const NO_REQ_TABLE_SIZE_UPDATE: usize = usize::MAX;
const DYN_META_IS_PRIORITY: u8 = 1 << 7;
const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
const ZERO_SPAN: Span = Span { off: 0, len: 0 };
const HASH_INIT_CAP: usize = 256;
const HASH_MAX_PROBE: usize = 16;
const BLOCK_WIRE_MAX: usize = 256;
const BLOCK_DEC_MAX: usize = 384;
const HUFF_DEC_CACHE_SLOTS: usize = 32;
const HUFF_DEC_RAW_MAX: usize = 32;
const HUFF_DEC_OUT_MAX: usize = 48;
const FIELD_CACHE_SLOTS: usize = 64;
const FIELD_WIRE_MAX: usize = 32;
const FIELD_DEC_MAX: usize = 48;
const HUFF_ENC_CACHE_SLOTS: usize = 32;
const HUFF_ENC_IN_MAX: usize = 32;
const BF_READS_DYN: u8 = 1;
const BF_MUTATES_DYN: u8 = 2;
const BF_REQ_VALID: u8 = 4;
const ENC_SEC_HDR_MAX: usize = 10;
const ENC_SEC_NAME_MAX: usize = 16;
const ENC_SEC_VAL_MAX: usize = 44;
const ENC_SEC_WIRE_MAX: usize = 256;
const RK_REG: u8 = 0;
const RK_METHOD: u8 = 1;
const RK_SCHEME: u8 = 2;
const RK_AUTH: u8 = 3;
const RK_PATH: u8 = 4;
const RK_CL: u8 = 5;
const RK_OTHER: u8 = 6;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
#[inline(always)]
fn xor4(a: &[u8; 4], b: &[u8; 4]) -> u32 {
    u32::from_ne_bytes(*a) ^ u32::from_ne_bytes(*b)
}
#[inline(always)]
fn xor8(a: &[u8; 8], b: &[u8; 8]) -> u64 {
    u64::from_ne_bytes(*a) ^ u64::from_ne_bytes(*b)
}
#[inline(always)]
fn xor16_u64(a: &[u8], b: &[u8]) -> u64 {
    xor8(a.first_chunk::<8>().unwrap(), b.first_chunk::<8>().unwrap()) | xor8(a[8..].first_chunk::<8>().unwrap(), b[8..].first_chunk::<8>().unwrap())
}
#[inline(always)]
fn diff_le16(a: &[u8; 16], b: &[u8], n: usize) -> u64 {
    if n >= 8 {
        xor8(a.first_chunk::<8>().unwrap(), b.first_chunk::<8>().unwrap()) | xor8(a[n - 8..].first_chunk::<8>().unwrap(), b.last_chunk::<8>().unwrap())
    } else if n >= 4 {
        (xor4(a.first_chunk::<4>().unwrap(), b.first_chunk::<4>().unwrap()) | xor4(a[n - 4..].first_chunk::<4>().unwrap(), b.last_chunk::<4>().unwrap())) as u64
    } else if n == 0 {
        0
    } else {
        ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
    }
}
#[inline(always)]
fn diff_le44(a: &[u8; 44], b: &[u8], n: usize) -> u64 {
    if n >= 16 {
        let mut d = xor16_u64(a, b) | xor16_u64(&a[n - 16..], b.last_chunk::<16>().unwrap());
        if n > 32 {
            d |= xor16_u64(&a[16..], &b.first_chunk::<32>().unwrap()[16..]);
        }
        d
    } else if n >= 8 {
        xor8(a.first_chunk::<8>().unwrap(), b.first_chunk::<8>().unwrap()) | xor8(a[n - 8..].first_chunk::<8>().unwrap(), b.last_chunk::<8>().unwrap())
    } else if n >= 4 {
        (xor4(a.first_chunk::<4>().unwrap(), b.first_chunk::<4>().unwrap()) | xor4(a[n - 4..].first_chunk::<4>().unwrap(), b.last_chunk::<4>().unwrap())) as u64
    } else if n == 0 {
        0
    } else {
        ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
    }
}
#[inline(always)]
fn push_wire_fast(wire: &[u8; ENC_SEC_WIRE_MAX], wlen: usize, out: &mut Vec<u8>) {
    let (start, avail) = (out.len(), out.capacity() - out.len());
    if wlen <= 16 && avail >= 16 {
        out.extend_from_slice(&wire[..16]);
        out.truncate(start + wlen);
    } else if wlen <= 160 && avail >= 160 {
        out.extend_from_slice(&wire[..160]);
        out.truncate(start + wlen);
    } else {
        out.extend_from_slice(&wire[..wlen]);
    }
}
#[inline(always)]
fn huff_slot_idx(s: &[u8]) -> usize {
    (fast_hash_slice(s) as usize) & (HUFF_DEC_CACHE_SLOTS - 1)
}
#[inline(always)]
fn field_slot_idx(s: &[u8]) -> usize {
    (fast_hash_slice(s) as usize) & (FIELD_CACHE_SLOTS - 1)
}
#[inline(always)]
fn quick_wire_sig(block: &[u8], dyn_gen: u64) -> u64 {
    let len = block.len();
    let (w0, w1, wm) = if len >= 8 {
        (u64::from_ne_bytes(*block.first_chunk::<8>().unwrap()), u64::from_ne_bytes(*block.last_chunk::<8>().unwrap()), u32::from_ne_bytes(*block[len >> 1..].first_chunk::<4>().unwrap()) as u64)
    } else if len >= 4 {
        (u32::from_ne_bytes(*block.first_chunk::<4>().unwrap()) as u64, u32::from_ne_bytes(*block.last_chunk::<4>().unwrap()) as u64, block[len >> 1] as u64)
    } else if len > 0 {
        (block[0] as u64, block[len - 1] as u64, block[len >> 1] as u64)
    } else {
        (0, 0, 0)
    };
    let h = (w0 ^ w1.rotate_left(17) ^ (wm << 23) ^ ((len as u64) << 48) ^ dyn_gen).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 32)
}
#[inline(always)]
fn copy_padded_32(dst: &mut [u8], src: &[u8], len: usize) {
    let mut i = 0usize;
    while i < len {
        dst[i..i + 32].copy_from_slice(&src[i..i + 32]);
        i += 32;
    }
}
#[inline(always)]
fn copy_hdrs_fast(dst: &mut [SpanHeader; 24], src: &[SpanHeader; 16], len: usize) {
    let mut i = 0usize;
    while i < len {
        dst[i..i + 4].copy_from_slice(&src[i..i + 4]);
        i += 4;
    }
}
#[inline(always)]
fn finalize_hash(mut h: u64) -> u64 {
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}
#[inline(always)]
fn seeded_hash_slice(seed: u64, s: &[u8]) -> u64 {
    let mut h = fast_hash_slice(s) ^ seed;
    if s.len() > 8 {
        h ^= u32::from_ne_bytes(*s[s.len() >> 1..].first_chunk::<4>().unwrap()) as u64;
    } else if s.len() >= 3 {
        h ^= (s[s.len() >> 1] as u64) << 24;
    }
    finalize_hash(h)
}
#[inline(always)]
fn seeded_hash_pair(seed: u64, n: &[u8], v: &[u8]) -> u64 {
    let mut h = fast_hash_pair(n, v) ^ seed;
    if n.len() >= 3 {
        h ^= (n[n.len() >> 1] as u64) << 24;
    }
    if v.len() > 8 {
        h ^= (u32::from_ne_bytes(*v[v.len() >> 1..].first_chunk::<4>().unwrap()) as u64) << 16;
    } else if v.len() >= 3 {
        h ^= (v[v.len() >> 1] as u64) << 16;
    }
    finalize_hash(h)
}
static BLOCK_STAMP: AtomicU32 = AtomicU32::new(1);
#[inline(always)]
fn next_block_stamp(seed: u32) -> u64 {
    ((seed as u64) << 32) | (BLOCK_STAMP.fetch_add(1, Ordering::Relaxed) as u64)
}
#[derive(Clone, Copy, Debug)]
struct FastReqCache {
    method: Span,
    scheme: Span,
    authority: Span,
    path: Span,
    cl_val: u64,
    dec_len: u16,
    hdr_len: u8,
    has_cl: bool,
}
const EMPTY_FAST_REQ: FastReqCache = FastReqCache { method: ZERO_SPAN, scheme: ZERO_SPAN, authority: ZERO_SPAN, path: ZERO_SPAN, cl_val: 0, dec_len: 0, hdr_len: 0, has_cl: false };
#[inline(always)]
fn quick_headers_sig(headers: &[(&[u8], &[u8])], flags: u8) -> u64 {
    let mut h = ((headers.len() as u64) << 8) | (flags as u64);
    for &(k, v) in headers {
        let kb = if k.len() >= 4 { u32::from_ne_bytes(*k.last_chunk::<4>().unwrap()) as u64 } else { k.first().copied().unwrap_or(0) as u64 };
        let vb = if v.len() >= 4 { u32::from_ne_bytes(*v.last_chunk::<4>().unwrap()) as u64 } else { v.last().copied().unwrap_or(0) as u64 };
        h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((k.len() as u64) << 32) ^ (v.len() as u64) ^ kb ^ vb.rotate_left(13);
    }
    h
}
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct BlockSlot {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    mut_mask: u64,
    wire_len: u16,
    list_size: u16,
    dec_len: u16,
    max_name_len: u16,
    never_indexed_mask: u16,
    ins_mask: u16,
    hdr_len: u8,
    flags: u8,
    _pad: [u8; 18],
    wire: [u8; BLOCK_WIRE_MAX],
    prov: u64,
    priority_val: Span,
    fast_req: FastReqCache,
    ins_meta: [u8; 16],
    headers: [SpanHeader; 16],
    dec: [u8; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD],
}
#[derive(Clone, Copy, Debug)]
struct HuffDecSlot {
    raw_len: u8,
    dec_len: u8,
    flags: u8,
    _pad: u8,
    raw: [u8; HUFF_DEC_RAW_MAX],
    dec: [u8; HUFF_DEC_OUT_MAX],
}
const EMPTY_HUFF_DEC_SLOT: HuffDecSlot = HuffDecSlot { raw_len: 0, dec_len: 0, flags: 0, _pad: 0, raw: [0; HUFF_DEC_RAW_MAX], dec: [0; HUFF_DEC_OUT_MAX] };
#[derive(Clone, Copy, Debug)]
struct FieldSlot {
    wire_len: u8,
    nlen: u8,
    total: u8,
    meta: u8,
    mode: u8,
    _pad: [u8; 3],
    wire: [u8; FIELD_WIRE_MAX],
    dec: [u8; FIELD_DEC_MAX],
}
const EMPTY_FIELD_SLOT: FieldSlot = FieldSlot { wire_len: 0, nlen: 0, total: 0, meta: 0, mode: 0, _pad: [0; 3], wire: [0; FIELD_WIRE_MAX], dec: [0; FIELD_DEC_MAX] };
#[derive(Clone, Debug)]
struct DecCache {
    block: BlockSlot,
    huff: Option<Box<[HuffDecSlot; HUFF_DEC_CACHE_SLOTS]>>,
    fields: Option<Box<[FieldSlot; FIELD_CACHE_SLOTS]>>,
    last_replace_gen: u64,
    last_replace_key: u64,
    seed: u32,
}
const EMPTY_BLOCK_SLOT: BlockSlot = BlockSlot {
    stamp: 0,
    dyn_gen: 0,
    dyn_gen_mask: 0,
    mut_mask: 0,
    wire_len: 0,
    list_size: 0,
    dec_len: 0,
    max_name_len: 0,
    never_indexed_mask: 0,
    ins_mask: 0,
    hdr_len: 0,
    flags: 0,
    _pad: [0; 18],
    wire: [0; BLOCK_WIRE_MAX],
    prov: 0,
    priority_val: SPAN_NONE,
    fast_req: EMPTY_FAST_REQ,
    ins_meta: [0; 16],
    headers: [SpanHeader { name: ZERO_SPAN, value: ZERO_SPAN }; 16],
    dec: [0; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD],
};
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncHdr {
    nl_vl: u32,
    name: [u8; ENC_SEC_NAME_MAX],
    val: [u8; ENC_SEC_VAL_MAX],
}
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    dyn_gen: u64,
    dyn_gen_mask: u64,
    wire_len: u16,
    meta: u16,
    hdrs: [EncHdr; ENC_SEC_HDR_MAX],
    wire: [u8; ENC_SEC_WIRE_MAX],
}
#[derive(Clone, Copy, Debug)]
struct HuffEncSlot {
    in_len: u8,
    wire_len: u8,
    _pad: [u8; 2],
    input: [u8; HUFF_ENC_IN_MAX],
    wire: [u8; HUFF_ENC_IN_MAX + 1],
}
const EMPTY_HUFF_ENC_SLOT: HuffEncSlot = HuffEncSlot { in_len: 0, wire_len: 0, _pad: [0; 2], input: [0; HUFF_ENC_IN_MAX], wire: [0; HUFF_ENC_IN_MAX + 1] };
const EMPTY_ENC_HDR: EncHdr = EncHdr { nl_vl: 0, name: [0; ENC_SEC_NAME_MAX], val: [0; ENC_SEC_VAL_MAX] };
const EMPTY_ENC_SEC: EncSecSlot = EncSecSlot { dyn_gen: 0, dyn_gen_mask: 0, wire_len: 0, meta: 0, hdrs: [EMPTY_ENC_HDR; ENC_SEC_HDR_MAX], wire: [0; ENC_SEC_WIRE_MAX] };
#[cold]
#[inline(never)]
fn decode_int_cold(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    decode_int(buf, prefix_bits)
}
#[inline(always)]
fn split_hpack_str_at(buf: &[u8], pos: usize) -> Result<(&[u8], usize, bool), H2Error> {
    let &first = buf.get(pos).ok_or(H2Error::CompressionError)?;
    let low = first & 0x7F;
    if low < 0x7F {
        let s = pos + 1;
        let e = s + (low as usize);
        return Ok((buf.get(s..e).ok_or(H2Error::CompressionError)?, e, (first & 0x80) != 0));
    }
    let (len, ni) = if buf.get(pos + 1).is_some_and(|&b1| b1 < 0x80) { (0x7F + (buf[pos + 1] as usize), 2) } else { decode_int_cold(&buf[pos..], 7)? };
    let s = pos + ni;
    let e = s.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?;
    Ok((buf.get(s..e).ok_or(H2Error::CompressionError)?, e, (first & 0x80) != 0))
}
#[inline(always)]
const fn static_name_slot(name: &[u8]) -> usize {
    let l = name.len();
    (((((name[0] as u32) | ((name[1] as u32) << 8) | ((name[l - 2] as u32) << 16) | ((name[l - 1] as u32) << 24)) ^ ((l as u32) << 5)).wrapping_mul(1429) >> 14) & 127) as usize
}
static STATIC_NAME_HASH: [u8; 128] = {
    let (mut t, mut i) = ([0u8; 128], 14usize);
    while i < STATIC_TABLE.len() {
        let s = static_name_slot(STATIC_TABLE[i].0);
        assert!(t[s] == 0);
        t[s] = (i + 1) as u8;
        i += 1;
    }
    t
};
#[inline(always)]
fn find_static_pseudo(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    match name.len() {
        5 if name == b":path" => Some(if value == b"/" {
            (4, true)
        } else if eq_bytes_swar(value, b"/index.html") {
            (5, true)
        } else {
            (4, false)
        }),
        7 => match name[2] {
            b'e' if name == b":method" => Some(if value == b"GET" {
                (2, true)
            } else if value == b"POST" {
                (3, true)
            } else {
                (2, false)
            }),
            b'c' if name == b":scheme" => Some(if value == b"http" {
                (6, true)
            } else if value == b"https" {
                (7, true)
            } else {
                (6, false)
            }),
            b't' if name == b":status" => Some(match value {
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
        10 if eq_bytes_swar(name, b":authority") => Some((1, value.is_empty())),
        _ => None,
    }
}
#[cold]
#[inline(never)]
fn find_static_non_pseudo_exact(name: &[u8], value: &[u8]) -> Option<u8> {
    if value.is_empty() {
        if name.len() < 3 {
            return None;
        }
        let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
        return (idx != 0 && idx != 16 && eq_bytes_swar(STATIC_TABLE[idx - 1].0, name)).then_some(0x80 | (idx as u8));
    }
    (value.len() == 13 && name.len() == 15 && eq_bytes_swar(value, b"gzip, deflate") && eq_bytes_swar(name, b"accept-encoding")).then_some(0x80 | 16)
}
#[inline(always)]
fn find_static_exact_warm(name: &[u8], value: &[u8]) -> Option<u8> {
    let vl = value.len();
    if !name.is_empty() && name[0] == b':' {
        return if vl <= 11 {
            match find_static_pseudo(name, value) {
                Some((idx, true)) => Some(0x80 | (idx as u8)),
                _ => None,
            }
        } else {
            None
        };
    } else if vl == 0 || vl == 13 {
        return find_static_non_pseudo_exact(name, value);
    }
    None
}
#[inline(always)]
fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    } else if name[0] == b':' {
        return find_static_pseudo(name, value);
    }
    let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
    (idx != 0 && eq_bytes_swar(STATIC_TABLE[idx - 1].0, name)).then(|| (idx, if idx == 16 { eq_bytes_swar(value, b"gzip, deflate") } else { value.is_empty() }))
}
#[inline(always)]
const fn static_span_header(m: u32) -> SpanHeader {
    let (o, nl, t) = (m & 0xFFF, (m >> 12) & 0x3F, (m >> 18) & 0x3F);
    SpanHeader { name: Span { off: o, len: nl }, value: Span { off: o + nl, len: t - nl } }
}
#[inline(always)]
const fn pack_prov(flags: u8) -> u64 {
    ((flags & 0x0F) as u64).wrapping_mul(0x0000_2000_4000_8001) & 0x0001_0001_0001_0001
}
#[inline(always)]
fn classify_lit_name(nb: &[u8], clean_n: bool) -> (u8, u8, bool) {
    let nl = nb.len();
    let non_forb = clean_n && nl > 0 && nb != b"te" && !is_forbidden_header_name(nb);
    let rk = if non_forb {
        if nl == 4 && nb == b"host" {
            RK_OTHER
        } else if nl == 14 && nb == b"content-length" {
            RK_CL
        } else {
            RK_REG
        }
    } else if nb == b":path" {
        RK_PATH
    } else if nb == b":authority" {
        RK_AUTH
    } else {
        RK_OTHER
    };
    (u8::from(clean_n) | (u8::from(non_forb) << 2), rk, nl == 8 && nb == b"priority")
}
#[inline(always)]
const fn map_str_err(e: StringCodecError) -> H2Error {
    match e {
        StringCodecError::IntegerOverflow => H2Error::IntegerOverflow,
        StringCodecError::TooLarge => H2Error::HeaderListTooLarge,
        StringCodecError::InvalidHuffman => H2Error::InvalidHuffman,
        _ => H2Error::CompressionError,
    }
}
#[doc = "Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`."]
#[inline]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        PrefixedIntError::Overflow => H2Error::IntegerOverflow,
        _ => H2Error::CompressionError,
    })?;
    Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
}
#[doc = "Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`."]
#[inline(always)]
pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out);
}
#[inline(always)]
fn classify_lit_value(rk: u8, vb: &[u8], vf: u8, v_huff: bool) -> (bool, bool) {
    if rk == RK_AUTH {
        let po = host_valid(vb);
        (po || (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), po)
    } else if rk == RK_PATH {
        let po = (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (!v_huff && is_valid_strict_pchar(vb));
        (po || (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), po)
    } else {
        ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), false)
    }
}
#[inline(never)]
fn huffman_encode_outlined(s: &[u8], dst: &mut [u8]) -> Option<usize> {
    huffman_encode_into_slice(s, dst)
}
type PendingDynInsert = (Option<usize>, Option<usize>, u8);

struct StagedVecSink<'a> {
    stage: [u8; ENC_SEC_WIRE_MAX],
    pos: usize,
    out: &'a mut Vec<u8>,
    flushed: bool,
}
impl<'a> StagedVecSink<'a> {
    #[inline(always)]
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self { stage: [0u8; ENC_SEC_WIRE_MAX], pos: 0, out, flushed: false }
    }
    #[inline(always)]
    fn flush_stage(&mut self) {
        if self.pos > 0 {
            self.out.extend_from_slice(&self.stage[..self.pos]);
            self.pos = 0;
        }
        self.flushed = true;
    }
    #[inline(always)]
    fn finish(self) -> Option<usize> {
        if self.pos > 0 {
            push_wire_fast(&self.stage, self.pos, self.out);
        }
        (!self.flushed).then_some(self.pos)
    }
}
impl ByteSink for StagedVecSink<'_> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.out.len() + self.pos
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        let out_len = self.out.len();
        if len >= out_len {
            self.pos = (len - out_len).min(self.pos);
        } else {
            self.pos = 0;
            self.out.truncate(len);
        }
    }
    #[inline(always)]
    fn reserve(&mut self, _additional: usize) {}
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        if self.pos == ENC_SEC_WIRE_MAX {
            self.flush_stage();
        }
        self.stage[self.pos] = b;
        self.pos += 1;
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, src: &[u8]) -> Result<(), SinkOverflow> {
        let n = src.len();
        if self.pos + n <= ENC_SEC_WIRE_MAX {
            copy_short_inline(&mut self.stage[self.pos..self.pos + n], src);
            self.pos += n;
        } else {
            self.flush_stage();
            self.out.extend_from_slice(src);
        }
        Ok(())
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        if self.pos + len <= ENC_SEC_WIRE_MAX {
            let start = self.pos;
            self.pos += len;
            Some(&mut self.stage[start..self.pos])
        } else {
            self.flush_stage();
            self.out.try_claim_slice(len)
        }
    }
}
#[inline(never)]
fn compute_fast_req(hdrs: &[SpanHeader], buf: &[u8], prov: u64, rk_p: u64, hi_ok: bool, hi_cl: Option<usize>) -> Option<FastReqCache> {
    let n = hdrs.len();
    if !(4..=24).contains(&n) || !hi_ok {
        return None;
    }
    let (m_sp, s_sp, a_sp, p_sp, a_i, p_i) = if (rk_p & 0xFFFF) == 0x4321 {
        (hdrs[0].value, hdrs[1].value, hdrs[2].value, hdrs[3].value, 2usize, 3usize)
    } else {
        let (mut idx, mut seen, mut p4) = ([0usize; 4], 0u8, (rk_p & 0xFFFF) as u16);
        for i in 0..4 {
            let r = (p4 & 0xF) as u8;
            p4 >>= 4;
            if r == 0 || r > 4 {
                return None;
            }
            let b = 1u8 << (r - 1);
            if (seen & b) != 0 {
                return None;
            }
            seen |= b;
            idx[(r - 1) as usize] = i;
        }
        (hdrs[idx[0]].value, hdrs[idx[1]].value, hdrs[idx[2]].value, hdrs[idx[3]].value, idx[2], idx[3])
    };
    let rest = rk_p >> 16;
    let lo_cl = if rest == 0 {
        None
    } else {
        let tz = rest.trailing_zeros() & !3;
        if (rest >> tz) != 5 {
            return None;
        }
        Some(4 + ((tz >> 2) as usize))
    };
    let cl_idx = match (lo_cl, hi_cl) {
        (Some(_), Some(_)) => return None,
        (Some(c), None) | (None, Some(c)) => Some(c),
        (None, None) => None,
    };
    let lo_n = n.min(16);
    let mut reg_mask = ((1u64 << lo_n) - 1) & !0xFu64;
    if let Some(ci) = lo_cl {
        reg_mask &= !(1u64 << ci);
    }
    let (valid_value, valid_pchar) = ((prov >> 16) & 0xFFFF, prov >> 48);
    if (valid_value & reg_mask) != reg_mask || ((valid_pchar >> p_i) & 1) == 0 {
        return None;
    }
    let path = p_sp.as_slice(buf);
    if path.first() != Some(&b'/') || path.get(1) == Some(&b'/') || (((valid_pchar >> a_i) & 1) == 0 && !host_valid(a_sp.as_slice(buf))) {
        return None;
    }
    let (has_cl, cl_val) = if let Some(ci) = cl_idx { (true, parse_content_length(hdrs[ci].value.as_slice(buf))?) } else { (false, 0) };
    Some(FastReqCache { method: m_sp, scheme: s_sp, authority: a_sp, path: p_sp, cl_val, dec_len: buf.len() as u16, hdr_len: n as u8, has_cl })
}
#[derive(Clone, Copy, Debug, Default)]
struct ExactSlot {
    tag: u32,
    nl_vl: u32,
    hash: u32,
}
#[derive(Clone, Copy, Debug, Default)]
struct NameSlot {
    tag: u32,
    hash: u32,
}
#[doc = "Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction."]
#[derive(Clone, Debug)]
pub struct DynamicTable {
    arena: DynamicArena<u8>,
}
#[doc = "Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets."]
#[derive(Clone, Debug)]
pub struct HeaderBlockScratch {
    block: FieldBlock,
    block_stamp: u64,
    static_indices: [u8; STATIC_FAST_CAP],
    static_len: u8,
    priority_val: Span,
    fast_req: FastReqCache,
    max_name_len: u16,
    never_indexed_mask: u32,
    fast_req_valid: bool,
    slow_dirty: bool,
}
#[doc = "RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding."]
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
    required_table_size_update: usize,
    dyn_gen: u64,
    last_dec_sig: u64,
    has_dyn_priority: bool,
    cache: Option<Box<DecCache>>,
}
#[doc = "RFC 7541 HPACK encoder with compact O(1) seeded bounded open-addressed dynamic-table hash indexing and single-pass Huffman compression."]
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    exact_slots: ExactHashIndex,
    name_slots: DynHashIndex,
    hash_seed: u64,
    dyn_gen: u64,
    last_enc_sig: u64,
    use_huffman: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
    enc_sec: Option<Box<EncSecSlot>>,
    huff_enc: Option<Box<[HuffEncSlot; HUFF_ENC_CACHE_SLOTS]>>,
}

macro_rules! define_hash_index {
    ($name:ident, $slot:ty, $empty:expr, |$s:ident| $tag:expr, |$a:ident, $b:ident| $same:expr) => {
        #[derive(Clone, Debug)]
        struct $name {
            slots: Vec<$slot>,
            used: usize,
        }
        impl $name {
            #[inline]
            const fn new() -> Self {
                Self { slots: Vec::new(), used: 0 }
            }
            #[inline]
            fn clear(&mut self) {
                if self.used > 0 {
                    self.slots.fill($empty);
                    self.used = 0;
                }
            }
            #[cold]
            #[inline(never)]
            fn init(&mut self, cap: usize) {
                self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), $empty);
                self.used = 0;
            }
            #[inline(always)]
            fn insert(&mut self, hash: usize, val: $slot, dropped: u32, count: u32) -> bool {
                if self.slots.is_empty() {
                    self.init(HASH_INIT_CAP);
                }
                let (mask, mut i, mut oldest_i, mut oldest_age) = (self.slots.len() - 1, hash & (self.slots.len() - 1), 0usize, u32::MAX);
                for _ in 0..HASH_MAX_PROBE {
                    let $s = self.slots[i];
                    let cur: u32 = $tag;
                    if cur == 0 {
                        self.slots[i] = val;
                        self.used += 1;
                        return self.used * 4 >= self.slots.len() * 3;
                    }
                    let age = cur.wrapping_sub(1).wrapping_sub(dropped);
                    let ($a, $b) = ($s, val);
                    if age >= count || $same {
                        self.slots[i] = val;
                        return false;
                    }
                    if age < oldest_age {
                        (oldest_age, oldest_i) = (age, i);
                    }
                    i = (i + 1) & mask;
                }
                self.slots[oldest_i] = val;
                self.used * 4 >= self.slots.len() * 3 || (count as usize) * 4 >= self.slots.len() * 3
            }
        }
    };
}
define_hash_index!(ExactHashIndex, ExactSlot, ExactSlot::default(), |s| s.tag, |a, b| a.hash == b.hash && a.nl_vl == b.nl_vl);
define_hash_index!(DynHashIndex, NameSlot, NameSlot::default(), |s| s.tag, |a, b| a.hash == b.hash);

impl DynamicTable {
    pub_getters! {
        #[inline] const size(&self) -> usize => self.arena.size(), "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] const max_size(&self) -> usize => self.arena.capacity(), "Current maximum byte capacity.";
        #[inline] const len(&self) -> usize => self.arena.len(), "Number of entries currently stored.";
        #[inline] const is_empty(&self) -> bool => self.arena.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }

    #[doc = "Creates an empty dynamic table with `max_size` bytes."]
    #[inline]
    pub const fn new(max_size: usize) -> Self {
        Self { arena: DynamicArena::new(max_size) }
    }
    #[doc = "Updates `max_size` and evicts oldest entries until `size <= max_size`."]
    #[inline]
    pub fn set_max_size(&mut self, new_max: usize) {
        self.arena.set_capacity(new_max);
    }
    #[doc = "Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4."]
    #[inline]
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        self.arena.insert(name, value, 0, true);
    }
    #[inline]
    fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u8) -> Option<u64> {
        self.arena.insert(name, value, meta, true)
    }
    #[doc = "Looks up a 0-based dynamic entry (`0` is most recently inserted)."]
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        self.arena.get_newest(dyn_index)
    }
    #[inline(always)]
    fn get_entry_padded(&self, dyn_index: usize) -> Option<(&[u8], usize, usize, usize, u8)> {
        let e = self.arena.get_newest_meta(dyn_index)?;
        Some((self.arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta))
    }
}

impl_default!(HeaderBlockScratch => Self::new());

impl HeaderBlockScratch {
    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_len != 0 { &STATIC_PACKED_BUF[..STATIC_ARENA_LEN] } else { self.block.buffer() }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => self.block.headers(), "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => self.block.len(), "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.block.is_empty(), "Returns `true` when no headers are stored.";
    }

    #[doc = "Creates an empty scratch buffer backed purely by inline storage."]
    #[inline]
    pub const fn new() -> Self {
        Self {
            block: FieldBlock::new(),
            block_stamp: 0,
            static_indices: [0; STATIC_FAST_CAP],
            static_len: 0,
            priority_val: SPAN_NONE,
            fast_req: EMPTY_FAST_REQ,
            max_name_len: 0,
            never_indexed_mask: 0,
            fast_req_valid: false,
            slow_dirty: false,
        }
    }
    #[doc = "Clears decoded headers while preserving allocated capacity."]
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.block_stamp, self.static_len, self.priority_val, self.fast_req_valid, self.never_indexed_mask, self.slow_dirty) = (0, 0, SPAN_NONE, false, 0, false);
        self.block.clear();
    }
    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        let n = self.static_len as usize;
        if n == 0 {
            return;
        }
        (self.block_stamp, self.static_len, self.fast_req_valid, self.never_indexed_mask, self.slow_dirty) = (0, 0, false, 0, false);
        self.block.clear();
        for i in 0..n {
            let m = STATIC_META_U32[(self.static_indices[i] & 0x7F) as usize];
            self.block.push_packed_pair_padded(&STATIC_PACKED_BUF, (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 24) as u8) & 0x0F);
        }
    }
    #[doc = "Returns `(name, value)` byte slices for header index `idx`."]
    #[inline]
    pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let (h, buf) = (self.headers().get(idx)?, self.buffer());
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }
    #[doc = "Iterates over decoded `(name, value)` byte slices."]
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
    }
    #[doc = "Iterates over decoded `(name, value, never_indexed)` tuples."]
    #[inline]
    pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }
    #[doc = "Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`)."]
    #[inline]
    pub fn is_never_indexed(&self, idx: usize) -> bool {
        self.static_len == 0 && ((idx < FIELD_BLOCK_INLINE_HDRS && ((self.never_indexed_mask >> idx) & 1) != 0) || self.block.is_never_indexed(idx))
    }
    #[doc = "Appends a `(name, value)` pair directly into the scratch buffer."]
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        self.push_raw_prefixed(name, &[], value).map(|_| ())
    }
    #[inline(always)]
    pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
        if self.static_len == 0 {
            return self.block.validation_provenance();
        }
        let mut p = 0u64;
        for (i, &raw) in self.static_indices[..self.static_len as usize].iter().enumerate() {
            p |= pack_prov((STATIC_META_U32[(raw & 63) as usize] >> 24) as u8) << i;
        }
        ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
    }
    #[inline(always)]
    pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
        if !self.fast_req_valid {
            return None;
        }
        let f = &self.fast_req;
        let n = f.hdr_len as usize;
        if n > cfg.max_headers || (self.max_name_len as usize) > cfg.max_name || (f.dec_len as usize) > cfg.max_value || (f.path.len as usize) > cfg.max_target || (f.has_cl && f.cl_val > cfg.max_content_length) {
            return None;
        }
        Some(BinaryRequestHead {
            method: f.method,
            scheme: Some(f.scheme),
            authority: Some(f.authority),
            path: Some(f.path),
            protocol: None,
            host: None,
            priority: None,
            content_length: f.has_cl.then_some(f.cl_val),
            regular_start: 4,
            header_count: n,
        })
    }
    #[inline(always)]
    pub(crate) const fn priority_value(&self) -> Option<Span> {
        if self.priority_val.off == u32::MAX {
            None
        } else {
            Some(self.priority_val)
        }
    }
    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_len != 0 {
            self.materialize_static();
        }
        (self.block_stamp, self.fast_req_valid) = (0, false);
        ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(self.block.push_prefixed(name, val_prefix, value))
    }
    #[inline]
    pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        if self.static_len != 0 {
            self.materialize_static();
        }
        (self.block_stamp, self.fast_req_valid) = (0, false);
        ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(self.block.push_lower_name(name, value))
    }
    #[inline(always)]
    pub(crate) fn fresh_inline_parts(&mut self) -> marbhttp_header_secure::binary_http::FieldBlockInlineParts<'_> {
        self.block_stamp = 0;
        self.block.inline_parts_mut().unwrap()
    }
}

type LitMiss = (usize, usize, usize, u8, u8, bool);
impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }

    #[doc = "Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`."]
    #[inline]
    pub const fn new(protocol_max_table_size: usize) -> Self {
        Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE, dyn_gen: 0, last_dec_sig: 0, has_dyn_priority: false, cache: None }
    }
    #[doc = "Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced."]
    #[inline]
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if max_size < self.dynamic.max_size() {
            self.dynamic.set_max_size(max_size);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.required_table_size_update = self.required_table_size_update.min(max_size);
            if let Some(c) = self.cache.as_deref_mut() {
                c.block.wire_len = 0;
            }
        } else if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE {
            self.required_table_size_update = self.required_table_size_update.min(max_size);
        }
    }
    #[inline]
    pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = self.protocol_max_table_size.max(max_size);
        if max_size > self.dynamic.max_size() {
            self.dynamic.set_max_size(max_size);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
    }
    #[cold]
    #[inline(never)]
    fn alloc_cache(slot: &mut Option<Box<DecCache>>) -> &mut DecCache {
        slot.insert(Box::new(DecCache { block: EMPTY_BLOCK_SLOT, huff: None, fields: None, last_replace_gen: u64::MAX, last_replace_key: 0, seed: next_seed32() }))
    }
    #[cold]
    #[inline(never)]
    fn alloc_huff_dec(slot: &mut Option<Box<[HuffDecSlot; HUFF_DEC_CACHE_SLOTS]>>) -> &mut [HuffDecSlot; HUFF_DEC_CACHE_SLOTS] {
        slot.insert(Box::new([EMPTY_HUFF_DEC_SLOT; HUFF_DEC_CACHE_SLOTS]))
    }
    #[cold]
    #[inline(never)]
    fn alloc_fields_dec(slot: &mut Option<Box<[FieldSlot; FIELD_CACHE_SLOTS]>>) -> &mut [FieldSlot; FIELD_CACHE_SLOTS] {
        slot.insert(Box::new([EMPTY_FIELD_SLOT; FIELD_CACHE_SLOTS]))
    }
    #[inline(always)]
    fn replay_block_inserts(dynamic: &mut DynamicTable, has_dyn_priority: &mut bool, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask);
        if max_sz == 0 {
            dynamic.arena.clear();
            return true;
        }
        let (mut acc, mut surv, mut evicted) = (0usize, 0u16, false);
        while mask != 0 {
            let i = 15 - (mask.leading_zeros() as usize);
            mask &= !(1u16 << i);
            let h = slot.headers[i];
            let esz = (h.name.len + h.value.len) as usize + HPACK_ENTRY_OVERHEAD;
            if acc + esz > max_sz {
                evicted = true;
                break;
            }
            acc += esz;
            surv |= 1u16 << i;
        }
        if evicted {
            dynamic.arena.clear();
        }
        while surv != 0 {
            let i = surv.trailing_zeros() as usize;
            surv &= surv - 1;
            let (h, meta) = (slot.headers[i], slot.ins_meta[i]);
            if (meta & DYN_META_IS_PRIORITY) != 0 {
                *has_dyn_priority = true;
            }
            let (off, nl, tot) = (h.name.off as usize, h.name.len as usize, (h.name.len + h.value.len) as usize);
            dynamic.arena.insert_packed(&slot.dec[off..off + tot], nl, meta, true);
        }
        evicted
    }
    #[inline(always)]
    fn decode_str_inline(cache: &mut Option<Box<DecCache>>, raw: &[u8], huff: bool, empty_huff_flags: u8, ibuf: &mut [u8], pos: usize) -> Result<Option<(usize, u8)>, H2Error> {
        let rl = raw.len();
        if huff && rl != 0 {
            if rl <= HUFF_DEC_RAW_MAX {
                let dc = match cache.as_deref_mut() {
                    Some(c) => c,
                    None => Self::alloc_cache(cache),
                };
                let huff_tbl = match dc.huff.as_deref_mut() {
                    Some(h) => h,
                    None => Self::alloc_huff_dec(&mut dc.huff),
                };
                let slot = &mut huff_tbl[huff_slot_idx(raw)];
                if (slot.raw_len as usize) == rl && eq_bytes_swar(&slot.raw[..rl], raw) {
                    let dl = slot.dec_len as usize;
                    if pos + dl > FIELD_BLOCK_INLINE_BUF {
                        return Ok(None);
                    }
                    copy_short_inline(&mut ibuf[pos..pos + dl], &slot.dec[..dl]);
                    return Ok(Some((dl, slot.flags)));
                }
                match huffman_decode_into_slice_checked(raw, &mut ibuf[pos..FIELD_BLOCK_INLINE_BUF]) {
                    Ok((dl, fl)) => {
                        if dl <= HUFF_DEC_OUT_MAX {
                            slot.raw_len = rl as u8;
                            slot.dec_len = dl as u8;
                            slot.flags = fl;
                            copy_short_inline(&mut slot.raw[..rl], raw);
                            copy_short_inline(&mut slot.dec[..dl], &ibuf[pos..pos + dl]);
                        }
                        return Ok(Some((dl, fl)));
                    }
                    Err(HuffmanError::OutputTooLarge) => return Ok(None),
                    Err(_) => return Err(H2Error::InvalidHuffman),
                }
            }
            match huffman_decode_into_slice_checked(raw, &mut ibuf[pos..FIELD_BLOCK_INLINE_BUF]) {
                Ok(v) => Ok(Some(v)),
                Err(HuffmanError::OutputTooLarge) => Ok(None),
                Err(_) => Err(H2Error::InvalidHuffman),
            }
        } else {
            if pos + rl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_inline(&mut ibuf[pos..pos + rl], raw);
            Ok(Some((rl, if huff { empty_huff_flags } else { 0 })))
        }
    }
    #[inline(always)]
    fn decode_lit_inline(
        dynamic: &DynamicTable, cache: &mut Option<Box<DecCache>>, block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize,
    ) -> Result<Option<LitMiss>, H2Error> {
        let b = block[pos];
        let (index, mut vpos, mode) = if b < 0x20 {
            let low = b & 0x0F;
            let (idx, ni) = if low < 0x0F {
                (low as usize, 1)
            } else if block.get(pos + 1).is_some_and(|&b1| b1 < 0x80) {
                (0x0F + (block[pos + 1] as usize), 2)
            } else {
                decode_int_cold(&block[pos..], 4)?
            };
            (idx, pos + ni, b >> 4)
        } else if (b & 0xC0) == 0x40 {
            let low = b & 0x3F;
            let (idx, ni) = if low < 0x3F {
                (low as usize, 1)
            } else if block.get(pos + 1).is_some_and(|&b1| b1 < 0x80) {
                (0x3F + (block[pos + 1] as usize), 2)
            } else {
                decode_int_cold(&block[pos..], 6)?
            };
            (idx, pos + ni, 2u8)
        } else if (b & 0x80) != 0 {
            return Ok(None);
        } else {
            return Err(H2Error::InvalidDynamicTableSizeUpdate);
        };
        if index.wrapping_sub(1) < STATIC_TABLE.len() {
            let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
            let fw_len = next_pos - pos;
            if fw_len <= FIELD_WIRE_MAX {
                let field_wire = &block[pos..next_pos];
                let dc = match cache.as_deref_mut() {
                    Some(c) => c,
                    None => Self::alloc_cache(cache),
                };
                let fidx = field_slot_idx(field_wire);
                let fields_tbl = match dc.fields.as_deref_mut() {
                    Some(f) => f,
                    None => Self::alloc_fields_dec(&mut dc.fields),
                };
                let slot = &fields_tbl[fidx];
                if (slot.wire_len as usize) == fw_len && eq_bytes_swar(&slot.wire[..fw_len], field_wire) {
                    let total = slot.total as usize;
                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                        return Ok(None);
                    }
                    copy_short_inline(&mut ibuf[bpos..bpos + total], &slot.dec[..total]);
                    return Ok(Some((next_pos, slot.nlen as usize, total, slot.meta, slot.mode, false)));
                }
            }
            let m = STATIC_META_U32[index];
            let nlen = ((m >> 12) & 0x3F) as usize;
            if bpos + nlen > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            let o = (m & 0xFFF) as usize;
            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
            let raw_rk = ((m >> 28) & 7) as u8;
            let name_prov = ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN);
            let rk = if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk };
            let vstart = bpos + nlen;
            let Some((vlen, vf)) = Self::decode_str_inline(cache, raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
            let vb = &ibuf[vstart..vstart + vlen];
            let (v_ok, p_ok) = classify_lit_value(rk, vb, vf, v_huff);
            let meta = name_prov | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3) | ((rk & 7) << 4);
            let total = nlen + vlen;
            if fw_len <= FIELD_WIRE_MAX
                && total <= FIELD_DEC_MAX
                && let Some(dc) = cache.as_deref_mut()
                && let Some(fields_tbl) = dc.fields.as_deref_mut()
            {
                let field_wire = &block[pos..next_pos];
                let slot = &mut fields_tbl[field_slot_idx(field_wire)];
                (slot.wire_len, slot.nlen, slot.total, slot.meta, slot.mode) = (fw_len as u8, nlen as u8, total as u8, meta, mode);
                copy_short_inline(&mut slot.wire[..fw_len], field_wire);
                copy_short_inline(&mut slot.dec[..total], &ibuf[bpos..bpos + total]);
            }
            return Ok(Some((next_pos, nlen, total, meta, mode, false)));
        }
        let (nlen, name_prov, rk, is_prio, r_dyn) = if index == 0 {
            let (raw_n, np, n_huff) = split_hpack_str_at(block, vpos)?;
            vpos = np;
            let Some((nl, nf)) = Self::decode_str_inline(cache, raw_n, n_huff, 0, ibuf, bpos)? else { return Ok(None) };
            let nb = &ibuf[bpos..bpos + nl];
            let (np, rk, is_p) = classify_lit_name(nb, (nf & HUFF_FLAG_CLEAN_NAME) != 0 || (!n_huff && is_valid_strict_header_name(nb)));
            (nl, np, rk, is_p, false)
        } else {
            let (padded, off, _, nl, meta) = dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
            if bpos + nl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_padded(ibuf, bpos, padded, off, nl);
            (nl, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0, true)
        };
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let vstart = bpos + nlen;
        let Some((vlen, vf)) = Self::decode_str_inline(cache, raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
        let vb = &ibuf[vstart..vstart + vlen];
        let (v_ok, p_ok) = classify_lit_value(rk, vb, vf, v_huff);
        let meta = name_prov | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3) | ((rk & 7) << 4) | (u8::from(is_prio) << 7);
        Ok(Some((next_pos, nlen, nlen + vlen, meta, mode, r_dyn)))
    }
    #[inline(always)]
    fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (padded, off, total, nlen, meta) = if index <= STATIC_TABLE.len() {
            let m = STATIC_META_U32[index];
            (&STATIC_PACKED_BUF[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8)
        } else {
            self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?
        };
        *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
        ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
        scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
        if self.has_dyn_priority
            && (meta & DYN_META_IS_PRIORITY) != 0
            && scratch.priority_val.off == u32::MAX
            && let Some(h) = scratch.block.headers().last()
        {
            scratch.priority_val = h.value;
        }
        Ok(())
    }
    #[doc = "Decodes an HPACK header block into `scratch` without per-header heap allocations."]
    #[inline(always)]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let (max_list, len) = (max_header_list_size.min(u32::MAX as usize), block.len());
        if len.wrapping_sub(1) < STATIC_FAST_CAP && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_list >= STATIC_FAST_CAP * 60 {
            if (scratch.static_len as usize) == len
                && if len == 6 {
                    ((u32::from_ne_bytes([scratch.static_indices[0], scratch.static_indices[1], scratch.static_indices[2], scratch.static_indices[3]]) ^ u32::from_ne_bytes([block[0], block[1], block[2], block[3]]))
                        | ((u16::from_ne_bytes([scratch.static_indices[4], scratch.static_indices[5]]) ^ u16::from_ne_bytes([block[4], block[5]])) as u32))
                        == 0
                } else {
                    eq_bytes_swar(&scratch.static_indices[..len], block)
                }
            {
                return Ok(());
            }
            if scratch.slow_dirty || scratch.block.len() > 16 || scratch.block.inline_parts_mut().is_none() {
                scratch.clear();
            }
            if let Some(parts) = scratch.block.inline_parts_mut() {
                let mut ok = true;
                for i in 0..len {
                    let b = block[i];
                    let idx0 = b.wrapping_sub(0x81);
                    ok &= idx0 < 61;
                    scratch.static_indices[i] = b;
                    parts.headers[i] = static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]);
                }
                if ok {
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0);
                    (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.fast_req_valid, scratch.never_indexed_mask) = (0, len as u8, SPAN_NONE, false, 0);
                    return Ok(());
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed, scratch.block_stamp, scratch.static_len) = (0, 0, 0, 0, 0);
            }
        }
        self.decode_loop(block, max_list, scratch)
    }
    #[inline(always)]
    pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        self.decode_loop(block, max_header_list_size.min(u32::MAX as usize), scratch)
    }
    #[cold]
    #[inline(never)]
    fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
        let (mut pos, mut updates) = (0usize, 0u8);
        while pos < block.len() && (block[pos] & 0xE0) == 0x20 {
            updates += 1;
            ensure!(updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
            let (new_max, n) = decode_int(&block[pos..], 5)?;
            pos += n;
            ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
            self.dynamic.set_max_size(new_max);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE && new_max <= self.required_table_size_update {
                self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
            }
        }
        ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
        Ok(pos)
    }
    #[cold]
    #[inline(never)]
    fn insert_dyn_cold(dynamic: &mut DynamicTable, has_dyn_priority: &mut bool, dyn_gen: &mut u64, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
        let ((name_prov, vf, name_known, is_prio), mut rk, (nb, vb)) =
            (((packed & 0xFF) as u8, ((packed >> 8) & 0xFF) as u8, (packed & (1 << 16)) != 0, (packed & (1 << 17)) != 0), ((packed >> 20) & 7) as u8, (name_span.as_slice(buf), val_span.as_slice(buf)));
        let np = if name_known {
            name_prov & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)
        } else {
            let (p, r, _) = classify_lit_name(nb, (name_prov & PROV_VALID_NAME) != 0 || is_valid_strict_header_name(nb));
            rk = r;
            p
        };
        let (vc, pc) =
            ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_valid_strict_header_value(vb), if rk == RK_AUTH { host_valid(vb) } else { (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (rk == RK_PATH && is_valid_strict_pchar(vb)) });
        if is_prio {
            *has_dyn_priority = true;
        }
        let meta = np | (u8::from(vc) << 1) | (u8::from(pc) << 3) | ((rk & 7) << 4) | (u8::from(is_prio) << 7);
        if val_span.off == name_span.off + name_span.len {
            let s = name_span.off as usize;
            dynamic.arena.insert_packed(&buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta, true);
        } else {
            dynamic.insert_with_meta(nb, vb, meta);
        }
        *dyn_gen = dyn_gen.wrapping_add(1);
    }
    #[cold]
    #[inline(never)]
    fn clear_err(scratch: &mut HeaderBlockScratch, e: H2Error) -> H2Error {
        scratch.clear();
        e
    }
    #[inline(never)]
    fn copy_block_slot(slot: &BlockSlot, scratch: &mut HeaderBlockScratch) {
        if scratch.slow_dirty || scratch.block.len() > 16 || scratch.block.inline_parts_mut().is_none() {
            scratch.clear();
        }
        let (parts, dl, hl) = (scratch.block.inline_parts_mut().unwrap(), slot.dec_len as usize, slot.hdr_len as usize);
        copy_padded_32(parts.buf, &slot.dec, dl);
        copy_hdrs_fast(parts.headers, &slot.headers, hl);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) =
            (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask as u32, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
    }
    #[cold]
    #[inline(never)]
    fn replay_block_slot(&mut self, rkey: u64) {
        let Self { dynamic, cache, has_dyn_priority, dyn_gen, .. } = self;
        let dc = cache.as_deref_mut().unwrap();
        let evicted = Self::replay_block_inserts(dynamic, has_dyn_priority, &dc.block);
        *dyn_gen = dyn_gen.wrapping_add(1);
        if evicted {
            (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, rkey);
        }
    }
    #[inline(always)]
    fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if len.wrapping_sub(1) < BLOCK_WIRE_MAX
            && let Some(cache) = self.cache.as_deref()
        {
            let slot = &cache.block;
            if (((slot.wire_len as usize) ^ len) | (((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) as usize)) == 0 && max_list >= (slot.list_size as usize) && eq_bytes_swar(&slot.wire[..len], block) {
                if scratch.block_stamp != slot.stamp {
                    Self::copy_block_slot(slot, scratch);
                }
                if (((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) & slot.mut_mask) != 0 {
                    self.replay_block_slot(slot.stamp);
                }
                return Ok(());
            }
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, scratch)
    }
    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        cache: &mut Option<Box<DecCache>>, block: &[u8], ibuf: &[u8], ihdrs: &[SpanHeader], (dyn_gen, prov, prio_val, fast_req): (u64, u64, Span, FastReqCache),
        (reads_dyn, req_valid, max_nl, ni_mask, ins_mask, ins_meta): (bool, bool, u16, u16, u16, [u8; 16]),
    ) -> u64 {
        let dc = match cache.as_deref_mut() {
            Some(c) => c,
            None => Self::alloc_cache(cache),
        };
        let (stamp, bpos, hpos, s) = (next_block_stamp(dc.seed), ibuf.len(), ihdrs.len(), &mut dc.block);
        let fl = (u8::from(reads_dyn) * BF_READS_DYN) | (u8::from(ins_mask != 0) * BF_MUTATES_DYN) | (u8::from(req_valid) * BF_REQ_VALID);
        (s.stamp, s.dyn_gen, s.dyn_gen_mask, s.mut_mask, s.prov, s.priority_val, s.fast_req, s.wire_len, s.dec_len, s.list_size, s.max_name_len, s.never_indexed_mask, s.ins_mask, s.hdr_len, s.flags, s.ins_meta) = (
            stamp,
            dyn_gen,
            if reads_dyn { u64::MAX } else { 0 },
            if ins_mask != 0 { u64::MAX } else { 0 },
            prov,
            prio_val,
            fast_req,
            block.len() as u16,
            bpos as u16,
            (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u16,
            max_nl,
            ni_mask,
            ins_mask,
            hpos as u8,
            fl,
            ins_meta,
        );
        s.headers[..hpos].copy_from_slice(ihdrs);
        s.wire[..block.len()].copy_from_slice(block);
        s.dec[..bpos].copy_from_slice(ibuf);
        stamp
    }
    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let pos = if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
            match self.decode_leading_size_updates(block) {
                Ok(p) => p,
                Err(e) => return Err(Self::clear_err(scratch, e)),
            }
        } else {
            0
        };
        let (mut pos, mut bpos, mut hpos, mut prov, mut rk_packed, mut max_nl, mut hi_ok, mut hi_cl) = (pos, 0usize, 0usize, 0u64, 0u64, 0u16, true, None::<usize>);
        let max_fast_hdrs = if FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_HDRS * HPACK_ENTRY_OVERHEAD <= max_list {
            FIELD_BLOCK_INLINE_HDRS
        } else if FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD <= max_list {
            16
        } else {
            0
        };
        if !self.has_dyn_priority && max_fast_hdrs > 0 {
            if scratch.slow_dirty {
                scratch.clear();
            }
            if let Some(parts) = scratch.block.inline_parts_mut() {
                let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ins_meta, mut ni_mask, mut prio_val) = (parts.buf, parts.headers, false, 0u16, [0u8; 16], 0u32, SPAN_NONE);
                let Self { dynamic, cache, has_dyn_priority, dyn_gen, last_dec_sig, .. } = self;
                let res: Result<(), H2Error> = (|| {
                    while pos < block.len() && hpos < max_fast_hdrs {
                        let bx = block[pos];
                        if bx.wrapping_sub(0x81) < 126 {
                            let (entries, dyn_buf, head, count) = dynamic.arena.ring_parts();
                            let (count, emask, top) = (if entries.is_empty() { 0 } else { count }, entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                            loop {
                                let b = block[pos];
                                if b.wrapping_sub(0x81) >= 126 {
                                    break;
                                }
                                let idx = (b & 0x7F) as usize;
                                let (total, nlen, flags, rk) = if idx <= STATIC_TABLE.len() {
                                    let m = STATIC_META_U32[idx];
                                    let total = ((m >> 18) & 0x3F) as usize;
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    let o = (m & 0xFFF) as usize;
                                    ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
                                    (total, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8)
                                } else {
                                    reads_dyn = true;
                                    let dyn_idx = idx - STATIC_TABLE.len() - 1;
                                    if dyn_idx >= count {
                                        return Err(H2Error::InvalidTableIndex);
                                    }
                                    let e = entries[top.wrapping_sub(dyn_idx) & emask];
                                    let total = (e.name_len + e.val_len) as usize;
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total);
                                    (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                                };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                                if hpos < 16 {
                                    prov |= pack_prov(flags) << hpos;
                                    rk_packed |= (rk as u64) << (hpos * 4);
                                } else if rk == RK_CL && hi_cl.is_none() {
                                    hi_cl = Some(hpos);
                                } else {
                                    hi_ok &= rk == RK_REG && (flags & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
                                }
                                max_nl = max_nl.max(nlen as u16);
                                bpos += total;
                                hpos += 1;
                                pos += 1;
                                if pos >= block.len() || hpos >= max_fast_hdrs {
                                    break;
                                }
                            }
                            continue;
                        }
                        let Some((next_pos, nlen, total, meta, mode, r_dyn)) = Self::decode_lit_inline(dynamic, cache, block, pos, ibuf, bpos)? else { break };
                        reads_dyn |= r_dyn;
                        let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                        ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                        let rk = (meta >> 4) & 7;
                        if hpos < 16 {
                            prov |= pack_prov(meta) << hpos;
                            rk_packed |= (rk as u64) << (hpos * 4);
                        } else if rk == RK_CL && hi_cl.is_none() {
                            hi_cl = Some(hpos);
                        } else {
                            hi_ok &= rk == RK_REG && (meta & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
                        }
                        max_nl = max_nl.max(nlen as u16);
                        ni_mask |= ((mode & 1) as u32) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 && prio_val.off == u32::MAX {
                            prio_val = val_span;
                        }
                        let name_off = bpos;
                        bpos += total;
                        pos = next_pos;
                        if mode == 2 {
                            if hpos < 16 {
                                ins_mask |= 1u16 << hpos;
                                ins_meta[hpos] = meta;
                            }
                            if (meta & DYN_META_IS_PRIORITY) != 0 {
                                *has_dyn_priority = true;
                            }
                            dynamic.arena.insert_packed(&ibuf[name_off..bpos], nlen, meta, true);
                            *dyn_gen = dyn_gen.wrapping_add(1);
                        }
                        hpos += 1;
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    return Err(Self::clear_err(scratch, e));
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, prov);
                (scratch.block_stamp, scratch.static_len, scratch.never_indexed_mask, scratch.priority_val, scratch.max_name_len) = (0, 0, ni_mask, prio_val, max_nl);
                if pos == block.len() {
                    let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], prov, rk_packed, hi_ok, hi_cl);
                    (scratch.fast_req, scratch.fast_req_valid) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some());
                    if can_cache && hpos <= 16 && bpos <= BLOCK_DEC_MAX && !(reads_dyn && ins_mask != 0) {
                        let sig = quick_wire_sig(block, if reads_dyn { *dyn_gen } else { 0 });
                        if sig == *last_dec_sig {
                            scratch.block_stamp =
                                Self::cache_block_slot(cache, block, &ibuf[..bpos], &ihdrs[..hpos], (*dyn_gen, prov, prio_val, scratch.fast_req), (reads_dyn, freq.is_some(), max_nl, ni_mask as u16, ins_mask, ins_meta));
                        } else {
                            *last_dec_sig = sig;
                        }
                    }
                    return Ok(());
                }
                return self.decode_loop_slow(block, (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list), scratch);
            }
        }
        scratch.clear();
        self.decode_loop_slow(block, (pos, 0, max_list), scratch)
    }
    #[inline(never)]
    fn decode_loop_slow(&mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        (scratch.block_stamp, scratch.slow_dirty) = (0, true);
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = if b < 0xFF { ((b & 0x7F) as usize, 1) } else { decode_int(&block[pos..], 7)? };
                pos += n;
                self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                continue;
            }
            ensure!((b & 0xE0) != 0x20, H2Error::InvalidDynamicTableSizeUpdate);
            let (pb, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
            let low = b & mask;
            let index = if low < mask {
                pos += 1;
                low as usize
            } else {
                let (idx, n) = decode_int(&block[pos..], pb)?;
                pos += n;
                idx
            };
            let rem_budget = max_list.saturating_sub(list_size);
            ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
            let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
            let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_TABLE.len() {
                let m = STATIC_META_U32[index];
                let nl = ((m >> 12) & 0x3F) as usize;
                ensure!(nl <= max_kv, H2Error::HeaderListTooLarge);
                let raw_rk = ((m >> 28) & 7) as u8;
                (
                    scratch.block.append_bytes_padded(&STATIC_PACKED_BUF, (m & 0xFFF) as usize, nl),
                    ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN),
                    true,
                    if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk },
                    false,
                )
            } else if index == 0 {
                let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?;
                pos += n;
                let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0 && span.len != 0;
                let (np, rk, is_p) = classify_lit_name(span.as_slice(scratch.block.buffer()), clean_n);
                (span, np, clean_n, rk, is_p)
            } else {
                let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge);
                (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
            };
            let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?;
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
            if is_prio && scratch.priority_val.off == u32::MAX {
                scratch.priority_val = val_span;
            }
            if mode == 2 {
                Self::insert_dyn_cold(
                    &mut self.dynamic,
                    &mut self.has_dyn_priority,
                    &mut self.dyn_gen,
                    scratch.block.buffer(),
                    name_span,
                    val_span,
                    (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20),
                );
            }
        }
        scratch.fast_req_valid = false;
        Ok(())
    }
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! { #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table."; }

    #[doc = "Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled."]
    #[inline]
    pub const fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(max_table_size),
            exact_slots: ExactHashIndex::new(),
            name_slots: DynHashIndex::new(),
            hash_seed: 0,
            dyn_gen: 0,
            last_enc_sig: 0,
            use_huffman: true,
            fast_flags: if max_table_size == 0 { 1 } else { 3 },
            announced_size: max_table_size,
            pending_min_size: None,
            pending_final_size: None,
            enc_sec: None,
            huff_enc: None,
        }
    }
    #[inline(always)]
    fn sync_fast_flags(&mut self) {
        self.fast_flags = if self.pending_min_size.is_some() {
            3
        } else if self.dynamic.max_size() == 0 {
            u8::from(self.use_huffman)
        } else if !self.dynamic.is_empty() {
            2
        } else {
            3
        };
    }
    #[cold]
    #[inline(never)]
    fn init_seed(&mut self) -> u64 {
        let s = ((next_seed32() as u64) << 32) | (next_seed32() as u64) | 1;
        self.hash_seed = s;
        s
    }
    #[inline(always)]
    fn seed(&mut self) -> u64 {
        if self.hash_seed != 0 {
            self.hash_seed
        } else {
            self.init_seed()
        }
    }
    #[doc = "Enables or disables automatic Huffman encoding of string literals."]
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        self.use_huffman = use_huffman;
        self.sync_fast_flags();
    }
    #[doc = "Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block."]
    pub fn set_max_table_size(&mut self, new_max: usize) {
        if new_max != self.dynamic.max_size() || new_max < self.announced_size || self.pending_min_size.is_some() {
            self.queue_size_update(new_max);
        }
    }
    #[inline]
    pub(crate) fn queue_size_update(&mut self, new_max: usize) {
        self.dynamic.set_max_size(new_max);
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        if self.dynamic.is_empty() {
            self.exact_slots.clear();
            self.name_slots.clear();
        }
        (self.pending_min_size, self.pending_final_size) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max));
        self.fast_flags = 3;
    }
    #[inline]
    pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) {
        if let Some(m) = self.pending_min_size {
            encode_int(m, 5, 0x20, out);
            if let Some(f) = self.pending_final_size
                && f != m
            {
                encode_int(f, 5, 0x20, out);
            }
        }
    }
    #[inline]
    pub(crate) fn commit_pending_size_updates(&mut self) {
        if let Some(m) = self.pending_min_size.take() {
            self.announced_size = self.pending_final_size.take().unwrap_or(m);
            self.sync_fast_flags();
        }
    }
    #[cold]
    #[inline(never)]
    fn alloc_enc_sec(slot: &mut Option<Box<EncSecSlot>>) -> &mut EncSecSlot {
        slot.insert(Box::new(EMPTY_ENC_SEC))
    }
    #[cold]
    #[inline(never)]
    fn alloc_huff_enc() -> Box<[HuffEncSlot; HUFF_ENC_CACHE_SLOTS]> {
        Box::new([EMPTY_HUFF_ENC_SLOT; HUFF_ENC_CACHE_SLOTS])
    }
    #[inline(always)]
    fn enc_sec_matches(sec: &EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64) -> bool {
        if sec.meta != ((headers.len() as u16) | ((flags as u16) << 8)) || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return false;
        }
        let mut diff = 0u64;
        for (&(k, v), h) in headers.iter().zip(&sec.hdrs) {
            let (nl, vl) = (k.len(), v.len());
            if nl > ENC_SEC_NAME_MAX || vl > ENC_SEC_VAL_MAX || ((nl | (vl << 16)) ^ (h.nl_vl as usize)) != 0 {
                return false;
            }
            diff |= diff_le16(&h.name, k, nl) | diff_le44(&h.val, v, vl);
        }
        diff == 0
    }
    #[cold]
    #[inline(never)]
    fn store_enc_sec(sec: &mut EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64, wire: &[u8]) {
        if wire.len() > ENC_SEC_WIRE_MAX || headers.len() > ENC_SEC_HDR_MAX {
            return;
        }
        for &(n, v) in headers {
            if n.len() > ENC_SEC_NAME_MAX || v.len() > ENC_SEC_VAL_MAX {
                return;
            }
        }
        for (i, &(n, v)) in headers.iter().enumerate() {
            let h = &mut sec.hdrs[i];
            h.nl_vl = (n.len() as u32) | ((v.len() as u32) << 16);
            h.name[..n.len()].copy_from_slice(n);
            h.val[..v.len()].copy_from_slice(v);
        }
        (sec.dyn_gen, sec.dyn_gen_mask, sec.wire_len, sec.meta) = (dyn_gen, if (flags & 2) != 0 { u64::MAX } else { 0 }, wire.len() as u16, (headers.len() as u16) | ((flags as u16) << 8));
        sec.wire[..wire.len()].copy_from_slice(wire);
    }
    #[inline(always)]
    fn maybe_cache_enc_sec(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8]) {
        if headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX && wire.len() <= ENC_SEC_WIRE_MAX {
            let sig = quick_headers_sig(headers, flags);
            if sig == self.last_enc_sig {
                let dyn_gen = if (flags & 2) != 0 { self.dyn_gen } else { 0 };
                let sec = match self.enc_sec.as_deref_mut() {
                    Some(s) => s,
                    None => Self::alloc_enc_sec(&mut self.enc_sec),
                };
                Self::store_enc_sec(sec, headers, flags, dyn_gen, wire);
            } else {
                self.last_enc_sig = sig;
            }
        }
    }
    #[inline(always)]
    fn encode_str_into<S: ByteSink + ?Sized>(s: &[u8], use_huffman: bool, huff_cache: Option<&mut [HuffEncSlot; HUFF_ENC_CACHE_SLOTS]>, out: &mut S) -> Result<(), SinkOverflow> {
        let slen = s.len();
        if use_huffman
            && slen > 2
            && slen <= HUFF_ENC_IN_MAX
            && let Some(hc) = huff_cache
        {
            let slot = &mut hc[huff_slot_idx(s)];
            if (slot.in_len as usize) == slen && eq_bytes_swar(&slot.input[..slen], s) {
                return out.try_extend_from_slice(&slot.wire[..slot.wire_len as usize]);
            }
            let mut tmp = [0u8; HUFF_ENC_IN_MAX + 1];
            let wl = if let Some(hlen) = huffman_encode_outlined(s, &mut tmp[1..slen]) {
                tmp[0] = 0x80 | (hlen as u8);
                1 + hlen
            } else {
                tmp[0] = slen as u8;
                copy_short_inline(&mut tmp[1..1 + slen], s);
                1 + slen
            };
            slot.in_len = slen as u8;
            slot.wire_len = wl as u8;
            copy_short_inline(&mut slot.input[..slen], s);
            copy_short_inline(&mut slot.wire[..wl], &tmp[..wl]);
            return out.try_extend_from_slice(&tmp[..wl]);
        }
        encode_string_prefixed(s, 7, 0x80, 0x00, use_huffman, out)
    }
    #[inline(always)]
    fn encode_header_core<S: ByteSink + ?Sized>(
        &self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, mut huff_cache: Option<&mut [HuffEncSlot; HUFF_ENC_CACHE_SLOTS]>, out: &mut S,
    ) -> Result<(bool, Option<PendingDynInsert>), SinkOverflow> {
        if mode != IndexingMode::Indexed {
            let prefix_mask = if mode == IndexingMode::NeverIndexed || is_sensitive_header(name) { 0x10 } else { 0x00 };
            let nidx = find_static(name, value).map(|(i, _)| i).or_else(|| (!self.dynamic.is_empty()).then(|| self.find_dyn_name(seeded_hash_slice(self.hash_seed, name) as usize, name)).flatten()).unwrap_or(0);
            prefixed_int::encode_into(nidx as u64, 4, prefix_mask, out)?;
            if nidx == 0 {
                Self::encode_str_into(name, self.use_huffman, None, out)?;
            }
            Self::encode_str_into(value, self.use_huffman, None, out)?;
            return Ok((false, None));
        }
        if let Some(b) = find_static_exact_warm(name, value) {
            out.try_push(b)?;
            return Ok((true, None));
        }
        let mut he_opt = None;
        if !self.exact_slots.slots.is_empty() {
            let he = seeded_hash_pair(self.hash_seed, name, value) as usize;
            if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, name, value) {
                prefixed_int::encode_into(didx as u64, 7, 0x80, out)?;
                return Ok((true, None));
            }
            he_opt = Some(he);
        }
        let (name_idx, static_idx, hn_opt) = match find_static(name, value) {
            Some((idx, true)) => {
                out.try_push(0x80 | (idx as u8))?;
                return Ok((true, None));
            }
            Some((idx, false)) => (idx, idx as u8, Some(0usize)),
            None => {
                if !self.name_slots.slots.is_empty() {
                    let hn = seeded_hash_slice(self.hash_seed, name) as usize;
                    (self.find_dyn_name(hn, name).unwrap_or(0), 0u8, Some(hn))
                } else {
                    (0, 0u8, None)
                }
            }
        };
        let sens = (static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0) || (static_idx == 0 && is_sensitive_header(name));
        let vol = static_idx != 0 && ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0;
        let max_sz = self.dynamic.max_size();
        let max_entry = if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
        let can_index = allow_insert && max_sz > 0 && !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= max_entry;
        let (pb, pm) = if sens {
            (4u8, 0x10u8)
        } else if !can_index {
            (4u8, 0x00u8)
        } else {
            (6u8, 0x40u8)
        };
        prefixed_int::encode_into(name_idx as u64, pb, pm, out)?;
        if name_idx == 0 {
            Self::encode_str_into(name, self.use_huffman, huff_cache.as_deref_mut(), out)?;
        }
        Self::encode_str_into(value, self.use_huffman, huff_cache, out)?;
        Ok((false, can_index.then_some((hn_opt, he_opt, static_idx))))
    }
    #[inline(always)]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        let seed = self.seed();
        let he = he_opt.unwrap_or_else(|| seeded_hash_pair(seed, name, value) as usize);
        let hn = hn_opt.unwrap_or_else(|| if static_idx != 0 { 0 } else { seeded_hash_slice(seed, name) as usize });
        self.insert_dyn(hn, he, static_idx, name, value);
    }
    #[inline(always)]
    fn encode_pairs_core<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], use_huff_cache: bool, out: &mut S) -> Result<bool, SinkOverflow> {
        let allow_insert = self.dynamic.max_size() > 0;
        let mut huff_box = if use_huff_cache && self.use_huffman { Some(self.huff_enc.take().unwrap_or_else(Self::alloc_huff_enc)) } else { None };
        let mut all_indexed = true;
        let res = (|| {
            for &(n, v) in headers {
                let (indexed, ins) = self.encode_header_core(n, v, IndexingMode::Indexed, allow_insert, huff_box.as_deref_mut(), out)?;
                all_indexed &= indexed;
                if let Some((hn_opt, he_opt, static_idx)) = ins {
                    self.commit_insert(n, v, hn_opt, he_opt, static_idx);
                }
            }
            Ok(all_indexed)
        })();
        if let Some(hb) = huff_box {
            self.huff_enc = Some(hb);
        }
        res
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn snapshot(&self) -> HpackSnapshot {
        HpackSnapshot { dynamic: self.dynamic.clone(), exact_slots: self.exact_slots.clone(), name_slots: self.name_slots.clone(), dyn_gen: self.dyn_gen, fast_flags: self.fast_flags }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn restore(&mut self, snap: HpackSnapshot) {
        self.dynamic = snap.dynamic;
        self.exact_slots = snap.exact_slots;
        self.name_slots = snap.name_slots;
        self.dyn_gen = snap.dyn_gen;
        self.fast_flags = snap.fast_flags;
    }
    #[inline]
    pub(crate) fn encode_validated_into<'a, E>(
        &mut self, headers: crate::outbound::OutboundHeaders<'a>, out: &mut Vec<u8>, mut validate: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), E>,
    ) -> Result<Option<HpackSnapshot>, E> {
        self.peek_pending_size_updates(out);
        let allow_insert = self.dynamic.max_size() > 0;
        out.reserve(match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => h.len(),
            crate::outbound::OutboundHeaders::Modes(h) => h.len(),
        });
        let mut snap: Option<HpackSnapshot> = None;
        let mut step = |this: &mut Self, n: &'a [u8], v: &'a [u8], mode: IndexingMode| -> Result<(), E> {
            if let Err(e) = validate(n, v) {
                if let Some(s) = snap.take() {
                    this.restore(s);
                }
                return Err(e);
            }
            if let Ok((_, Some((hn_opt, he_opt, static_idx)))) = this.encode_header_core(n, v, mode, allow_insert, None, out) {
                if snap.is_none() {
                    snap = Some(this.snapshot());
                }
                this.commit_insert(n, v, hn_opt, he_opt, static_idx);
            }
            Ok(())
        };
        match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => {
                for &(n, v) in h {
                    step(self, n, v, IndexingMode::Indexed)?;
                }
            }
            crate::outbound::OutboundHeaders::Modes(h) => {
                for &(n, v, m) in h {
                    step(self, n, v, m)?;
                }
            }
        }
        Ok(snap)
    }
    #[cold]
    #[inline(never)]
    fn rehash_exact(&mut self) {
        let (seed, count, inserted, dropped) = (self.seed(), self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count());
        let need = (count * 4).max(HASH_INIT_CAP).next_power_of_two();
        self.exact_slots.slots.clear();
        self.exact_slots.init(need);
        for rel in 0..count {
            if let Some((name, val)) = self.dynamic.get(rel)
                && name.len() <= u16::MAX as usize
                && val.len() <= u16::MAX as usize
            {
                let tag = (inserted - rel as u64) as u32;
                if tag != 0 {
                    let h = seeded_hash_pair(seed, name, val);
                    self.exact_slots.insert(h as usize, ExactSlot { tag, nl_vl: (name.len() as u32) | ((val.len() as u32) << 16), hash: h as u32 }, dropped as u32, count as u32);
                }
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn rehash_names(&mut self) {
        let (seed, count, inserted, dropped) = (self.seed(), self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count());
        let need = (count * 4).max(HASH_INIT_CAP).next_power_of_two();
        self.name_slots.slots.clear();
        self.name_slots.init(need);
        for rel in (0..count).rev() {
            if let Some((name, _)) = self.dynamic.get(rel)
                && let Some(e) = self.dynamic.arena.get_newest_meta(rel)
                && e.meta == 0
            {
                let tag = (inserted - rel as u64) as u32;
                if tag != 0 {
                    let h = seeded_hash_slice(seed, name);
                    self.name_slots.insert(h as usize, NameSlot { tag, hash: h as u32 }, dropped as u32, count as u32);
                }
            }
        }
    }
    #[inline(always)]
    fn find_dyn_exact(&self, buf: &[u8], he: usize, name: &[u8], value: &[u8]) -> Option<usize> {
        let (slots, nl, vl) = (self.exact_slots.slots.as_slice(), name.len(), value.len());
        if slots.is_empty() || (nl | vl) > u16::MAX as usize {
            return None;
        }
        let ((entries, head, count), mask) = (self.dynamic.arena.entry_ring_parts(), slots.len() - 1);
        let (emask, dropped, inserted, h32, want_nl_vl, mut i) =
            (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32, he as u32, (nl as u32) | ((vl as u32) << 16), he & mask);
        for _ in 0..HASH_MAX_PROBE {
            let s = slots[i];
            if s.tag == 0 {
                return None;
            } else if ((s.hash ^ h32) | (s.nl_vl ^ want_nl_vl)) == 0 {
                let rel = s.tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
                if rel < count {
                    let off = entries[head.wrapping_add(rel) & emask].off as usize;
                    let e = &buf[off..off + nl + vl];
                    if eq_bytes_swar(&e[nl..], value) && eq_bytes_swar(&e[..nl], name) {
                        return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(s.tag)) as usize);
                    }
                }
            }
            i = (i + 1) & mask;
        }
        None
    }
    #[inline]
    fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
        let slots = self.name_slots.slots.as_slice();
        if slots.is_empty() {
            return None;
        }
        let (buf, (entries, head, count), mask) = (self.dynamic.arena.buffer(), self.dynamic.arena.entry_ring_parts(), slots.len() - 1);
        let (emask, dropped, inserted, h32, mut i) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32, h_name as u32, h_name & mask);
        for _ in 0..HASH_MAX_PROBE {
            let s = slots[i];
            if s.tag == 0 {
                return None;
            } else if s.hash == h32 {
                let rel = s.tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
                if rel < count {
                    let e = entries[head.wrapping_add(rel) & emask];
                    if e.meta == 0 && (e.name_len as usize) == name.len() && eq_bytes_swar(&buf[e.off as usize..e.off as usize + name.len()], name) {
                        return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(s.tag)) as usize);
                    }
                }
            }
            i = (i + 1) & mask;
        }
        None
    }
    #[inline]
    fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 {
            return;
        }
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else {
            if self.dynamic.is_empty() {
                self.exact_slots.clear();
                self.name_slots.clear();
                self.sync_fast_flags();
            }
            return;
        };
        if self.fast_flags != 2 && self.pending_min_size.is_none() {
            self.fast_flags = 2;
        }
        let (tag, dropped, count) = ((abs + 1) as u32, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32);
        if tag == 0 {
            self.exact_slots.clear();
            self.name_slots.clear();
            return;
        }
        if name.len() <= u16::MAX as usize
            && value.len() <= u16::MAX as usize
            && self.exact_slots.insert(h_exact, ExactSlot { tag, nl_vl: (name.len() as u32) | ((value.len() as u32) << 16), hash: h_exact as u32 }, dropped, count)
        {
            self.rehash_exact();
        }
        if static_idx == 0 && self.name_slots.insert(h_name, NameSlot { tag, hash: h_name as u32 }, dropped, count) {
            self.rehash_names();
        }
    }
    #[cold]
    #[inline(never)]
    fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
        self.peek_pending_size_updates(out);
        self.commit_pending_size_updates();
    }
    #[inline(always)]
    fn find_warm_exact(&self, buf: &[u8], seed: u64, n: &[u8], v: &[u8]) -> Result<Result<u8, usize>, usize> {
        if let Some(b) = find_static_exact_warm(n, v) {
            return Ok(Ok(b));
        }
        let he = seeded_hash_pair(seed, n, v) as usize;
        match self.find_dyn_exact(buf, he, n, v) {
            Some(didx) if didx < 127 => Ok(Ok(0x80 | (didx as u8))),
            Some(didx) => Ok(Err(didx)),
            None => Err(he),
        }
    }
    #[inline]
    pub(crate) fn try_encode_warm_indexed_validated<'a, E>(&self, headers: &[(&'a [u8], &'a [u8])], dst: &mut [u8], mut validate: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), E>) -> Result<Option<usize>, E> {
        if self.pending_min_size.is_some() || self.dynamic.is_empty() || headers.len() > dst.len() {
            return Ok(None);
        }
        let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed);
        for (i, &(n, v)) in headers.iter().enumerate() {
            let Ok(Ok(b)) = self.find_warm_exact(buf, seed, n, v) else { return Ok(None) };
            validate(n, v)?;
            dst[i] = b;
        }
        Ok(Some(headers.len()))
    }
    #[cold]
    #[inline(never)]
    fn encode_into_slice_transactional(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        let mut scratch_enc = HpackEncoder {
            dynamic: self.dynamic.clone(),
            exact_slots: self.exact_slots.clone(),
            name_slots: self.name_slots.clone(),
            hash_seed: self.hash_seed,
            dyn_gen: self.dyn_gen,
            last_enc_sig: self.last_enc_sig,
            use_huffman: self.use_huffman,
            fast_flags: self.fast_flags,
            announced_size: self.announced_size,
            pending_min_size: self.pending_min_size,
            pending_final_size: self.pending_final_size,
            enc_sec: None,
            huff_enc: None,
        };
        let mut sink = SliceSink::new(dst);
        let all_indexed = scratch_enc.encode_pairs_core(headers, false, &mut sink).ok()?;
        let written = sink.len();
        self.dynamic = scratch_enc.dynamic;
        self.exact_slots = scratch_enc.exact_slots;
        self.name_slots = scratch_enc.name_slots;
        self.hash_seed = scratch_enc.hash_seed;
        self.dyn_gen = scratch_enc.dyn_gen;
        self.fast_flags = scratch_enc.fast_flags;
        if all_indexed && self.dynamic.max_size() > 0 {
            self.maybe_cache_enc_sec(headers, 2, &dst[..written]);
        }
        Some(written)
    }
    #[doc = "Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending."]
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        if self.pending_min_size.is_some() {
            return None;
        }
        let flags = self.fast_flags;
        if flags <= 2
            && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
            && Self::enc_sec_matches(sec, headers, flags, self.dyn_gen)
        {
            let wlen = sec.wire_len as usize;
            if wlen <= dst.len() {
                copy_short_inline(&mut dst[..wlen], &sec.wire[..wlen]);
                return Some(wlen);
            }
            return None;
        }
        let dyn_enabled = self.dynamic.max_size() > 0;
        let worst_case = headers.iter().fold(0usize, |acc, &(n, v)| acc.saturating_add(n.len()).saturating_add(v.len()).saturating_add(30));
        if dyn_enabled && dst.len() < worst_case {
            return self.encode_into_slice_transactional(headers, dst);
        }
        let mut sink = SliceSink::new(dst);
        let all_indexed = self.encode_pairs_core(headers, false, &mut sink).ok()?;
        let written = sink.len();
        if all_indexed && dyn_enabled {
            self.maybe_cache_enc_sec(headers, 2, &dst[..written]);
        }
        Some(written)
    }
    #[inline(never)]
    fn encode_into_miss(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        let flags = self.fast_flags;
        let use_huff_cache = flags == 1;
        let mut sink = StagedVecSink::new(out);
        let all_indexed = self.encode_pairs_core(headers, use_huff_cache, &mut sink).unwrap_or(false);
        if let Some(pos) = sink.finish()
            && (flags <= 1 || (flags == 2 && all_indexed))
        {
            let start = out.len() - pos;
            self.maybe_cache_enc_sec(headers, flags, &out[start..]);
        }
    }
    #[doc = "Encodes a slice of `(name, value)` header pairs into `out`."]
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let flags = self.fast_flags;
        if flags <= 2
            && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
            && Self::enc_sec_matches(sec, headers, flags, self.dyn_gen)
        {
            push_wire_fast(&sec.wire, sec.wire_len as usize, out);
            return;
        }
        self.encode_into_miss(headers, out);
    }
    #[doc = "Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`]."]
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
    }
    #[doc = "Encodes a slice of `(name, value, IndexingMode)` headers into `out`."]
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        out.reserve(headers.len());
        let allow_insert = self.dynamic.max_size() > 0;
        for &(name, value, mode) in headers {
            if let Ok((_, Some((hn_opt, he_opt, static_idx)))) = self.encode_header_core(name, value, mode, allow_insert, None, out) {
                self.commit_insert(name, value, hn_opt, he_opt, static_idx);
            }
        }
    }
    #[doc = "Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first."]
    #[inline]
    pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        let _ = self.encode_header_core(name, value, IndexingMode::NeverIndexed, false, None, out);
    }
    #[inline]
    fn peek_pending_size_updates_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some(m) = self.pending_min_size {
            prefixed_int::encode_into(m as u64, 5, 0x20, out)?;
            if let Some(f) = self.pending_final_size
                && f != m
            {
                prefixed_int::encode_into(f as u64, 5, 0x20, out)?;
            }
        }
        Ok(())
    }
    #[doc = "Transactionally encodes a slice of `(name, value)` header pairs into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`]."]
    pub fn encode_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, SinkOverflow> {
        if self.pending_min_size.is_none() {
            let flags = self.fast_flags;
            if flags <= 2
                && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
                && let Some(sec) = self.enc_sec.as_deref()
                && Self::enc_sec_matches(sec, headers, flags, self.dyn_gen)
            {
                let wlen = sec.wire_len as usize;
                out.try_extend_from_slice(&sec.wire[..wlen])?;
                return Ok(wlen);
            }
        }
        let start = out.len();
        if let Err(e) = self.peek_pending_size_updates_into(out) {
            out.truncate(start);
            return Err(e);
        }
        let snap = (!out.is_unbounded() && self.dynamic.max_size() > 0).then(|| self.snapshot());
        if let Err(e) = self.encode_pairs_core(headers, false, out) {
            if let Some(s) = snap {
                self.restore(s);
            }
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }
    #[doc = "Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written."]
    #[inline]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink(&[(name, value, mode)], out)
    }
    #[doc = "Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`]."]
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        let start = out.len();
        if let Err(e) = self.peek_pending_size_updates_into(out) {
            out.truncate(start);
            return Err(e);
        }
        out.reserve(headers.len());
        let allow_insert = self.dynamic.max_size() > 0;
        let bounded = !out.is_unbounded();
        let mut snap: Option<HpackSnapshot> = None;
        for &(name, value, mode) in headers {
            match self.encode_header_core(name, value, mode, allow_insert, None, out) {
                Ok((_, Some((hn_opt, he_opt, static_idx)))) => {
                    if bounded && snap.is_none() {
                        snap = Some(self.snapshot());
                    }
                    self.commit_insert(name, value, hn_opt, he_opt, static_idx);
                }
                Ok((_, None)) => {}
                Err(e) => {
                    if let Some(s) = snap {
                        self.restore(s);
                    }
                    out.truncate(start);
                    return Err(e);
                }
            }
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }
    #[doc = "Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written."]
    #[inline]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        let start = out.len();
        if let Err(e) = self.peek_pending_size_updates_into(out).and_then(|()| self.encode_header_core(name, value, IndexingMode::NeverIndexed, false, None, out).map(|_| ())) {
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }
}
pub(crate) struct HpackSnapshot {
    dynamic: DynamicTable,
    exact_slots: ExactHashIndex,
    name_slots: DynHashIndex,
    dyn_gen: u64,
    fast_flags: u8,
}
