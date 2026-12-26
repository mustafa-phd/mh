//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table backed by `marbhttp-header-secure`.
//!
//! ```
//! use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
//! let (mut enc, mut dec, mut sc, mut block) = (HpackEncoder::new(4096), HpackDecoder::new(4096), HeaderBlockScratch::new(), Vec::new());
//! enc.encode_into(&[(b":method", b"GET"), (b":path", b"/hello")], &mut block);
//! dec.decode_into(&block, &mut sc, 8192).unwrap();
//! assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/hello".as_slice())]);
//! ```

use crate::{error::H2Error, sched::next_seed32};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::{
    binary_http::{
        copy_padded_32, copy_short_inline, copy_short_padded, encode_string_prefixed, eq_bytes_swar, fast_hash_slice, is_forbidden_header_name, is_sensitive_header, is_valid_strict_header_name,
        is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, read_u32_ne, read_u64_ne, BinaryRequestHead, DynamicArena, FieldBlock, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD,
        FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, parse_content_length,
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
const STATIC_PACKED_BYTES: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = {
    let (mut buf, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], 0usize, 0usize);
    while i < STATIC_RAW.len() {
        let ((k, v), mut j, mut m) = (STATIC_RAW[i], 0usize, 0usize);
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
static STATIC_PACKED_BUF: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = STATIC_PACKED_BYTES;
static STATIC_META_U32: [u32; 64] = {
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
/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = {
    let (mut t, mut off, mut i) = ([(&[] as &[u8], &[] as &[u8]); 61], 0usize, 0usize);
    while i < 61 {
        let (k, v) = STATIC_RAW[i];
        let (nl, vl) = (k.len(), v.len());
        t[i] = (STATIC_PACKED_BYTES.split_at(off).1.split_at(nl).0, STATIC_PACKED_BYTES.split_at(off + nl).1.split_at(vl).0);
        off += nl + vl;
        i += 1;
    }
    t
};

const STATIC_LEN: usize = STATIC_RAW.len();
const STATIC_FAST_CAP: usize = 6;
const NO_REQ_TABLE_SIZE_UPDATE: usize = usize::MAX;
const DYN_META_IS_PRIORITY: u8 = 1 << 7;
const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
const ZERO_SPAN: Span = Span { off: 0, len: 0 };
const HASH_INIT_CAP: usize = 128;
const HASH_MAX_PROBE: usize = 16;
const BLOCK_WIRE_MAX: usize = 256;
const BLOCK_DEC_MAX: usize = 384;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;
const ENC_SEC_HDR_MAX: usize = 10;
const ENC_SEC_NAME_MAX: usize = 16;
const ENC_SEC_VAL_MAX: usize = 44;
const ENC_SEC_WIRE_MAX: usize = 256;
const TX_STACK_CAP: usize = 16;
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
fn quick_wire_sig(block: &[u8], dyn_gen: u64) -> u64 {
    let len = block.len();
    let (w0, w1, wm) = if len >= 8 {
        (read_u64_ne(block), read_u64_ne(&block[len - 8..]), read_u32_ne(&block[len >> 1..]) as u64)
    } else if len >= 4 {
        (read_u32_ne(block) as u64, read_u32_ne(&block[len - 4..]) as u64, block[len >> 1] as u64)
    } else if len > 0 {
        (block[0] as u64, block[len - 1] as u64, block[len >> 1] as u64)
    } else {
        (0, 0, 0)
    };
    let h = (w0 ^ w1.rotate_left(17) ^ (wm << 23) ^ ((len as u64) << 48) ^ dyn_gen).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 32)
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
        h ^= read_u32_ne(&s[s.len() >> 1..]) as u64;
    } else if s.len() >= 3 {
        h ^= (s[s.len() >> 1] as u64) << 24;
    }
    finalize_hash(h)
}
#[inline(always)]
fn static_name_hash(seed: u64, static_idx: usize) -> u64 {
    finalize_hash(seed ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}
#[inline(always)]
fn mix_val_hash(hn: u64, v: &[u8]) -> u64 {
    let mut h = hn ^ fast_hash_slice(v).rotate_left(17) ^ ((v.len() as u64) << 40);
    if v.len() > 8 {
        h ^= (read_u32_ne(&v[v.len() >> 1..]) as u64) << 16;
    } else if v.len() >= 3 {
        h ^= (v[v.len() >> 1] as u64) << 16;
    }
    finalize_hash(h)
}
#[inline(always)]
const fn tx_name_bit(name: &[u8]) -> u64 {
    let len = name.len();
    let h = if len > 0 { (name[0] as u64) ^ ((name[len - 1] as u64) << 8) ^ ((len as u64) << 16) } else { 0 };
    1u64 << ((h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as u32)
}
#[inline(always)]
const fn pack_exact_fp(h: u64, nl: usize, vl: usize) -> u32 {
    ((h as u32) ^ ((nl as u32) << 16) ^ (vl as u32)) | 1
}
static BLOCK_STAMP: AtomicU32 = AtomicU32::new(2);
#[inline(always)]
fn next_block_stamp(seed: u32) -> u64 {
    ((seed as u64) << 32) | ((BLOCK_STAMP.fetch_add(2, Ordering::Relaxed) & !1) as u64)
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
    let (n, mut h) = (headers.len(), ((headers.len() as u64) << 8) | (flags as u64));
    for idx in [0, n >> 1, n.saturating_sub(2)] {
        let (k, v) = headers[idx];
        let kb = if k.len() >= 4 { read_u32_ne(&k[k.len() - 4..]) as u64 } else { k.first().copied().unwrap_or(0) as u64 };
        let vb = if v.len() >= 4 { read_u32_ne(&v[v.len() - 4..]) as u64 } else { v.last().copied().unwrap_or(0) as u64 };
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
    prefix_wire_len: u16,
    prefix_dec_len: u16,
    prefix_max_nl: u16,
    prefix_ni_mask: u16,
    hdr_len: u8,
    flags: u8,
    prefix_reads_dyn: u8,
    tail_name_wlen: u8,
    tail_name_meta: u8,
    tail_mode: u8,
    _pad: [u8; 6],
    prefix_prov: u64,
    prefix_rk_packed: u64,
    prefix_prio_val: Span,
    wire: [u8; BLOCK_WIRE_MAX],
    prov: u64,
    priority_val: Span,
    fast_req: FastReqCache,
    ins_meta: [u8; 16],
    headers: [SpanHeader; 16],
    dec: [u8; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD],
}
#[derive(Clone, Debug)]
struct DecCache {
    block: BlockSlot,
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
    prefix_wire_len: 0,
    prefix_dec_len: 0,
    prefix_max_nl: 0,
    prefix_ni_mask: 0,
    hdr_len: 0,
    flags: 0,
    prefix_reads_dyn: 0,
    tail_name_wlen: 0,
    tail_name_meta: 0,
    tail_mode: 0,
    _pad: [0; 6],
    prefix_prov: 0,
    prefix_rk_packed: 0,
    prefix_prio_val: SPAN_NONE,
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
    tail_name_hash: u64,
    wire_len: u16,
    prefix_wire_len: u16,
    tail_wire_end: u16,
    meta: u16,
    hdrs: [EncHdr; ENC_SEC_HDR_MAX],
    wire: [u8; ENC_SEC_WIRE_MAX],
}
const EMPTY_ENC_HDR: EncHdr = EncHdr { nl_vl: 0, name: [0; ENC_SEC_NAME_MAX], val: [0; ENC_SEC_VAL_MAX] };
const EMPTY_ENC_SEC: EncSecSlot =
    EncSecSlot { dyn_gen: 0, dyn_gen_mask: 0, tail_name_hash: 0, wire_len: 0, prefix_wire_len: 0, tail_wire_end: 0, meta: 0, hdrs: [EMPTY_ENC_HDR; ENC_SEC_HDR_MAX], wire: [0; ENC_SEC_WIRE_MAX] };

#[cold]
#[inline(never)]
fn decode_int_cold(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    decode_int(buf, prefix_bits)
}
#[inline(always)]
fn decode_int_fast<const PB: u8>(buf: &[u8], pos: usize) -> Result<(usize, usize), H2Error> {
    let mask = ((1u16 << PB) - 1) as u8;
    let low = buf[pos] & mask;
    if low < mask {
        Ok((low as usize, 1))
    } else if buf.get(pos + 1).is_some_and(|&b1| b1 < 0x80) {
        Ok(((mask as usize) + (buf[pos + 1] as usize), 2))
    } else {
        decode_int_cold(&buf[pos..], PB)
    }
}
#[inline(always)]
fn split_hpack_str_at(buf: &[u8], pos: usize) -> Result<(&[u8], usize, bool), H2Error> {
    let &first = buf.get(pos).ok_or(H2Error::CompressionError)?;
    let (len, ni) = decode_int_fast::<7>(buf, pos)?;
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
    while i < STATIC_LEN {
        let s = static_name_slot(STATIC_RAW[i].0);
        assert!(t[s] == 0);
        t[s] = (i + 1) as u8;
        i += 1;
    }
    t
};
#[inline]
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
#[inline(always)]
fn static_name_at(idx: usize) -> &'static [u8] {
    let m = STATIC_META_U32[idx];
    let (off, nl) = ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize);
    &STATIC_PACKED_BUF[off..off + nl]
}
#[inline(always)]
fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    } else if name[0] == b':' {
        return find_static_pseudo(name, value);
    }
    let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
    (idx != 0 && eq_bytes_swar(static_name_at(idx), name)).then(|| (idx, if idx == 16 { eq_bytes_swar(value, b"gzip, deflate") } else { value.is_empty() }))
}
#[inline(always)]
fn static_entry_meta(index: usize) -> (usize, usize, usize, u8, u8) {
    let m = STATIC_META_U32[index];
    ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 18) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8)
}
#[inline(always)]
const fn static_span_header(m: u32) -> SpanHeader {
    let (o, nl, t) = (m & 0xFFF, (m >> 12) & 0x3F, (m >> 18) & 0x3F);
    SpanHeader { name: Span { off: o, len: nl }, value: Span { off: o + nl, len: t - nl } }
}
#[inline(always)]
fn decode_lit_prefix(block: &[u8], pos: usize) -> Result<Option<(usize, usize, u8)>, H2Error> {
    let b = block[pos];
    if b < 0x20 {
        let (idx, ni) = decode_int_fast::<4>(block, pos)?;
        Ok(Some((idx, pos + ni, b >> 4)))
    } else if (b & 0xC0) == 0x40 {
        let (idx, ni) = decode_int_fast::<6>(block, pos)?;
        Ok(Some((idx, pos + ni, 2u8)))
    } else if (b & 0x80) != 0 {
        Ok(None)
    } else {
        Err(H2Error::InvalidDynamicTableSizeUpdate)
    }
}
#[inline(always)]
fn record_priority_span(prio_val: &mut Span, val_span: Span) {
    if prio_val.off == u32::MAX {
        *prio_val = val_span;
    }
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
#[doc = "Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask` into any [`ByteSink`]."]
#[inline]
pub fn encode_int_into<S: ByteSink + ?Sized>(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut S) -> Result<(), SinkOverflow> {
    prefixed_int::encode_into(value as u64, prefix_bits, prefix_mask, out)
}
#[doc = "Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`."]
#[inline]
pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let _ = encode_int_into(value, prefix_bits, prefix_mask, out);
}
#[inline(always)]
const fn pack_lit_meta(name_prov: u8, rk: u8, v_ok: bool, p_ok: bool, is_prio: bool) -> u8 {
    name_prov | ((v_ok as u8) << 1) | ((p_ok as u8) << 3) | ((rk & 7) << 4) | ((is_prio as u8) << 7)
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
#[inline(always)]
fn emit_indexed<S: ByteSink + ?Sized>(idx: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if idx < 127 {
        out.try_push(0x80 | (idx as u8))
    } else {
        prefixed_int::encode_into(idx as u64, 7, 0x80, out)
    }
}
#[inline(always)]
fn encode_hpack_str<S: ByteSink + ?Sized>(input: &[u8], use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    let len = input.len();
    if len < 127 {
        let start = out.len();
        if let Some(dst) = out.try_claim_slice(1 + len) {
            if use_huffman
                && len > 2
                && let Some(hlen) = marbhttp_header_secure::huffman::huffman_encode_into_slice(input, &mut dst[1..len])
            {
                dst[0] = 0x80 | (hlen as u8);
                out.truncate(start + 1 + hlen);
                return Ok(());
            }
            dst[0] = len as u8;
            if len != 0 {
                copy_short_inline(&mut dst[1..1 + len], input);
            }
            return Ok(());
        }
    }
    encode_string_prefixed(input, 7, 0x80, 0x00, use_huffman, out)
}

type PendingDynInsert = (Option<usize>, Option<usize>, u8);
#[derive(Clone, Copy)]
struct TxPending<'a> {
    name: &'a [u8],
    value: &'a [u8],
    hn_opt: Option<usize>,
    he_opt: Option<usize>,
    static_idx: u8,
    entry_size: usize,
}
const EMPTY_TX_PENDING: TxPending<'static> = TxPending { name: b"", value: b"", hn_opt: None, he_opt: None, static_idx: 0, entry_size: 0 };
struct TxSpillIndex {
    exact: Vec<(u32, u32)>,
    names: Vec<(u32, u32)>,
    exact_used: usize,
    names_used: usize,
    seed: u64,
}
impl TxSpillIndex {
    #[cold]
    #[inline(never)]
    fn new(seed: u64) -> Self {
        let s = if seed != 0 { seed } else { ((next_seed32() as u64) << 32) | (next_seed32() as u64) | 1 };
        Self { exact: alloc::vec![(0, 0); 64], names: alloc::vec![(0, 0); 64], exact_used: 0, names_used: 0, seed: s }
    }
    #[inline]
    fn clear(&mut self) {
        if self.exact_used > 0 {
            self.exact.fill((0, 0));
            self.exact_used = 0;
        }
        if self.names_used > 0 {
            self.names.fill((0, 0));
            self.names_used = 0;
        }
    }
    #[inline(always)]
    fn insert_slot(slots: &mut [(u32, u32)], used: &mut usize, hash: usize, tag: u32, fp: u32, live_start: usize) -> bool {
        let (mask, mut i, mut oldest_i, mut oldest_tag) = (slots.len() - 1, hash & (slots.len() - 1), 0usize, u32::MAX);
        for _ in 0..HASH_MAX_PROBE {
            let (cur, cfp) = slots[i];
            if cur == 0 {
                slots[i] = (tag, fp);
                *used += 1;
                return *used * 4 >= slots.len() * 3;
            }
            if ((cur - 1) as usize) < live_start || cfp == fp {
                slots[i] = (tag, fp);
                return false;
            }
            if cur < oldest_tag {
                (oldest_tag, oldest_i) = (cur, i);
            }
            i = (i + 1) & mask;
        }
        slots[oldest_i] = (tag, fp);
        *used * 4 >= slots.len() * 3
    }
    #[cold]
    #[inline(never)]
    fn grow_and_rehash(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], live_start: usize, len: usize, exact: bool) {
        let cap = ((len - live_start) * 4).max(64).next_power_of_two();
        if exact {
            self.exact.clear();
            self.exact.resize(cap, (0, 0));
            self.exact_used = 0;
        } else {
            self.names.clear();
            self.names.resize(cap, (0, 0));
            self.names_used = 0;
        }
        let seed = self.seed;
        for idx in live_start..len {
            let p = if idx < TX_STACK_CAP { log_stack[idx] } else { log_spill[idx - TX_STACK_CAP] };
            let hn = seeded_hash_slice(seed, p.name);
            let tag = (idx + 1) as u32;
            if exact {
                let he = mix_val_hash(hn, p.value);
                Self::insert_slot(&mut self.exact, &mut self.exact_used, he as usize, tag, pack_exact_fp(he, p.name.len(), p.value.len()), live_start);
            } else {
                Self::insert_slot(&mut self.names, &mut self.names_used, hn as usize, tag, hn as u32, live_start);
            }
        }
    }
    #[inline]
    fn insert(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], idx: usize, p: TxPending<'_>, live_start: usize, len: usize) {
        let hn = seeded_hash_slice(self.seed, p.name);
        let he = mix_val_hash(hn, p.value);
        let tag = (idx + 1) as u32;
        if Self::insert_slot(&mut self.exact, &mut self.exact_used, he as usize, tag, pack_exact_fp(he, p.name.len(), p.value.len()), live_start) {
            self.grow_and_rehash(log_stack, log_spill, live_start, len, true);
        }
        if Self::insert_slot(&mut self.names, &mut self.names_used, hn as usize, tag, hn as u32, live_start) {
            self.grow_and_rehash(log_stack, log_spill, live_start, len, false);
        }
    }
}
pub(crate) struct TxPendingLog<'a> {
    stack: [TxPending<'a>; TX_STACK_CAP],
    len: usize,
    spill: Vec<TxPending<'a>>,
    spill_index: Option<Box<TxSpillIndex>>,
    live_start: usize,
    virt_size: usize,
    virt_dropped: usize,
    name_bloom: u64,
    hash_seed: u64,
    cleared_real: bool,
    pending_miss_fp: Option<u32>,
}
impl<'a> TxPendingLog<'a> {
    #[inline(always)]
    fn new(dyn_size: usize, hash_seed: u64) -> Self {
        Self {
            stack: [EMPTY_TX_PENDING; TX_STACK_CAP],
            len: 0,
            spill: Vec::new(),
            spill_index: None,
            live_start: 0,
            virt_size: dyn_size,
            virt_dropped: 0,
            name_bloom: 0,
            hash_seed,
            cleared_real: false,
            pending_miss_fp: None,
        }
    }
    #[inline(always)]
    fn live_count(&self) -> usize {
        self.len - self.live_start
    }
    #[inline(always)]
    fn get(&self, i: usize) -> TxPending<'a> {
        if i < TX_STACK_CAP {
            self.stack[i]
        } else {
            self.spill[i - TX_STACK_CAP]
        }
    }
    #[cold]
    #[inline(never)]
    fn materialize_spill_index(&mut self) {
        let mut ix = Box::new(TxSpillIndex::new(self.hash_seed));
        for i in self.live_start..self.len {
            let p = self.get(i);
            ix.insert(&self.stack, &self.spill, i, p, self.live_start, self.len);
        }
        self.spill_index = Some(ix);
    }
    #[inline]
    fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let he = mix_val_hash(seeded_hash_slice(ix.seed, name), value);
            let (want_fp, mask, mut i) = (pack_exact_fp(he, name.len(), value.len()), ix.exact.len() - 1, (he as usize) & (ix.exact.len() - 1));
            for _ in 0..HASH_MAX_PROBE {
                let (tag, fp) = ix.exact[i];
                if tag == 0 {
                    return None;
                }
                if fp == want_fp {
                    let idx = (tag - 1) as usize;
                    if idx >= self.live_start {
                        let p = self.get(idx);
                        if p.name.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(p.name, name) {
                            return Some(STATIC_LEN + 1 + (self.len - 1 - idx));
                        }
                    }
                }
                i = (i + 1) & mask;
            }
            return None;
        }
        let mut i = self.len;
        while i > self.live_start {
            i -= 1;
            let p = self.stack[i];
            if p.name.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(p.name, name) {
                return Some(STATIC_LEN + 1 + (self.len - 1 - i));
            }
        }
        None
    }
    #[inline]
    fn find_name(&self, name: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let hn = seeded_hash_slice(ix.seed, name);
            let (want_fp, mask, mut i) = (hn as u32, ix.names.len() - 1, (hn as usize) & (ix.names.len() - 1));
            for _ in 0..HASH_MAX_PROBE {
                let (tag, fp) = ix.names[i];
                if tag == 0 {
                    return None;
                }
                if fp == want_fp {
                    let idx = (tag - 1) as usize;
                    if idx >= self.live_start {
                        let p = self.get(idx);
                        if p.name.len() == name.len() && eq_bytes_swar(p.name, name) {
                            return Some(STATIC_LEN + 1 + (self.len - 1 - idx));
                        }
                    }
                }
                i = (i + 1) & mask;
            }
            return None;
        }
        let mut i = self.len;
        while i > self.live_start {
            i -= 1;
            let p = self.stack[i];
            if p.name.len() == name.len() && eq_bytes_swar(p.name, name) {
                return Some(STATIC_LEN + 1 + (self.len - 1 - i));
            }
        }
        None
    }
    #[inline]
    fn push(&mut self, dynamic: &DynamicTable, p: TxPending<'a>) {
        let max_sz = dynamic.max_size();
        if max_sz == 0 {
            return;
        }
        if p.entry_size > max_sz {
            (self.cleared_real, self.virt_dropped, self.live_start, self.virt_size, self.name_bloom) = (true, dynamic.len(), self.len, 0, 0);
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.clear();
            }
            return;
        }
        let target = max_sz - p.entry_size;
        while self.virt_size > target && self.virt_dropped < dynamic.len() {
            if let Some(e) = dynamic.arena.get_oldest_meta(self.virt_dropped) {
                self.virt_size = self.virt_size.saturating_sub(e.size());
            }
            self.virt_dropped += 1;
        }
        if self.virt_dropped == dynamic.len() && !dynamic.is_empty() {
            self.cleared_real = true;
        }
        while self.virt_size > target && self.live_start < self.len {
            self.virt_size = self.virt_size.saturating_sub(self.get(self.live_start).entry_size);
            self.live_start += 1;
        }
        self.name_bloom |= tx_name_bit(p.name);
        let idx = self.len;
        if idx < TX_STACK_CAP {
            self.stack[idx] = p;
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, idx, p, self.live_start, self.len);
            }
        } else {
            if self.spill_index.is_none() {
                self.materialize_spill_index();
            }
            self.spill.push(p);
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, idx, p, self.live_start, self.len);
            }
        }
    }
}

#[inline(never)]
fn compute_fast_req(hdrs: &[SpanHeader], buf: &[u8], prov: u64, rk_p: u64, hi_ok: bool, hi_cl: Option<usize>) -> Option<FastReqCache> {
    let n = hdrs.len();
    if !(4..=24).contains(&n) || !hi_ok || buf.len() > u16::MAX as usize {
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
    let mut reg_mask = ((1u64 << n.min(16)) - 1) & !0xFu64;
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
    let (has_cl, cl_val) = if let Some(ci) = cl_idx { (true, parse_content_length(hdrs.get(ci)?.value.as_slice(buf))?) } else { (false, 0) };
    Some(FastReqCache { method: m_sp, scheme: s_sp, authority: a_sp, path: p_sp, cl_val, dec_len: buf.len() as u16, hdr_len: n as u8, has_cl })
}

#[derive(Clone, Debug)]
struct DynIndex {
    slots: Vec<(u32, u32)>,
    used: usize,
}
impl DynIndex {
    #[inline]
    const fn new() -> Self {
        Self { slots: Vec::new(), used: 0 }
    }
    #[inline]
    fn clear(&mut self) {
        if self.used > 0 {
            self.slots.fill((0, 0));
            self.used = 0;
        }
    }
    #[cold]
    #[inline(never)]
    fn init(&mut self, cap: usize) {
        self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), (0, 0));
        self.used = 0;
    }
    #[cold]
    #[inline(never)]
    fn reset(&mut self, count: usize) {
        self.slots.clear();
        self.init((count * 4).max(HASH_INIT_CAP).next_power_of_two());
    }
    #[inline(always)]
    fn insert(&mut self, hash: usize, val: (u32, u32), dropped: u32, count: u32) -> bool {
        if self.slots.is_empty() {
            self.init(HASH_INIT_CAP);
        }
        let (mask, mut i, mut oldest_i, mut oldest_age) = (self.slots.len() - 1, hash & (self.slots.len() - 1), 0usize, u32::MAX);
        for _ in 0..HASH_MAX_PROBE {
            let (cur, fp) = self.slots[i];
            if cur == 0 {
                self.slots[i] = val;
                self.used += 1;
                return self.used * 4 >= self.slots.len() * 3;
            }
            let age = cur.wrapping_sub(1).wrapping_sub(dropped);
            if age >= count || fp == val.1 {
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

#[doc = "Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction."]
#[derive(Clone, Debug)]
pub struct DynamicTable {
    arena: DynamicArena<u8>,
}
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

#[doc = "Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets."]
#[derive(Clone, Debug)]
pub struct HeaderBlockScratch {
    block: FieldBlock,
    block_stamp: u64,
    static_indices: [u8; STATIC_FAST_CAP],
    static_len: u8,
    priority_val: Span,
    fast_req: FastReqCache,
    lazy_rk_packed: u64,
    lazy_prov: u64,
    lazy_hi_cl: u8,
    lazy_flags: u8,
    max_name_len: u16,
    never_indexed_mask: u32,
    fast_req_valid: bool,
    slow_dirty: bool,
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
            lazy_rk_packed: 0,
            lazy_prov: 0,
            lazy_hi_cl: u8::MAX,
            lazy_flags: 0,
            max_name_len: 0,
            never_indexed_mask: 0,
            fast_req_valid: false,
            slow_dirty: false,
        }
    }
    #[inline(always)]
    fn reset_fast_meta(&mut self) {
        (self.fast_req_valid, self.lazy_flags, self.lazy_rk_packed, self.lazy_prov, self.lazy_hi_cl, self.max_name_len) = (false, 0, 0, 0, u8::MAX, 0);
    }
    #[doc = "Clears decoded headers while preserving allocated capacity."]
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.block_stamp, self.static_len, self.priority_val, self.never_indexed_mask, self.slow_dirty) = (0, 0, SPAN_NONE, 0, false);
        self.reset_fast_meta();
        self.block.clear();
    }
    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        let n = self.static_len as usize;
        if n == 0 {
            return;
        }
        (self.block_stamp, self.static_len, self.never_indexed_mask, self.slow_dirty) = (0, 0, 0, false);
        self.reset_fast_meta();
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
    #[doc = "Populates a [`marbhttp_header_secure::HeaderMap`] with all non-pseudo regular headers in this scratch buffer."]
    #[inline]
    pub fn populate_header_map(&self, map: &mut marbhttp_header_secure::HeaderMap) -> Result<(), H2Error> {
        for (n, v) in self.iter() {
            if !n.starts_with(b":") {
                map.append(n, v)?;
            }
        }
        Ok(())
    }
    #[doc = "Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`]."]
    #[inline]
    pub fn to_header_map(&self) -> Result<marbhttp_header_secure::HeaderMap, H2Error> {
        let mut m = marbhttp_header_secure::HeaderMap::new();
        self.populate_header_map(&mut m)?;
        Ok(m)
    }
    #[doc = "Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`] seeded with `seed`."]
    #[inline]
    pub fn to_header_map_with_seed(&self, seed: u64) -> Result<marbhttp_header_secure::HeaderMap, H2Error> {
        let mut m = marbhttp_header_secure::HeaderMap::with_seed(seed);
        self.populate_header_map(&mut m)?;
        Ok(m)
    }
    #[inline(always)]
    pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
        let f = if self.fast_req_valid {
            self.fast_req
        } else if self.lazy_flags != 0 && self.static_len == 0 {
            compute_fast_req(self.block.headers(), self.block.buffer(), self.lazy_prov, self.lazy_rk_packed, (self.lazy_flags & 2) != 0, (self.lazy_hi_cl != u8::MAX).then_some(self.lazy_hi_cl as usize))?
        } else {
            return None;
        };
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
            priority: self.priority_value(),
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
    #[inline(always)]
    fn prep_push_raw(&mut self, add_len: usize) -> Result<(), H2Error> {
        if self.static_len != 0 {
            self.materialize_static();
        }
        self.block_stamp = 0;
        self.reset_fast_meta();
        ensure!(self.block.buffer().len().saturating_add(add_len) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(())
    }
    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        self.prep_push_raw(name.len().saturating_add(val_prefix.len()).saturating_add(value.len()))?;
        Ok(self.block.push_prefixed(name, val_prefix, value))
    }
    #[inline]
    pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        self.prep_push_raw(name.len().saturating_add(value.len()))?;
        Ok(self.block.push_lower_name(name, value))
    }
    #[inline(always)]
    fn prepare_inline(&mut self) -> Option<marbhttp_header_secure::binary_http::FieldBlockInlineParts<'_>> {
        if self.slow_dirty || self.block.len() > 16 || self.block.inline_parts_mut().is_none() {
            self.clear();
        }
        self.block.inline_parts_mut()
    }
    #[inline(always)]
    pub(crate) fn fresh_inline_parts(&mut self) -> Option<marbhttp_header_secure::binary_http::FieldBlockInlineParts<'_>> {
        (self.block_stamp, self.static_len, self.priority_val, self.never_indexed_mask) = (0, 0, SPAN_NONE, 0);
        self.reset_fast_meta();
        self.block.inline_parts_mut()
    }
}

type LitMiss = (usize, usize, usize, u8, u8, bool);
#[doc = "RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding."]
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
    required_table_size_update: usize,
    dyn_gen: u64,
    last_dec_sig: u64,
    hash_seed: u64,
    dyn_priority_count: u16,
    cache: Option<Box<DecCache>>,
}
impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));
impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }
    #[doc = "Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`."]
    #[inline]
    pub const fn new(protocol_max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(protocol_max_table_size),
            protocol_max_table_size,
            required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE,
            dyn_gen: 0,
            last_dec_sig: 0,
            hash_seed: 0,
            dyn_priority_count: 0,
            cache: None,
        }
    }
    #[doc = "Creates a new HPACK decoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`]."]
    #[inline]
    pub const fn with_seed(protocol_max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(protocol_max_table_size);
        s.hash_seed = seed | 1;
        s
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }
    #[cold]
    #[inline(never)]
    fn account_evictions_before(dynamic: &DynamicTable, dyn_priority_count: &mut u16, limit: usize) {
        if limit == 0 {
            *dyn_priority_count = 0;
            return;
        }
        let (mut size, mut idx) = (dynamic.size(), 0usize);
        while size > limit && *dyn_priority_count > 0 {
            let Some(e) = dynamic.arena.get_oldest_meta(idx) else { break };
            if (e.meta & DYN_META_IS_PRIORITY) != 0 {
                *dyn_priority_count -= 1;
            }
            size = size.saturating_sub(e.size());
            idx += 1;
        }
    }
    #[inline(always)]
    fn account_evictions_for_insert(dynamic: &DynamicTable, dyn_priority_count: &mut u16, esz: usize) {
        let max_sz = dynamic.max_size();
        if *dyn_priority_count > 0 {
            if esz > max_sz {
                *dyn_priority_count = 0;
            } else if dynamic.size() + esz > max_sz {
                Self::account_evictions_before(dynamic, dyn_priority_count, max_sz - esz);
            }
        }
    }
    #[inline]
    fn insert_dyn_packed_tracked(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, pair: &[u8], nlen: usize, meta: u8) {
        Self::account_evictions_for_insert(dynamic, dyn_priority_count, pair.len().saturating_add(HPACK_ENTRY_OVERHEAD));
        if dynamic.arena.insert_packed(pair, nlen, meta, true).is_some() && (meta & DYN_META_IS_PRIORITY) != 0 {
            *dyn_priority_count = dyn_priority_count.saturating_add(1);
        }
    }
    #[inline(always)]
    fn set_dyn_max_size_tracked(&mut self, new_max: usize) {
        if self.dyn_priority_count > 0 && new_max < self.dynamic.size() {
            Self::account_evictions_before(&self.dynamic, &mut self.dyn_priority_count, new_max);
        }
        self.dynamic.set_max_size(new_max);
    }
    #[doc = "Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced."]
    #[inline]
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if max_size < self.dynamic.max_size() {
            self.set_dyn_max_size_tracked(max_size);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.required_table_size_update = self.required_table_size_update.min(max_size);
            if let Some(c) = self.cache.as_deref_mut() {
                c.block.wire_len = 0;
                c.block.prefix_wire_len = 0;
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
    #[inline(always)]
    fn get_or_alloc_cache(slot: &mut Option<Box<DecCache>>, hash_seed: u64) -> &mut DecCache {
        match slot {
            Some(c) => c,
            None => Self::alloc_cache(slot, hash_seed),
        }
    }
    #[cold]
    #[inline(never)]
    fn alloc_cache(slot: &mut Option<Box<DecCache>>, hash_seed: u64) -> &mut DecCache {
        let seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { next_seed32() };
        slot.insert(Box::new(DecCache { block: EMPTY_BLOCK_SLOT, last_replace_gen: u64::MAX, last_replace_key: 0, seed }))
    }
    #[inline]
    fn replay_block_inserts(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask);
        if max_sz == 0 {
            dynamic.arena.clear();
            *dyn_priority_count = 0;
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
            *dyn_priority_count = 0;
        }
        while surv != 0 {
            let i = surv.trailing_zeros() as usize;
            surv &= surv - 1;
            let (h, meta) = (slot.headers[i], slot.ins_meta[i]);
            let (off, nl, tot) = (h.name.off as usize, h.name.len as usize, (h.name.len + h.value.len) as usize);
            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &slot.dec[off..off + tot], nl, meta);
        }
        evicted
    }
    #[inline(always)]
    fn decode_str_inline(raw: &[u8], huff: bool, empty_huff_flags: u8, ibuf: &mut [u8], pos: usize) -> Result<Option<(usize, u8)>, H2Error> {
        let rl = raw.len();
        if huff && rl != 0 {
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
    #[inline(never)]
    fn decode_lit_other_inline(
        dynamic: &DynamicTable, block: &[u8], index: usize, mut vpos: usize, mode: u8, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize,
    ) -> Result<Option<LitMiss>, H2Error> {
        let (nlen, name_prov, rk, is_prio, r_dyn) = if index == 0 {
            let (raw_n, np, n_huff) = split_hpack_str_at(block, vpos)?;
            vpos = np;
            let Some((nl, nf)) = Self::decode_str_inline(raw_n, n_huff, 0, ibuf, bpos)? else { return Ok(None) };
            let nb = &ibuf[bpos..bpos + nl];
            let (np, rk, is_p) = classify_lit_name(nb, (nf & HUFF_FLAG_CLEAN_NAME) != 0 || (!n_huff && is_valid_strict_header_name(nb)));
            (nl, np, rk, is_p, false)
        } else {
            let (padded, off, _, nl, meta) = dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
            if bpos + nl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_padded(ibuf, bpos, padded, off, nl);
            (nl, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0, true)
        };
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let vstart = bpos + nlen;
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
        let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
        Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio), mode, r_dyn)))
    }
    #[inline(always)]
    fn decode_lit_inline(dynamic: &DynamicTable, block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize) -> Result<Option<LitMiss>, H2Error> {
        let Some((index, vpos, mode)) = decode_lit_prefix(block, pos)? else { return Ok(None) };
        if index.wrapping_sub(1) < STATIC_LEN {
            let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
            let (o, nlen, _, pf, raw_rk) = static_entry_meta(index);
            if bpos + nlen > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
            let (name_prov, rk, vstart) = (pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk }, bpos + nlen);
            let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
            let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
            return Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, false), mode, false)));
        }
        Self::decode_lit_other_inline(dynamic, block, index, vpos, mode, ibuf, bpos)
    }
    #[inline(always)]
    fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (padded, off, total, nlen, meta) = if index <= STATIC_LEN {
            let (off, nlen, total, pf, _) = static_entry_meta(index);
            (&STATIC_PACKED_BUF[..], off, total, nlen, pf)
        } else {
            self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?
        };
        *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
        ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
        scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
        if self.dyn_priority_count != 0
            && (meta & DYN_META_IS_PRIORITY) != 0
            && let Some(h) = scratch.block.headers().last()
        {
            record_priority_span(&mut scratch.priority_val, h.value);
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
            if let Some(parts) = scratch.prepare_inline() {
                let mut ok = true;
                for i in 0..len {
                    let b = block[i];
                    let idx0 = b.wrapping_sub(0x81);
                    ok &= idx0 < 61;
                    parts.headers[i] = static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]);
                }
                if ok {
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0);
                    scratch.static_indices[..len].copy_from_slice(block);
                    (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask) = (0, len as u8, SPAN_NONE, 0);
                    scratch.reset_fast_meta();
                    return Ok(());
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed, scratch.block_stamp, scratch.static_len) = (0, 0, 0, 0, 0);
                scratch.reset_fast_meta();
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
            self.set_dyn_max_size_tracked(new_max);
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
    fn insert_dyn_cold(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, dyn_gen: &mut u64, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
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
        let meta = pack_lit_meta(np, rk, vc, pc, is_prio);
        if val_span.off == name_span.off + name_span.len {
            let s = name_span.off as usize;
            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta);
        } else {
            Self::account_evictions_for_insert(dynamic, dyn_priority_count, nb.len().saturating_add(vb.len()).saturating_add(HPACK_ENTRY_OVERHEAD));
            if dynamic.insert_with_meta(nb, vb, meta).is_some() && is_prio {
                *dyn_priority_count = dyn_priority_count.saturating_add(1);
            }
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
        let Some(parts) = scratch.prepare_inline() else { return };
        let (dl, hl) = (slot.dec_len as usize, slot.hdr_len as usize);
        copy_padded_32(parts.buf, &slot.dec, dl);
        copy_hdrs_fast(parts.headers, &slot.headers, hl);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) =
            (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask as u32, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
        (scratch.lazy_flags, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl) = (0, 0, 0, u8::MAX);
    }
    #[cold]
    #[inline(never)]
    fn replay_block_slot(&mut self, rkey: u64) {
        let Self { dynamic, cache, dyn_priority_count, dyn_gen, .. } = self;
        let Some(dc) = cache.as_deref_mut() else { return };
        let evicted = Self::replay_block_inserts(dynamic, dyn_priority_count, &dc.block);
        *dyn_gen = dyn_gen.wrapping_add(1);
        if evicted {
            (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, rkey);
        }
    }
    #[inline(never)]
    fn try_decode_prefix_tail(slot: &BlockSlot, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let (pwl, nwlen, p_hl, p_dl) = (slot.prefix_wire_len as usize, slot.tail_name_wlen as usize, (slot.hdr_len - 1) as usize, slot.prefix_dec_len as usize);
        let vpos = pwl + nwlen;
        if nwlen == 0 || vpos >= block.len() || !eq_bytes_swar(&slot.wire[pwl..vpos], &block[pwl..vpos]) {
            return Ok(false);
        }
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        if next_pos != block.len() {
            return Ok(false);
        }
        let same_prefix = slot.stamp != 0 && (scratch.block_stamp & !1) == slot.stamp && !scratch.slow_dirty && scratch.block.len() <= 16;
        let Some(parts) = scratch.prepare_inline() else { return Ok(false) };
        let nlen = slot.headers[p_hl].name.len as usize;
        let vstart = p_dl + nlen;
        if vstart > FIELD_BLOCK_INLINE_BUF {
            return Ok(false);
        }
        if !same_prefix {
            copy_padded_32(parts.buf, &slot.dec, vstart);
            copy_hdrs_fast(parts.headers, &slot.headers, p_hl);
        } else {
            copy_short_inline(&mut parts.buf[p_dl..vstart], &slot.dec[p_dl..vstart]);
        }
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else { return Ok(false) };
        let new_bpos = vstart + vlen;
        let new_hl = p_hl + 1;
        if new_bpos + new_hl * HPACK_ENTRY_OVERHEAD > max_list {
            return Ok(false);
        }
        let (tmeta, rk) = (slot.tail_name_meta, (slot.tail_name_meta >> 4) & 7);
        let (v_ok, p_ok) = classify_lit_value(rk, &parts.buf[vstart..new_bpos], vf, v_huff);
        let meta = (tmeta & !(2 | 8)) | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3);
        let val_span = Span { off: vstart as u32, len: vlen as u32 };
        parts.headers[p_hl] = SpanHeader { name: Span { off: p_dl as u32, len: nlen as u32 }, value: val_span };
        let prov = slot.prefix_prov | (pack_prov(meta) << p_hl);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, new_hl, prov);
        let mut prio_val = slot.prefix_prio_val;
        if (meta & DYN_META_IS_PRIORITY) != 0 {
            record_priority_span(&mut prio_val, val_span);
        }
        let fast_ok = (slot.flags & (BF_REQ_VALID | BF_TAIL_REG)) == (BF_REQ_VALID | BF_TAIL_REG) && v_ok && new_bpos <= u16::MAX as usize;
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len) =
            (slot.stamp | 1, 0, prio_val, (slot.prefix_ni_mask as u32) | (((slot.tail_mode & 1) as u32) << p_hl), slot.prefix_max_nl.max(nlen as u16));
        if fast_ok {
            let mut fr = slot.fast_req;
            fr.dec_len = new_bpos as u16;
            (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (fr, true, 0);
        } else {
            (scratch.fast_req_valid, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) = (false, slot.prefix_rk_packed | ((rk as u64) << (p_hl * 4)), prov, u8::MAX, 3);
        }
        Ok(true)
    }
    #[inline(always)]
    fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if len.wrapping_sub(1) < BLOCK_WIRE_MAX
            && let Some(cache) = self.cache.as_deref()
        {
            let slot = &cache.block;
            if ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) == 0 {
                if (slot.wire_len as usize) == len && max_list >= (slot.list_size as usize) && eq_bytes_swar(&slot.wire[..len], block) {
                    if scratch.block_stamp != slot.stamp {
                        Self::copy_block_slot(slot, scratch);
                    }
                    if (((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) & slot.mut_mask) != 0 {
                        self.replay_block_slot(slot.stamp);
                    }
                    return Ok(());
                }
                let pwl = slot.prefix_wire_len as usize;
                if pwl > 0 && slot.ins_mask == 0 && len > pwl && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20 && eq_bytes_swar(&slot.wire[..pwl], &block[..pwl]) {
                    match Self::try_decode_prefix_tail(slot, block, max_list, scratch) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => return Err(Self::clear_err(scratch, e)),
                    }
                }
            }
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, scratch)
    }
    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        cache: &mut Option<Box<DecCache>>, hash_seed: u64, (block, ibuf, ihdrs): (&[u8], &[u8], &[SpanHeader]), (dyn_gen, prov, prio_val, fast_req): (u64, u64, Span, FastReqCache),
        (reads_dyn, req_valid, max_nl, ni_mask, ins_mask, ins_meta): (bool, bool, u16, u16, u16, [u8; 16]),
        (p_wlen, p_dlen, p_max_nl, p_ni_mask, p_reads_dyn, p_prov, p_rk_packed, p_prio_val, tail_nwlen, tail_meta, tail_mode): (u16, u16, u16, u16, bool, u64, u64, Span, u8, u8, u8),
    ) -> u64 {
        let dc = Self::get_or_alloc_cache(cache, hash_seed);
        let (stamp, bpos, hpos, s) = (next_block_stamp(dc.seed), ibuf.len(), ihdrs.len(), &mut dc.block);
        let tail_reg = hpos > 4 && p_wlen > 0 && tail_nwlen > 0 && ((tail_meta >> 4) & 7) == RK_REG && (tail_meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_NON_FORBIDDEN);
        let fl = (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG);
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
        (s.prefix_wire_len, s.prefix_dec_len, s.prefix_max_nl, s.prefix_ni_mask, s.prefix_reads_dyn, s.prefix_prov, s.prefix_rk_packed, s.prefix_prio_val, s.tail_name_wlen, s.tail_name_meta, s.tail_mode) =
            (p_wlen, p_dlen, p_max_nl, p_ni_mask, u8::from(p_reads_dyn), p_prov, p_rk_packed, p_prio_val, tail_nwlen, tail_meta, tail_mode);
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
        struct FastMetaAcc {
            prov: u64,
            rk_packed: u64,
            max_nl: u16,
            hi_ok: bool,
            hi_cl: Option<usize>,
        }
        impl FastMetaAcc {
            #[inline(always)]
            fn record(&mut self, hpos: usize, flags: u8, rk: u8, nlen: usize) {
                if hpos < 16 {
                    self.prov |= pack_prov(flags) << hpos;
                    self.rk_packed |= (rk as u64) << (hpos * 4);
                } else if rk == RK_CL && self.hi_cl.is_none() {
                    self.hi_cl = Some(hpos);
                } else {
                    self.hi_ok &= rk == RK_REG && (flags & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
                }
                self.max_nl = self.max_nl.max(nlen as u16);
            }
        }
        let (mut pos, mut bpos, mut hpos, mut fm) = (pos, 0usize, 0usize, FastMetaAcc { prov: 0, rk_packed: 0, max_nl: 0, hi_ok: true, hi_cl: None });
        let max_fast_hdrs = if FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_HDRS * HPACK_ENTRY_OVERHEAD <= max_list {
            FIELD_BLOCK_INLINE_HDRS
        } else if FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD <= max_list {
            16
        } else {
            0
        };
        if max_fast_hdrs > 0 {
            if scratch.slow_dirty {
                scratch.clear();
            }
            if let Some(parts) = scratch.block.inline_parts_mut() {
                let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ins_meta, mut ni_mask, mut prio_val) = (parts.buf, parts.headers, false, 0u16, [0u8; 16], 0u32, SPAN_NONE);
                let Self { dynamic, cache, dyn_priority_count, dyn_gen, last_dec_sig, .. } = self;
                let (mut prefix_hit, mut prefix_stamp) = (false, 0u64);
                if pos == 0
                    && can_cache
                    && let Some(dc) = cache.as_deref()
                {
                    let slot = &dc.block;
                    let pwl = slot.prefix_wire_len as usize;
                    if pwl > 0 && slot.ins_mask == 0 && ((slot.dyn_gen ^ *dyn_gen) & slot.dyn_gen_mask) == 0 && block.len() > pwl && eq_bytes_swar(&slot.wire[..pwl], &block[..pwl]) {
                        let (p_hl, p_dl) = ((slot.hdr_len - 1) as usize, slot.prefix_dec_len as usize);
                        if slot.stamp == 0 || (scratch.block_stamp & !1) != slot.stamp {
                            copy_padded_32(ibuf, &slot.dec, p_dl);
                            copy_hdrs_fast(ihdrs, &slot.headers, p_hl);
                        }
                        (pos, bpos, hpos, fm.prov, fm.rk_packed, fm.max_nl, ni_mask, prio_val, reads_dyn) =
                            (pwl, p_dl, p_hl, slot.prefix_prov, slot.prefix_rk_packed, slot.prefix_max_nl, slot.prefix_ni_mask as u32, slot.prefix_prio_val, slot.prefix_reads_dyn != 0);
                        (prefix_hit, prefix_stamp) = (true, slot.stamp);
                    }
                }
                let (mut prev_pos, mut prev_bpos, mut prev_prov, mut prev_rk, mut prev_max_nl, mut prev_ni, mut prev_prio, mut prev_rd) =
                    (pos, bpos, fm.prov, fm.rk_packed, fm.max_nl, ni_mask as u16, prio_val, reads_dyn);
                let (mut last_lit_meta, mut last_lit_mode, mut last_lit_is_lit) = (0u8, 0u8, false);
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
                                (prev_pos, prev_bpos, prev_prov, prev_rk, prev_max_nl, prev_ni, prev_prio, prev_rd, last_lit_is_lit) =
                                    (pos, bpos, fm.prov, fm.rk_packed, fm.max_nl, ni_mask as u16, prio_val, reads_dyn, false);
                                let idx = (b & 0x7F) as usize;
                                let (total, nlen, flags, rk) = if idx <= STATIC_LEN {
                                    let (o, nlen, total, pf, rk) = static_entry_meta(idx);
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
                                    (total, nlen, pf, rk)
                                } else {
                                    reads_dyn = true;
                                    let dyn_idx = idx - STATIC_LEN - 1;
                                    if dyn_idx >= count {
                                        return Err(H2Error::InvalidTableIndex);
                                    }
                                    let e = entries[top.wrapping_sub(dyn_idx) & emask];
                                    let total = (e.name_len + e.val_len) as usize;
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total);
                                    if (e.meta & DYN_META_IS_PRIORITY) != 0 {
                                        record_priority_span(&mut prio_val, Span { off: (bpos + e.name_len as usize) as u32, len: e.val_len });
                                    }
                                    (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                                };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                                fm.record(hpos, flags, rk, nlen);
                                bpos += total;
                                hpos += 1;
                                pos += 1;
                                if pos >= block.len() || hpos >= max_fast_hdrs {
                                    break;
                                }
                            }
                            continue;
                        }
                        (prev_pos, prev_bpos, prev_prov, prev_rk, prev_max_nl, prev_ni, prev_prio, prev_rd) = (pos, bpos, fm.prov, fm.rk_packed, fm.max_nl, ni_mask as u16, prio_val, reads_dyn);
                        let Some((next_pos, nlen, total, meta, mode, r_dyn)) = Self::decode_lit_inline(dynamic, block, pos, ibuf, bpos)? else { break };
                        (reads_dyn, last_lit_meta, last_lit_mode, last_lit_is_lit) = (reads_dyn | r_dyn, meta, mode, true);
                        let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                        ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                        fm.record(hpos, meta, (meta >> 4) & 7, nlen);
                        ni_mask |= ((mode & 1) as u32) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 {
                            record_priority_span(&mut prio_val, val_span);
                        }
                        let name_off = bpos;
                        bpos += total;
                        pos = next_pos;
                        if mode == 2 {
                            if hpos < 16 {
                                ins_mask |= 1u16 << hpos;
                                ins_meta[hpos] = meta;
                            }
                            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &ibuf[name_off..bpos], nlen, meta);
                            *dyn_gen = dyn_gen.wrapping_add(1);
                        }
                        hpos += 1;
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    return Err(Self::clear_err(scratch, e));
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, fm.prov);
                (scratch.block_stamp, scratch.static_len, scratch.never_indexed_mask, scratch.priority_val, scratch.max_name_len) = (if prefix_hit { prefix_stamp | 1 } else { 0 }, 0, ni_mask, prio_val, fm.max_nl);
                if pos == block.len() {
                    (scratch.fast_req_valid, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) =
                        (false, fm.rk_packed, fm.prov, fm.hi_cl.map_or(u8::MAX, |c| c as u8), 1 | (u8::from(fm.hi_ok) << 1));
                    if !prefix_hit && can_cache && hpos <= 16 && bpos <= BLOCK_DEC_MAX && !(reads_dyn && ins_mask != 0) {
                        let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
                        let sig = quick_wire_sig(sig_slice, if reads_dyn { *dyn_gen } else { 0 });
                        if sig == *last_dec_sig {
                            let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], fm.prov, fm.rk_packed, fm.hi_ok, fm.hi_cl);
                            (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some(), 0);
                            let tail_nwlen = if hpos > 1 && prev_pos > 0 && ins_mask == 0 && last_lit_is_lit && last_lit_mode != 2 {
                                if let Ok(Some((idx, vp, _))) = decode_lit_prefix(block, prev_pos) {
                                    let vend = if idx == 0 { split_hpack_str_at(block, vp).ok().map(|(_, e, _)| e) } else { Some(vp) };
                                    vend.and_then(|e| u8::try_from(e.saturating_sub(prev_pos)).ok()).unwrap_or(0)
                                } else {
                                    0
                                }
                            } else {
                                0
                            };
                            let p_meta = if hpos > 1 && prev_pos > 0 && ins_mask == 0 {
                                (prev_pos as u16, prev_bpos as u16, prev_max_nl, prev_ni, prev_rd, prev_prov, prev_rk, prev_prio, tail_nwlen, last_lit_meta, last_lit_mode)
                            } else {
                                (0, 0, 0, 0, false, 0, 0, SPAN_NONE, 0, 0, 0)
                            };
                            let stamp = Self::cache_block_slot(
                                cache,
                                self.hash_seed,
                                (block, &ibuf[..bpos], &ihdrs[..hpos]),
                                (*dyn_gen, fm.prov, prio_val, scratch.fast_req),
                                (reads_dyn, freq.is_some(), fm.max_nl, ni_mask as u16, ins_mask, ins_meta),
                                p_meta,
                            );
                            scratch.block_stamp = stamp;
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
        scratch.reset_fast_meta();
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int_fast::<7>(block, pos)?;
                pos += n;
                self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                continue;
            }
            let Some((index, next_pos, mode)) = decode_lit_prefix(block, pos)? else { return Err(H2Error::InvalidDynamicTableSizeUpdate) };
            pos = next_pos;
            let rem_budget = max_list.saturating_sub(list_size);
            ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
            let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
            let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_LEN {
                let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
                ensure!(nl <= max_kv, H2Error::HeaderListTooLarge);
                (scratch.block.append_bytes_padded(&STATIC_PACKED_BUF, o, nl), pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
            } else if index == 0 {
                let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?;
                pos += n;
                let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0 && span.len != 0;
                let (np, rk, is_p) = classify_lit_name(span.as_slice(scratch.block.buffer()), clean_n);
                (span, np, clean_n, rk, is_p)
            } else {
                let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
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
            if is_prio {
                record_priority_span(&mut scratch.priority_val, val_span);
            }
            if mode == 2 {
                Self::insert_dyn_cold(
                    &mut self.dynamic,
                    &mut self.dyn_priority_count,
                    &mut self.dyn_gen,
                    scratch.block.buffer(),
                    name_span,
                    val_span,
                    (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20),
                );
            }
        }
        scratch.reset_fast_meta();
        Ok(())
    }
}

#[doc = "RFC 7541 HPACK encoder with compact O(1) seeded bounded open-addressed dynamic-table hash indexing and single-pass Huffman compression."]
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    exact_slots: DynIndex,
    name_slots: DynIndex,
    hash_seed: u64,
    dyn_gen: u64,
    last_enc_sig: u64,
    last_dyn_name_miss_fp: u32,
    use_huffman: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
    enc_sec: Option<Box<EncSecSlot>>,
}
impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));
impl HpackEncoder {
    pub_getters! { #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table."; }
    #[doc = "Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled."]
    #[inline]
    pub const fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(max_table_size),
            exact_slots: DynIndex::new(),
            name_slots: DynIndex::new(),
            hash_seed: 0,
            dyn_gen: 0,
            last_enc_sig: 0,
            last_dyn_name_miss_fp: 0,
            use_huffman: true,
            fast_flags: if max_table_size == 0 { 1 } else { 3 },
            announced_size: max_table_size,
            pending_min_size: None,
            pending_final_size: None,
            enc_sec: None,
        }
    }
    #[doc = "Creates a new HPACK encoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`]."]
    #[inline]
    pub const fn with_seed(max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(max_table_size);
        s.hash_seed = seed | 1;
        s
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
        if self.use_huffman != use_huffman {
            self.use_huffman = use_huffman;
            self.last_enc_sig = 0;
            if let Some(sec) = self.enc_sec.as_deref_mut() {
                sec.meta = 0;
            }
            self.sync_fast_flags();
        }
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
        (self.pending_min_size, self.pending_final_size, self.fast_flags) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max), 3);
    }
    #[inline]
    pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) {
        let _ = self.peek_pending_size_updates_into(out);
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
    #[inline(always)]
    fn diff_short_swar<const MAX: usize>(a: &[u8; MAX], b: &[u8]) -> u64 {
        let n = b.len();
        let x8 = |x: &[u8], y: &[u8]| read_u64_ne(x) ^ read_u64_ne(y);
        let x16 = |x: &[u8], y: &[u8]| x8(x, y) | x8(&x[8..], &y[8..]);
        if MAX > 16 && n >= 16 {
            let mut d = x16(a, b) | x16(&a[n - 16..], &b[n - 16..]);
            if MAX > 32 && n > 32 {
                d |= x16(&a[16..], &b[16..]);
            }
            d
        } else if n >= 8 {
            x8(a, b) | x8(&a[n - 8..], &b[n - 8..])
        } else if n >= 4 {
            ((read_u32_ne(a) ^ read_u32_ne(b)) | (read_u32_ne(&a[n - 4..]) ^ read_u32_ne(&b[n - 4..]))) as u64
        } else if n == 0 {
            0
        } else {
            ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
        }
    }
    #[inline(always)]
    fn enc_sec_check(sec: &EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64) -> u8 {
        let n = headers.len();
        if sec.meta != ((n as u16) | ((flags as u16) << 8)) || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return 0;
        }
        let mut diff = 0u64;
        for (&(k, v), h) in headers[..n - 1].iter().zip(&sec.hdrs) {
            let (nl, vl) = (k.len(), v.len());
            if nl > ENC_SEC_NAME_MAX || vl > ENC_SEC_VAL_MAX || ((nl | (vl << 16)) ^ (h.nl_vl as usize)) != 0 {
                return 0;
            }
            diff |= Self::diff_short_swar(&h.name, k) | Self::diff_short_swar(&h.val, v);
        }
        if diff != 0 {
            return 0;
        }
        let ((lk, lv), lh) = (headers[n - 1], &sec.hdrs[n - 1]);
        let (nl, vl) = (lk.len(), lv.len());
        if nl <= ENC_SEC_NAME_MAX && vl <= ENC_SEC_VAL_MAX && ((nl | (vl << 16)) ^ (lh.nl_vl as usize)) == 0 && (Self::diff_short_swar(&lh.name, lk) | Self::diff_short_swar(&lh.val, lv)) == 0 {
            2
        } else if sec.prefix_wire_len > 0 {
            if nl <= ENC_SEC_NAME_MAX && nl == (lh.nl_vl as usize & 0xFFFF) && Self::diff_short_swar(&lh.name, lk) == 0 {
                3
            } else {
                1
            }
        } else {
            0
        }
    }
    #[cold]
    #[inline(never)]
    fn store_enc_sec(sec: &mut EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64, hash_seed: u64, wire: &[u8], prefix_wire_len: usize) {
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
        let (mut tail_wire_end, mut tail_name_hash) = (0u16, 0u64);
        if prefix_wire_len > 0 && prefix_wire_len < wire.len() {
            let tail_k = headers[headers.len() - 1].0;
            if find_static(tail_k, b"").is_none()
                && !is_sensitive_header(tail_k)
                && (wire[prefix_wire_len] & 0xE0) == 0
                && let Ok((nidx, ni)) = decode_int_fast::<4>(wire, prefix_wire_len)
            {
                let np = prefix_wire_len + ni;
                let end = if nidx == 0 { split_hpack_str_at(wire, np).ok().map(|(_, e, _)| e) } else { Some(np) };
                if let Some(e) = end
                    && e <= wire.len()
                    && ((flags <= 1) || (flags == 2 && nidx > STATIC_LEN && hash_seed != 0))
                {
                    tail_wire_end = e as u16;
                    if flags == 2 {
                        tail_name_hash = seeded_hash_slice(hash_seed, tail_k);
                    }
                }
            }
        }
        (sec.dyn_gen, sec.dyn_gen_mask, sec.tail_name_hash, sec.wire_len, sec.prefix_wire_len, sec.tail_wire_end, sec.meta) =
            (dyn_gen, if (flags & 2) != 0 { u64::MAX } else { 0 }, tail_name_hash, wire.len() as u16, prefix_wire_len as u16, tail_wire_end, (headers.len() as u16) | ((flags as u16) << 8));
        sec.wire[..wire.len()].copy_from_slice(wire);
    }
    #[inline]
    fn maybe_cache_enc_sec(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], prefix_wire_len: usize) {
        if headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX && wire.len() <= ENC_SEC_WIRE_MAX {
            let sig = quick_headers_sig(headers, flags);
            if sig == self.last_enc_sig {
                let (dyn_gen, hash_seed) = (if (flags & 2) != 0 { self.dyn_gen } else { 0 }, self.hash_seed);
                let sec = match self.enc_sec.as_deref_mut() {
                    Some(s) => s,
                    None => Self::alloc_enc_sec(&mut self.enc_sec),
                };
                Self::store_enc_sec(sec, headers, flags, dyn_gen, hash_seed, wire, prefix_wire_len);
            } else {
                self.last_enc_sig = sig;
            }
        }
    }
    #[inline(always)]
    fn find_tx_or_dyn_name(&self, name: &[u8], hn64: Option<u64>, live_real: usize, live_pending: usize, tx: Option<&TxPendingLog<'_>>) -> usize {
        if let Some(pidx) = tx.and_then(|t| t.find_name(name)) {
            pidx
        } else if live_real > 0 && !self.name_slots.slots.is_empty() {
            let hn = hn64.unwrap_or_else(|| seeded_hash_slice(self.hash_seed, name)) as usize;
            self.find_dyn_name(hn, name).filter(|&i| i - STATIC_LEN - 1 < live_real).map_or(0, |i| i + live_pending)
        } else {
            0
        }
    }
    #[inline(always)]
    fn try_emit_tx_or_dyn_exact<S: ByteSink + ?Sized>(
        &self, (name, value): (&[u8], &[u8]), static_idx: u8, hn64: Option<u64>, (live_real, live_pending): (usize, usize), tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<usize>), SinkOverflow> {
        if let Some(t) = tx
            && let Some(pidx) = t.find_exact(name, value)
        {
            emit_indexed(pidx, out)?;
            return Ok((true, None));
        }
        if live_real > 0 && !self.exact_slots.slots.is_empty() {
            let hn = if static_idx != 0 { static_name_hash(self.hash_seed, static_idx as usize) } else { hn64.unwrap_or_else(|| seeded_hash_slice(self.hash_seed, name)) };
            let he = mix_val_hash(hn, value) as usize;
            let hit = if static_idx != 0 { self.find_dyn_exact_static(self.dynamic.arena.buffer(), he, static_idx, name.len(), value) } else { self.find_dyn_exact(self.dynamic.arena.buffer(), he, name, value) };
            if let Some(didx) = hit
                && didx - STATIC_LEN - 1 < live_real
            {
                emit_indexed(didx + live_pending, out)?;
                return Ok((true, None));
            }
            return Ok((false, Some(he)));
        }
        Ok((false, None))
    }
    #[inline]
    fn encode_header_core<S: ByteSink + ?Sized>(
        &self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<PendingDynInsert>, Option<u32>), SinkOverflow> {
        let live_pending = tx.map_or(0, TxPendingLog::live_count);
        let live_real = tx.map_or(self.dynamic.len(), |t| if t.cleared_real { 0 } else { self.dynamic.len().saturating_sub(t.virt_dropped) });
        if mode != IndexingMode::Indexed {
            let prefix_mask = if mode == IndexingMode::NeverIndexed || is_sensitive_header(name) { 0x10 } else { 0x00 };
            let nidx = find_static(name, value).map(|(i, _)| i).unwrap_or_else(|| self.find_tx_or_dyn_name(name, None, live_real, live_pending, tx));
            prefixed_int::encode_into(nidx as u64, 4, prefix_mask, out)?;
            if nidx == 0 {
                encode_hpack_str(name, self.use_huffman, out)?;
            }
            encode_hpack_str(value, self.use_huffman, out)?;
            return Ok((false, None, None));
        }
        let (name_idx, static_idx, sens, vol, hn_opt, he_opt, miss_fp) = match find_static(name, value) {
            Some((idx, true)) => {
                out.try_push(0x80 | (idx as u8))?;
                return Ok((true, None, None));
            }
            Some((idx, false)) => {
                let (s, v, mut he_opt) = (((SENSITIVE_STATIC_MASK >> idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> idx) & 1) != 0, None);
                if !s && !v {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), idx as u8, None, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None));
                    }
                    he_opt = he;
                }
                (idx, idx as u8, s, v, Some(0usize), he_opt, None)
            }
            None => {
                let s = is_sensitive_header(name);
                let hn64 = (self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| seeded_hash_slice(self.hash_seed, name));
                let he_opt = if !s {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), 0, hn64, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None));
                    }
                    he
                } else {
                    None
                };
                let name_idx = self.find_tx_or_dyn_name(name, hn64, live_real, live_pending, tx);
                let cur_miss_fp = tx.and_then(|t| t.pending_miss_fp).unwrap_or(self.last_dyn_name_miss_fp);
                let miss_fp = if !s
                    && name_idx > STATIC_LEN
                    && let Some(he) = he_opt
                {
                    let fp = pack_exact_fp(he as u64, name.len(), value.len());
                    (fp != cur_miss_fp).then_some(fp)
                } else {
                    None
                };
                (name_idx, 0u8, s, miss_fp.is_some(), hn64.map(|h| h as usize), he_opt, miss_fp)
            }
        };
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
            encode_hpack_str(name, self.use_huffman, out)?;
        }
        encode_hpack_str(value, self.use_huffman, out)?;
        Ok((false, can_index.then_some((hn_opt, he_opt, static_idx)), miss_fp))
    }
    #[inline(always)]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        if static_idx == 0 {
            self.last_dyn_name_miss_fp = 0;
        }
        let seed = self.seed();
        let (hn, he) = match (hn_opt, he_opt) {
            (Some(hn), Some(he)) => (hn, he),
            (Some(hn), None) if static_idx == 0 => (hn, mix_val_hash(hn as u64, value) as usize),
            (_, Some(he)) => (if static_idx != 0 { 0 } else { seeded_hash_slice(seed, name) as usize }, he),
            _ if static_idx != 0 => (0, mix_val_hash(static_name_hash(seed, static_idx as usize), value) as usize),
            _ => {
                let hn64 = seeded_hash_slice(seed, name);
                (hn64 as usize, mix_val_hash(hn64, value) as usize)
            }
        };
        self.insert_dyn(hn, he, static_idx, name, value);
    }
    #[inline]
    pub(crate) fn commit_tx_log(&mut self, log: &TxPendingLog<'_>) {
        if log.cleared_real {
            self.dynamic.arena.clear();
            self.exact_slots.clear();
            self.name_slots.clear();
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for i in log.live_start..log.len {
            let p = log.get(i);
            self.commit_insert(p.name, p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        if let Some(fp) = log.pending_miss_fp {
            self.last_dyn_name_miss_fp = fp;
        }
    }
    #[inline(always)]
    fn encode_one_deferred<'a, S: ByteSink + ?Sized>(&self, n: &'a [u8], v: &'a [u8], mode: IndexingMode, allow_insert: bool, log: &mut TxPendingLog<'a>, out: &mut S) -> Result<bool, SinkOverflow> {
        let (indexed, ins, miss_fp) = self.encode_header_core(n, v, mode, allow_insert, Some(log), out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 {
                log.pending_miss_fp = Some(0);
            }
            log.push(&self.dynamic, TxPending { name: n, value: v, hn_opt, he_opt, static_idx, entry_size: n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD) });
        } else if let Some(fp) = miss_fp {
            log.pending_miss_fp = Some(fp);
        }
        Ok(indexed)
    }
    #[inline(always)]
    fn encode_one_immediate<S: ByteSink + ?Sized>(&mut self, n: &[u8], v: &[u8], mode: IndexingMode, allow_insert: bool, out: &mut S) -> Result<bool, SinkOverflow> {
        let (indexed, ins, miss_fp) = self.encode_header_core(n, v, mode, allow_insert, None, out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            self.commit_insert(n, v, hn_opt, he_opt, static_idx);
        } else if let Some(fp) = miss_fp {
            self.last_dyn_name_miss_fp = fp;
        }
        Ok(indexed)
    }
    #[inline(always)]
    fn encode_iter_core<'a, S: ByteSink + ?Sized, const TRANSACTIONAL: bool>(&mut self, iter: impl Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>, out: &mut S) -> Result<bool, SinkOverflow> {
        let (allow_insert, mut all_indexed) = (self.dynamic.max_size() > 0, true);
        if TRANSACTIONAL {
            let mut log = TxPendingLog::new(self.dynamic.size(), self.hash_seed);
            for (n, v, mode) in iter {
                all_indexed &= self.encode_one_deferred(n, v, mode, allow_insert, &mut log, out)?;
            }
            if log.len > 0 || log.cleared_real || log.pending_miss_fp.is_some() {
                self.commit_tx_log(&log);
            }
        } else {
            for (n, v, mode) in iter {
                all_indexed &= self.encode_one_immediate(n, v, mode, allow_insert, out)?;
            }
        }
        Ok(all_indexed)
    }
    #[inline(always)]
    fn encode_iter_sink<'a, S: ByteSink + ?Sized>(&mut self, iter: impl Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>, out: &mut S) -> Result<(), SinkOverflow> {
        if out.is_unbounded() {
            self.encode_iter_core::<_, false>(iter, out).map(|_| ())
        } else {
            self.encode_iter_core::<_, true>(iter, out).map(|_| ())
        }
    }
    #[inline(always)]
    fn encode_pairs_core<S: ByteSink + ?Sized, const TRANSACTIONAL: bool>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<bool, SinkOverflow> {
        self.encode_iter_core::<_, TRANSACTIONAL>(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), out)
    }
    #[inline(always)]
    fn push_and_encode_deferred<'a>(
        &self, (n, v): (&'a [u8], &'a [u8]), mode: IndexingMode, allow_insert: bool, val: &mut crate::outbound::H2OutboundValidator<'a>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(), H2Error> {
        val.push(n, v)?;
        let _ = self.encode_one_deferred(n, v, mode, allow_insert, log, out);
        Ok(())
    }
    #[inline]
    pub(crate) fn encode_validated_deferred<'a>(
        &self, headers: crate::outbound::OutboundHeaders<'a>, skip_prefix: usize, val: &mut crate::outbound::H2OutboundValidator<'a>, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        self.peek_pending_size_updates(out);
        let (allow_insert, mut log) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), self.hash_seed));
        match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => {
                out.reserve(h.len().saturating_sub(skip_prefix));
                for &(n, v) in &h[skip_prefix..] {
                    self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                }
            }
            crate::outbound::OutboundHeaders::Modes(h) => {
                out.reserve(h.len().saturating_sub(skip_prefix));
                for &(n, v, mode) in &h[skip_prefix..] {
                    self.push_and_encode_deferred((n, v), mode, allow_insert, val, &mut log, out)?;
                }
            }
            crate::outbound::OutboundHeaders::Head { prefix, headers, skip_host } => {
                out.reserve(prefix.len() + headers.len());
                for &(n, v) in prefix {
                    self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                }
                for (name, value) in headers.iter().filter(|&(n, _)| !(skip_host && n.eq_ignore_ascii_case(b"host"))) {
                    if !name.iter().any(u8::is_ascii_uppercase) {
                        self.push_and_encode_deferred((name, value), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                    } else {
                        crate::outbound::with_lowered_name(name, |ln| -> Result<(), H2Error> {
                            val.push(ln, value)?;
                            let _ = self.encode_header_core(ln, value, IndexingMode::WithoutIndexing, false, Some(&log), out);
                            Ok(())
                        })?;
                    }
                }
            }
        }
        Ok(log)
    }
    #[inline(always)]
    fn for_each_rehash_entry(dynamic: &DynamicTable, rev: bool, mut f: impl FnMut(u32, u32, u32, &[u8], &[u8], u8)) {
        let (count, inserted, dropped) = (dynamic.len(), dynamic.arena.insert_count(), dynamic.arena.dropped_count() as u32);
        for idx in 0..count {
            let rel = if rev { count - 1 - idx } else { idx };
            let tag = (inserted - rel as u64) as u32;
            if tag != 0
                && let Some((name, val)) = dynamic.get(rel)
                && let Some(e) = dynamic.arena.get_newest_meta(rel)
            {
                f(tag, dropped, count as u32, name, val, e.meta);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn rehash_exact(&mut self) {
        let seed = self.seed();
        self.exact_slots.reset(self.dynamic.len());
        let slots = &mut self.exact_slots;
        Self::for_each_rehash_entry(&self.dynamic, false, |tag, dropped, count, name, val, meta| {
            if name.len() <= u16::MAX as usize && val.len() <= u16::MAX as usize {
                let h = mix_val_hash(if meta != 0 { static_name_hash(seed, meta as usize) } else { seeded_hash_slice(seed, name) }, val);
                slots.insert(h as usize, (tag, pack_exact_fp(h, name.len(), val.len())), dropped, count);
            }
        });
    }
    #[cold]
    #[inline(never)]
    fn rehash_names(&mut self) {
        let seed = self.seed();
        self.name_slots.reset(self.dynamic.len());
        let slots = &mut self.name_slots;
        Self::for_each_rehash_entry(&self.dynamic, true, |tag, dropped, count, name, _, meta| {
            if meta == 0 {
                let h = seeded_hash_slice(seed, name);
                slots.insert(h as usize, (tag, h as u32), dropped, count);
            }
        });
    }
    #[inline(always)]
    fn probe_dyn_index(&self, slots: &[(u32, u32)], buf: &[u8], hash: usize, want_fp: u32, mut entry_match: impl FnMut(&[u8], usize, u8, usize, usize) -> bool) -> Option<usize> {
        let ((entries, head, count), mask) = (self.dynamic.arena.entry_ring_parts(), slots.len() - 1);
        let (emask, dropped, inserted, mut i) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32, hash & mask);
        for _ in 0..HASH_MAX_PROBE {
            let (tag, fp) = slots[i];
            if tag == 0 {
                return None;
            } else if fp == want_fp {
                let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
                if rel < count {
                    let e = entries[head.wrapping_add(rel) & emask];
                    if entry_match(buf, e.off as usize, e.meta, e.name_len as usize, e.val_len as usize) {
                        return Some(STATIC_LEN + 1 + (inserted.wrapping_sub(tag)) as usize);
                    }
                }
            }
            i = (i + 1) & mask;
        }
        None
    }
    #[inline(always)]
    fn find_dyn_exact_static(&self, buf: &[u8], he: usize, static_idx: u8, nl: usize, value: &[u8]) -> Option<usize> {
        let (slots, vl) = (self.exact_slots.slots.as_slice(), value.len());
        if slots.is_empty() || vl > u16::MAX as usize {
            return None;
        }
        self.probe_dyn_index(slots, buf, he, pack_exact_fp(he as u64, nl, vl), |buf, off, meta, enlen, evlen| meta == static_idx && evlen == vl && eq_bytes_swar(&buf[off + enlen..off + enlen + vl], value))
    }
    #[inline(always)]
    fn find_dyn_exact(&self, buf: &[u8], he: usize, name: &[u8], value: &[u8]) -> Option<usize> {
        let (slots, nl, vl) = (self.exact_slots.slots.as_slice(), name.len(), value.len());
        if slots.is_empty() || (nl | vl) > u16::MAX as usize {
            return None;
        }
        self.probe_dyn_index(slots, buf, he, pack_exact_fp(he as u64, nl, vl), |buf, off, _, enlen, evlen| {
            enlen == nl && evlen == vl && {
                let e = &buf[off..off + nl + vl];
                eq_bytes_swar(&e[nl..], value) && eq_bytes_swar(&e[..nl], name)
            }
        })
    }
    #[inline]
    fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
        let slots = self.name_slots.slots.as_slice();
        if slots.is_empty() {
            return None;
        }
        self.probe_dyn_index(slots, self.dynamic.arena.buffer(), h_name, h_name as u32, |buf, off, meta, nlen, _| meta == 0 && nlen == name.len() && eq_bytes_swar(&buf[off..off + name.len()], name))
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
        if name.len() <= u16::MAX as usize && value.len() <= u16::MAX as usize && self.exact_slots.insert(h_exact, (tag, pack_exact_fp(h_exact as u64, name.len(), value.len())), dropped, count) {
            self.rehash_exact();
        }
        if static_idx == 0 && self.name_slots.insert(h_name, (tag, h_name as u32), dropped, count) {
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
        let (he, hit) = match find_static(n, v) {
            Some((idx, true)) => return Ok(Ok(0x80 | (idx as u8))),
            Some((idx, false)) => {
                let he = mix_val_hash(static_name_hash(seed, idx), v) as usize;
                (he, self.find_dyn_exact_static(buf, he, idx as u8, n.len(), v))
            }
            None => {
                let he = mix_val_hash(seeded_hash_slice(seed, n), v) as usize;
                (he, self.find_dyn_exact(buf, he, n, v))
            }
        };
        match hit {
            Some(didx) if didx < 127 => Ok(Ok(0x80 | (didx as u8))),
            Some(didx) => Ok(Err(didx)),
            None => Err(he),
        }
    }
    #[inline]
    pub(crate) fn try_encode_warm_indexed_validated<'a, E>(&self, headers: &[(&'a [u8], &'a [u8])], dst: &mut [u8], mut validate: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), E>) -> Result<Result<usize, usize>, E> {
        if self.pending_min_size.is_some() || self.dynamic.is_empty() || headers.len() > dst.len() {
            return Ok(Err(0));
        }
        let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed);
        for (i, &(n, v)) in headers.iter().enumerate() {
            let Ok(Ok(b)) = self.find_warm_exact(buf, seed, n, v) else { return Ok(Err(i)) };
            validate(n, v)?;
            dst[i] = b;
        }
        Ok(Ok(headers.len()))
    }
    #[inline(always)]
    fn cached_enc_sec(&self, headers: &[(&[u8], &[u8])]) -> Option<&EncSecSlot> {
        let flags = self.fast_flags;
        if flags <= 2
            && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
            && Self::enc_sec_check(sec, headers, flags, self.dyn_gen) == 2
        {
            return Some(sec);
        }
        None
    }
    #[doc = "Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending."]
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        if self.pending_min_size.is_some() {
            return None;
        }
        if let Some(sec) = self.cached_enc_sec(headers) {
            let wlen = sec.wire_len as usize;
            return (wlen <= dst.len()).then(|| {
                copy_short_inline(&mut dst[..wlen], &sec.wire[..wlen]);
                wlen
            });
        }
        let mut sink = SliceSink::new(dst);
        let all_indexed = self.encode_pairs_core::<_, true>(headers, &mut sink).ok()?;
        let written = sink.len();
        if all_indexed && self.dynamic.max_size() > 0 {
            self.maybe_cache_enc_sec(headers, 2, &dst[..written], 0);
        }
        Some(written)
    }
    #[inline(never)]
    fn encode_into_miss(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        let (flags, n, start, start_gen) = (self.fast_flags, headers.len(), out.len(), self.dyn_gen);
        out.reserve(n.saturating_mul(2));
        let prefix_wlen = if n >= 2 {
            let _ = self.encode_pairs_core::<_, false>(&headers[..n - 1], out);
            let pw = out.len() - start;
            let (lk, lv) = headers[n - 1];
            let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
            pw
        } else {
            let _ = self.encode_pairs_core::<_, false>(headers, out);
            0
        };
        if flags <= 1 || (flags == 2 && self.dyn_gen == start_gen) {
            self.maybe_cache_enc_sec(headers, flags, &out[start..], prefix_wlen);
        }
    }
    #[inline]
    fn encode_into_prefix_hit(&mut self, headers: &[(&[u8], &[u8])], hit: u8, out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        let Some(sec) = self.enc_sec.as_deref() else {
            self.encode_into_miss(headers, out);
            return;
        };
        let (pwl, twe, tnh) = (sec.prefix_wire_len as usize, sec.tail_wire_end as usize, sec.tail_name_hash);
        let (lk, lv) = headers[n - 1];
        if hit == 3 && twe > pwl {
            if flags <= 1 {
                push_wire_fast(&sec.wire, twe, out);
                let _ = encode_hpack_str(lv, self.use_huffman, out);
                return;
            } else if tnh != 0 {
                let he = mix_val_hash(tnh, lv) as usize;
                if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, lk, lv) {
                    push_wire_fast(&sec.wire, pwl, out);
                    let _ = emit_indexed(didx, out);
                    return;
                }
                let fp = pack_exact_fp(he as u64, lk.len(), lv.len());
                if fp != self.last_dyn_name_miss_fp {
                    push_wire_fast(&sec.wire, twe, out);
                    let _ = encode_hpack_str(lv, self.use_huffman, out);
                    self.last_dyn_name_miss_fp = fp;
                    return;
                }
            }
        }
        push_wire_fast(&sec.wire, pwl, out);
        let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
    }
    #[doc = "Encodes a slice of `(name, value)` header pairs into `out`."]
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2
            && n.wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
        {
            let hit = Self::enc_sec_check(sec, headers, flags, self.dyn_gen);
            if hit == 2 {
                push_wire_fast(&sec.wire, sec.wire_len as usize, out);
                return;
            }
            if hit != 0 {
                self.encode_into_prefix_hit(headers, hit, out);
                return;
            }
        }
        self.encode_into_miss(headers, out);
    }
    #[doc = "Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`]."]
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
    }
    #[doc = "Encodes a slice of `(name, value, IndexingMode)` headers into `out`."]
    #[inline]
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        let _ = self.encode_headers_with_modes_into_sink(headers, out);
    }
    #[doc = "Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first."]
    #[inline]
    pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        let _ = self.encode_never_indexed_into_sink(name, value, out);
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
    #[inline(always)]
    fn with_tx_sink<S: ByteSink + ?Sized>(&mut self, out: &mut S, f: impl FnOnce(&mut Self, &mut S) -> Result<(), SinkOverflow>) -> Result<usize, SinkOverflow> {
        let start = out.len();
        if let Err(e) = self.peek_pending_size_updates_into(out).and_then(|()| f(self, out)) {
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }
    #[doc = "Transactionally encodes a slice of `(name, value)` header pairs into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`]."]
    pub fn encode_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, SinkOverflow> {
        if self.pending_min_size.is_none()
            && let Some(sec) = self.cached_enc_sec(headers)
        {
            let wlen = sec.wire_len as usize;
            out.try_extend_from_slice(&sec.wire[..wlen])?;
            return Ok(wlen);
        }
        self.with_tx_sink(out, |s, out| s.encode_iter_sink(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), out))
    }
    #[doc = "Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written."]
    #[inline]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink(&[(name, value, mode)], out)
    }
    #[doc = "Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`]."]
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        self.with_tx_sink(out, |s, out| {
            out.reserve(headers.len());
            s.encode_iter_sink(headers.iter().copied(), out)
        })
    }
    #[doc = "Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written."]
    #[inline]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        self.with_tx_sink(out, |s, out| s.encode_header_core(name, value, IndexingMode::NeverIndexed, false, None, out).map(|_| ()))
    }
}
