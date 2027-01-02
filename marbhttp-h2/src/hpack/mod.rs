//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table backed by `marbhttp-header-secure`.
//!
//! ```
//! use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
//! let (mut enc, mut dec, mut sc, mut block) = (HpackEncoder::new(4096), HpackDecoder::new(4096), HeaderBlockScratch::new(), Vec::new());
//! enc.encode_into(&[(b":method", b"GET"), (b":path", b"/hello")], &mut block);
//! dec.decode_into(&block, &mut sc, 8192).unwrap();
//! assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/hello".as_slice())]);
//! ```

mod decode;
mod encode;
mod table;
pub use self::{
    decode::HpackDecoder,
    encode::HpackEncoder,
    table::{DynamicTable, HeaderBlockScratch},
};
pub(crate) use self::{decode::HpackStreamState, encode::EncHit};
use crate::error::H2Error;
use alloc::vec::Vec;
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::{
    _swar::splitmix64_mix,
    binary_http::{eq_bytes_swar, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE},
    prefixed_int::{self, PrefixedIntError},
    ByteSink, Header as SpanHeader, SinkOverflow, Span,
};
pub_consts! {
    "Per-entry RFC 7541 §4.1 overhead in bytes." => HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes)." => DEFAULT_HEADER_TABLE_SIZE: usize = 4096;
}
macro_rules! static_tbl {
    ($($k:literal => $v:literal;)*) => { [$(($k, $v),)*] };
}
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
pub(super) const STATIC_ARENA_LEN: usize = {
    let (mut s, mut i) = (0usize, 0usize);
    while i < STATIC_RAW.len() {
        (s, i) = (s + STATIC_RAW[i].0.len() + STATIC_RAW[i].1.len(), i + 1);
    }
    s
};
const STATIC_PACKED_CONST: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = {
    let (mut buf, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], 0usize, 0usize);
    while i < STATIC_RAW.len() {
        let ((k, v), mut j) = (STATIC_RAW[i], 0usize);
        while j < k.len() + v.len() {
            (buf[off + j], j) = (if j < k.len() { k[j] } else { v[j - k.len()] }, j + 1);
        }
        (off, i) = (off + k.len() + v.len(), i + 1);
    }
    buf
};
pub(super) use marbhttp_header_secure::Aligned64;
pub(super) static STATIC_PACKED_BUF: Aligned64<[u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD]> = Aligned64(STATIC_PACKED_CONST);
pub(super) static STATIC_META_U32: Aligned64<[u32; 64]> = Aligned64({
    let (mut m, mut off, mut i) = ([0u32; 64], 0usize, 1usize);
    while i <= STATIC_RAW.len() {
        let (k, v) = STATIC_RAW[i - 1];
        let (nl, t) = (k.len(), k.len() + v.len());
        let pf = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 };
        const RK_LUT: &[u8; 62] = b"\0\x03\x01\x01\x04\x04\x02\x02\x06\x06\x06\x06\x06\x06\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0\0\0\0\0\0\0\0\0\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x06\0\0\0\0";
        let rk = RK_LUT[i];
        (m[i], off, i) = ((off as u32) | ((nl as u32) << 12) | ((t as u32) << 18) | ((pf as u32) << 24) | ((rk as u32) << 28), off + t, i + 1);
    }
    m
});
/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = {
    let (mut t, mut off, mut i) = ([(&[] as &[u8], &[] as &[u8]); 61], 0usize, 0usize);
    while i < 61 {
        let (nl, vl) = (STATIC_RAW[i].0.len(), STATIC_RAW[i].1.len());
        (t[i], off, i) = ((STATIC_PACKED_CONST.split_at(off).1.split_at(nl).0, STATIC_PACKED_CONST.split_at(off + nl).1.split_at(vl).0), off + nl + vl, i + 1);
    }
    t
};
pub(super) const STATIC_LEN: usize = STATIC_RAW.len();
pub(super) const STATIC_FAST_CAP: usize = 6;
pub(super) const NO_REQ_TABLE_SIZE_UPDATE: u32 = u32::MAX;
pub(super) const DYN_META_IS_PRIORITY: u8 = 1 << 7;
pub(super) const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
pub(super) const HASH_INIT_CAP: usize = 128;
pub(super) const HASH_MAX_PROBE: usize = 16;
pub(super) const RK_REG: u8 = 0;
pub(super) const RK_AUTH: u8 = 3;
pub(super) const RK_PATH: u8 = 4;
pub(super) const RK_CL: u8 = 5;
pub(super) const RK_OTHER: u8 = 6;
#[inline(always)]
pub(super) fn static_name_hash(seed: u64, static_idx: usize) -> u64 {
    splitmix64_mix(seed ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}
pub(super) use marbhttp_header_secure::proto_shared::{check_or_insert_recent, eq_bounded, eq_bounded_diff, fast_tail_hash, TailCacheEntry};
#[inline(always)]
pub(super) fn ensure_seed(hash_seed: &mut u64) -> u64 {
    if *hash_seed == 0 {
        *hash_seed = marbhttp_header_secure::binary_http::next_intmap_seed() | 1;
    }
    *hash_seed
}
#[inline(always)]
pub(super) const fn pack_exact_fp(h: u64, nl: usize, vl: usize) -> u32 {
    ((h as u32) ^ ((nl as u32) << 16) ^ (vl as u32)) | 1
}
#[inline(always)]
pub(super) fn decode_int_fast<const PB: u8>(buf: &[u8], pos: usize) -> Result<(usize, usize), H2Error> {
    let (mask, low) = (((1u16 << PB) - 1) as u8, buf[pos] & (((1u16 << PB) - 1) as u8));
    if low < mask {
        Ok((low as usize, 1))
    } else if buf.get(pos + 1).is_some_and(|&b1| b1 < 0x80) {
        Ok(((mask as usize) + (buf[pos + 1] as usize), 2))
    } else {
        decode_int(&buf[pos..], PB)
    }
}
#[inline(always)]
pub(super) fn split_hpack_str_at(buf: &[u8], pos: usize) -> Result<(&[u8], usize, bool), H2Error> {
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

static STATIC_NAME_HASH: Aligned64<[u8; 128]> = Aligned64({
    let (mut t, mut i) = ([0u8; 128], 14usize);
    while i < STATIC_LEN {
        let s = static_name_slot(STATIC_RAW[i].0);
        assert!(t[s] == 0);
        (t[s], i) = ((i + 1) as u8, i + 1);
    }
    t
});
#[inline]
fn find_static_pseudo(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    Some(match name {
        b":path" => (if value == b"/index.html" { 5 } else { 4 }, value == b"/" || value == b"/index.html"),
        b":method" => (if value == b"POST" { 3 } else { 2 }, value == b"GET" || value == b"POST"),
        b":scheme" => (if value == b"https" { 7 } else { 6 }, value == b"http" || value == b"https"),
        b":status" => {
            static CODES: [&[u8]; 7] = [b"200", b"204", b"206", b"304", b"400", b"404", b"500"];
            CODES.iter().position(|&c| c == value).map_or((8, false), |i| (8 + i, true))
        }
        b":authority" => (1, value.is_empty()),
        _ => return None,
    })
}
#[inline(always)]
pub(super) fn static_name_at(idx: usize) -> &'static [u8] {
    let m = STATIC_META_U32[idx];
    let (off, nl) = ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize);
    &STATIC_PACKED_BUF[off..off + nl]
}
#[inline(always)]
pub(super) fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    }
    if name[0] == b':' {
        return find_static_pseudo(name, value);
    }
    let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
    (idx != 0 && eq_bytes_swar(static_name_at(idx), name)).then(|| (idx, if idx == 16 { eq_bytes_swar(value, b"gzip, deflate") } else { value.is_empty() }))
}
#[inline(always)]
pub(super) fn static_entry_meta(index: usize) -> (usize, usize, usize, u8, u8) {
    let m = STATIC_META_U32[index];
    ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 18) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8)
}
#[inline(always)]
pub(super) const fn static_span_header(m: u32) -> SpanHeader {
    let (o, nl, t) = (m & 0xFFF, (m >> 12) & 0x3F, (m >> 18) & 0x3F);
    SpanHeader { name: Span { off: o, len: nl }, value: Span { off: o + nl, len: t - nl } }
}
pub(super) const BLOCK_HDR_MAX: usize = 64;
pub(super) const CACHE_SETS: usize = 8;
pub(crate) const CACHE_SLOTS: usize = CACHE_SETS * 4;
pub(super) const CACHE_RECENT_LEN: usize = 64;
/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
#[inline]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| if matches!(e, PrefixedIntError::Overflow) { H2Error::IntegerOverflow } else { H2Error::CompressionError })?;
    Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
}
/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask` into any [`ByteSink`].
pub fn encode_int_into<S: ByteSink + ?Sized>(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut S) -> Result<(), SinkOverflow> {
    prefixed_int::encode_into(value as u64, prefix_bits, prefix_mask, out)
}
/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let _ = encode_int_into(value, prefix_bits, prefix_mask, out);
}
