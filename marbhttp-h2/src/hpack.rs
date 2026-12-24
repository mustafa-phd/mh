//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table
//! backed by shared `marbhttp-header-secure` binary HTTP codec primitives.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{
    encode_string_prefixed_vec, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, ArenaEntry, DynamicArena, TwoWayIndex, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN,
    PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
};
use marbhttp_header_secure::huffman::{huffman_decode as shared_huff_decode, huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{Header as SpanHeader, Span, TE_TOKEN_CHARS};

pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;

/// Per-entry RFC 7541 §4.1 overhead in bytes.
pub const HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

const STATIC_FAST_CAP: usize = 6;
const INLINE_BUF_CAP: usize = 384;
const INLINE_HDR_CAP: usize = 16;
const DYN_META_IS_PRIORITY: u8 = 1 << 7;
const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
const EXACT_SETS: usize = 64;
const NAME_SETS: usize = 32;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);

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
    #[inline(always)] fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
        let len = a.len();
        if len != b.len() { return false; }
        if len >= 8 {
            let (a0, b0) = (u64::from_ne_bytes(*a.first_chunk::<8>().unwrap()), u64::from_ne_bytes(*b.first_chunk::<8>().unwrap()));
            let (a1, b1) = (u64::from_ne_bytes(*a.last_chunk::<8>().unwrap()), u64::from_ne_bytes(*b.last_chunk::<8>().unwrap()));
            if ((a0 ^ b0) | (a1 ^ b1)) != 0 { return false; }
            if len <= 16 { return true; }
            let mut i = 8usize;
            while i + 8 <= len - 8 {
                if u64::from_ne_bytes(a[i..i + 8].try_into().unwrap()) != u64::from_ne_bytes(b[i..i + 8].try_into().unwrap()) { return false; }
                i += 8;
            }
            return u64::from_ne_bytes(a[len - 16..len - 8].try_into().unwrap()) == u64::from_ne_bytes(b[len - 16..len - 8].try_into().unwrap());
        }
        if len >= 4 {
            let (a0, b0) = (u32::from_ne_bytes(*a.first_chunk::<4>().unwrap()), u32::from_ne_bytes(*b.first_chunk::<4>().unwrap()));
            let (a1, b1) = (u32::from_ne_bytes(*a.last_chunk::<4>().unwrap()), u32::from_ne_bytes(*b.last_chunk::<4>().unwrap()));
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1])
    }
    #[inline(always)] const fn static_name_slot(name: &[u8]) -> usize {
        let len = name.len();
        let h = ((name[0] as u32) | ((name[1] as u32) << 8) | ((name[len - 2] as u32) << 16) | ((name[len - 1] as u32) << 24)) ^ ((len as u32) << 5);
        ((h.wrapping_mul(1429) >> 14) & 127) as usize
    }
    const STATIC_NAME_HASH: [u8; 128] = {
        let (mut t, mut i) = ([0u8; 128], 14usize);
        while i < STATIC_TABLE.len() { let slot = static_name_slot(STATIC_TABLE[i].0); assert!(t[slot] == 0); t[slot] = (i + 1) as u8; i += 1; }
        t
    };
    #[inline(always)] fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if name.len() < 3 { return None; }
        if name[0] == b':' {
            return match name.len() {
                5 if name == b":path" => Some(if value == b"/" { (4, true) } else if eq_bytes(value, b"/index.html") { (5, true) } else { (4, false) }),
                7 => match name[2] {
                    b'e' if name == b":method" => Some(if value == b"GET" { (2, true) } else if value == b"POST" { (3, true) } else { (2, false) }),
                    b'c' if name == b":scheme" => Some(if value == b"http" { (6, true) } else if value == b"https" { (7, true) } else { (6, false) }),
                    b't' if name == b":status" => Some(match value { b"200" => (8, true), b"204" => (9, true), b"206" => (10, true), b"304" => (11, true), b"400" => (12, true), b"404" => (13, true), b"500" => (14, true), _ => (8, false) }),
                    _ => None,
                },
                10 if eq_bytes(name, b":authority") => Some((1, value.is_empty())),
                _ => None,
            };
        }
        let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize;
        if idx != 0 && eq_bytes(STATIC_TABLE[idx - 1].0, name) { return Some((idx, if idx == 16 { eq_bytes(value, b"gzip, deflate") } else { value.is_empty() })); }
        None
    }
    const STATIC_ARENA_LEN: usize = { let (mut sum, mut i) = (0usize, 0usize); while i < STATIC_TABLE.len() { sum += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len(); i += 1; } sum };
    const STATIC_PACKED: ([u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(u16, u8, u8); 62]) = {
        let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 62], 0usize, 0usize);
        while i < STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[i];
            let mut j = 0usize; while j < k.len() { buf[off + j] = k[j]; j += 1; }
            let mut m = 0usize; while m < v.len() { buf[off + k.len() + m] = v[m]; m += 1; }
            let total = k.len() + v.len();
            meta[i + 1] = (off as u16, k.len() as u8, total as u8);
            off += total; i += 1;
        }
        (buf, meta)
    };
    const STATIC_SPAN_HEADERS: [SpanHeader; 64] = {
        let (mut hdrs, mut i) = ([SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 64], 0usize);
        while i < STATIC_TABLE.len() {
            let (off, nlen, total) = STATIC_PACKED.1[i + 1];
            hdrs[i] = SpanHeader { name: Span { off: off as u32, len: nlen as u32 }, value: Span { off: (off as u32) + (nlen as u32), len: (total - nlen) as u32 } };
            i += 1;
        }
        hdrs
    };
    const PROV_PACK: [u64; 16] = {
        let (mut t, mut f) = ([0u64; 16], 0usize);
        while f < 16 {
            t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48);
            f += 1;
        }
        t
    };
    const STATIC_PROV_FLAGS: [u8; 64] = {
        let (mut f, mut i) = ([0u8; 64], 1usize);
        while i <= STATIC_TABLE.len() {
            f[i] = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 };
            i += 1;
        }
        f
    };
    /// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
    #[inline(always)] pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
        let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Incomplete => H2Error::CompressionError, PrefixedIntError::Overflow => H2Error::IntegerOverflow })?;
        Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
    }
    /// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
    #[inline(always)] pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
        let mask = ((1u16 << prefix_bits) - 1) as usize;
        if value < mask { out.push(prefix_mask | (value as u8)); }
        else if value < mask + 128 { out.push(prefix_mask | (mask as u8)); out.push((value - mask) as u8); }
        else { prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out); }
    }
    #[inline(always)] fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) { encode_string_prefixed_vec(s, 7, 0x80, 0x00, use_huffman, out); }
    #[inline(always)] const fn hash_static_exact(static_idx: u8, value: &[u8]) -> usize { (fast_hash_slice(value) ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) as usize }
    #[cold] #[inline(never)] fn is_clean_name_plain(name: &[u8]) -> bool { !name.is_empty() && name.iter().all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'!')) }
    #[cold] #[inline(never)] fn is_clean_val_plain(value: &[u8]) -> bool {
        value.is_empty() || (!matches!(value[0], b' ' | b'\t') && !matches!(value[value.len() - 1], b' ' | b'\t') && value.iter().all(|&b| b.wrapping_sub(0x20) <= 0x5E))
    }
    const HUFF_CC_NOT_NAME: u32 = 1 << 12;
    const HUFF_CC_NOT_PCHAR: u32 = 1 << 13;
    const HUFF_CC_OWS: u32 = 1 << 14;
    const fn huff_cc(b: u8) -> u32 {
        let pchar = matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?');
        (if !TE_TOKEN_CHARS[b as usize] || (b >= b'A' && b <= b'Z') || b == b'_' { HUFF_CC_NOT_NAME } else { 0 }) | (if !pchar { HUFF_CC_NOT_PCHAR } else { 0 }) | (if b == b' ' { HUFF_CC_OWS } else { 0 })
    }
    const ASCII_HUFF: [(u16, u8); 95] = [
        (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0, 0), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
        (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0, 0), (0x20, 6), (0xffb, 12), (0x3fc, 10),
        (0, 0), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
        (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7), (0xfd, 8), (0, 0), (0, 0), (0, 0), (0, 0), (0x22, 6),
        (0, 0), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7), (0, 0), (0x7fc, 11), (0, 0), (0, 0),
    ];
    static FAST_HUFF: [u32; 8192] = {
        let (mut one, mut sym) = ([(0u8, 0u8); 8192], 0usize);
        while sym < 95 {
            let (code, bits) = ASCII_HUFF[sym];
            if bits != 0 {
                let (start, span, mut i) = ((code as usize) << (13 - bits as usize), 1usize << (13 - bits as usize), 0);
                while i < span { one[start + i] = ((sym + 0x20) as u8, bits); i += 1; }
            }
            sym += 1;
        }
        let (mut fast, mut idx) = ([0u32; 8192], 0usize);
        while idx < 8192 {
            let (s0, l0) = one[idx];
            if l0 != 0 {
                let (cc0, rem) = (huff_cc(s0), 13 - l0);
                let (s1, l1) = if rem >= 5 { one[(idx << l0) & 8191] } else { (0, 0) };
                fast[idx] = if l1 != 0 && l1 <= rem {
                    ((l0 + l1) as u32) | (2u32 << 6) | ((l0 as u32) << 8) | cc0 | huff_cc(s1) | ((s0 as u32) << 16) | ((s1 as u32) << 24)
                } else {
                    (l0 as u32) | (1u32 << 6) | ((l0 as u32) << 8) | cc0 | ((s0 as u32) << 16)
                };
            }
            idx += 1;
        }
        fast
    };
    #[cold] #[inline(never)] fn copy_long_inline(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) { dst[dst_off..dst_off + len].copy_from_slice(&src[src_off..src_off + len]); }
    #[inline(always)] fn copy_32(dst: &mut [u8], doff: usize, src: &[u8], soff: usize) { let a: [u8; 32] = *src[soff..soff + 32].first_chunk::<32>().unwrap(); dst[doff..doff + 32].copy_from_slice(&a); }
    #[inline(always)] fn copy_padded_inline(dst: &mut [u8; INLINE_BUF_CAP + FIELD_BLOCK_INLINE_PAD], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
        if len == 0 { return; }
        if len <= 32 { copy_32(dst, dst_off, src, src_off); }
        else if len <= 64 { copy_32(dst, dst_off, src, src_off); copy_32(dst, dst_off + len - 32, src, src_off + len - 32); }
        else { copy_long_inline(dst, dst_off, src, src_off, len); }
    }
    #[inline(never)] fn huff_decode_fast(raw: &[u8], dst: &mut [u8]) -> u64 {
        let rlen = raw.len();
        if rlen == 0 { return (HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR) as u64; }
        let (mut bit_pos, mut out_pos, mut cc) = (0usize, 0usize, 0u32);
        while (bit_pos >> 3) + 8 <= rlen {
            let Some(out_win) = dst.get_mut(out_pos..out_pos + 16) else { return u64::MAX; };
            let Ok(out_win) = <&mut [u8; 16]>::try_from(out_win) else { return u64::MAX; };
            let (bp, sh) = (bit_pos >> 3, (bit_pos & 7) as u32);
            let b0 = u64::from_be_bytes(*raw[bp..bp + 8].first_chunk::<8>().unwrap()) << sh;
            let e0 = FAST_HUFF[(b0 >> 51) as usize];
            out_win[0..2].copy_from_slice(&((e0 >> 16) as u16).to_le_bytes());
            let (o1, b1) = (((e0 >> 6) & 3) as usize, b0.wrapping_shl(e0));
            let e1 = FAST_HUFF[(b1 >> 51) as usize];
            out_win[o1..o1 + 2].copy_from_slice(&((e1 >> 16) as u16).to_le_bytes());
            let (o2, b2) = (o1 + ((e1 >> 6) & 3) as usize, b1.wrapping_shl(e1));
            let e2 = FAST_HUFF[(b2 >> 51) as usize];
            out_win[o2..o2 + 2].copy_from_slice(&((e2 >> 16) as u16).to_le_bytes());
            let (o3, b3) = (o2 + ((e2 >> 6) & 3) as usize, b2.wrapping_shl(e2));
            let e3 = FAST_HUFF[(b3 >> 51) as usize];
            if e3 == 0 { return u64::MAX; }
            out_win[o3..o3 + 2].copy_from_slice(&((e3 >> 16) as u16).to_le_bytes());
            out_pos += o3 + ((e3 >> 6) & 3) as usize;
            cc |= e0 | e1 | e2 | e3;
            bit_pos += (e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) & 63) as usize;
        }
        let mut avail = (rlen * 8 - bit_pos) as u32;
        let mut bits = if avail == 0 { 0u64 }
        else if let Some(last8) = raw.last_chunk::<8>() { u64::from_be_bytes(*last8) << (64 - avail) }
        else { let (mut b, mut sh) = (0u64, 56u32); for &x in &raw[bit_pos >> 3..] { b |= (x as u64) << sh; sh = sh.wrapping_sub(8); } b << (bit_pos & 7) };
        let Some(tail_win) = dst.get_mut(out_pos..out_pos + 16) else { return u64::MAX; };
        let Ok(tail_win) = <&mut [u8; 16]>::try_from(tail_win) else { return u64::MAX; };
        let mut to = 0usize;
        while avail >= 26 && to <= 10 {
            let e0 = FAST_HUFF[(bits >> 51) as usize];
            tail_win[to..to + 2].copy_from_slice(&((e0 >> 16) as u16).to_le_bytes());
            to += ((e0 >> 6) & 3) as usize;
            let b1 = bits.wrapping_shl(e0);
            let e1 = FAST_HUFF[(b1 >> 51) as usize];
            if e1 == 0 { return u64::MAX; }
            tail_win[to..to + 2].copy_from_slice(&((e1 >> 16) as u16).to_le_bytes());
            to += ((e1 >> 6) & 3) as usize; cc |= e0 | e1; bits = b1.wrapping_shl(e1); avail -= e0.wrapping_add(e1) & 63;
        }
        while avail >= 13 && to <= 13 {
            let e = FAST_HUFF[(bits >> 51) as usize];
            if e == 0 { return u64::MAX; }
            tail_win[to..to + 2].copy_from_slice(&((e >> 16) as u16).to_le_bytes());
            to += ((e >> 6) & 3) as usize; cc |= e; bits = bits.wrapping_shl(e); avail -= e & 63;
        }
        while avail >= 5 && to <= 14 {
            let e = FAST_HUFF[(bits >> 51) as usize];
            let (lt, l0) = (e & 63, (e >> 8) & 0xF);
            if lt != 0 && lt <= avail { tail_win[to..to + 2].copy_from_slice(&((e >> 16) as u16).to_le_bytes()); to += ((e >> 6) & 3) as usize; cc |= e; bits <<= lt; avail -= lt; }
            else if l0 != 0 && l0 <= avail { let s0 = (e >> 16) as u8; tail_win[to] = s0; to += 1; cc |= huff_cc(s0); bits <<= l0; avail -= l0; }
            else { break; }
        }
        out_pos += to;
        if avail > 7 || (bits | (u64::MAX >> avail)) != u64::MAX { return u64::MAX; }
        let (clean_v, clean_n, clean_p) = ((cc & HUFF_CC_OWS) == 0 || out_pos == 0 || (dst[0] != b' ' && dst[out_pos - 1] != b' '), out_pos > 0 && (cc & HUFF_CC_NOT_NAME) == 0, (cc & HUFF_CC_NOT_PCHAR) == 0);
        ((out_pos as u64) << 8) | (u64::from(clean_v) | (u64::from(clean_n) << 1) | (u64::from(clean_p) << 2))
    }
}

compact_items! {
    /// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction
    /// backed by [`DynamicArena`] with zero per-entry heap allocations and O(1) ring-buffer indexing.
    #[derive(Clone, Debug)] pub struct DynamicTable { arena: DynamicArena<u8> }
    /// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets
    /// with direct zero-copy Huffman decode and static-only fast path.
    #[derive(Clone, Debug)] pub struct HeaderBlockScratch {
        inline_buf: [u8; INLINE_BUF_CAP + FIELD_BLOCK_INLINE_PAD], buf_len: usize, heap_buf: Vec<u8>,
        inline_headers: [SpanHeader; INLINE_HDR_CAP], hdr_len: usize, heap_headers: Vec<SpanHeader>,
        valid_name_mask: u64, valid_val_mask: u64, non_forbidden_mask: u64, valid_pchar_mask: u64, never_indexed_mask: u64, never_indexed_extra: Vec<u64>,
        inline_prov_packed: u64, static_indices: [u8; STATIC_FAST_CAP], priority_val: Span, static_only: bool,
    }
    /// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
    #[derive(Clone, Debug)] pub struct HpackDecoder { dynamic: DynamicTable, protocol_max_table_size: usize, required_table_size_update: Option<usize>, has_dyn_priority: bool }
    /// RFC 7541 HPACK encoder with O(1) 2-way dynamic-table hash indexing and single-pass Huffman compression.
    #[derive(Clone, Debug)] pub struct HpackEncoder { dynamic: DynamicTable, exact_slots: TwoWayIndex, name_slots: TwoWayIndex, use_huffman: bool, announced_size: usize, pending_min_size: Option<usize>, pending_final_size: Option<usize> }
}

impl DynamicTable {
    /// Creates an empty dynamic table with `max_size` bytes.
    #[inline]
    pub const fn new(max_size: usize) -> Self {
        Self { arena: DynamicArena::new(max_size) }
    }
    pub_getters! {
        #[inline] const size(&self) -> usize => self.arena.size(), "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] const max_size(&self) -> usize => self.arena.capacity(), "Current maximum byte capacity.";
        #[inline] const len(&self) -> usize => self.arena.len(), "Number of entries currently stored.";
        #[inline] const is_empty(&self) -> bool => self.arena.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }
    compact_items! {
        /// Looks up a 0-based dynamic entry (`0` is the most recently inserted entry).
        #[inline] pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> { self.arena.get_newest(dyn_index) }
        #[inline(always)] fn get_entry_padded(&self, dyn_index: usize) -> Option<(&[u8], usize, usize, usize, u8)> {
            let e = self.arena.get_newest_meta(dyn_index)?;
            Some((self.arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta))
        }
        #[inline(always)] fn get_meta_by_tag(&self, tag: u64) -> Option<(usize, ArenaEntry<u8>)> {
            let abs = tag.checked_sub(1)?;
            let e = self.arena.get_absolute_meta(abs)?;
            Some((STATIC_TABLE.len() + 1 + (self.arena.insert_count() - 1 - abs) as usize, e))
        }
        /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
        #[inline] pub fn set_max_size(&mut self, new_max: usize) { self.arena.set_capacity(new_max); }
        /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
        #[inline] pub fn insert(&mut self, name: &[u8], value: &[u8]) { self.arena.insert(name, value, 0, true); }
        #[inline(always)] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u8) -> Option<u64> { self.arena.insert(name, value, meta, true) }
    }
}

impl_default!(HeaderBlockScratch => Self::new());

impl HeaderBlockScratch {
    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_only { &STATIC_PACKED.0[..STATIC_ARENA_LEN] } else if self.heap_buf.is_empty() { &self.inline_buf[..self.buf_len] } else { &self.heap_buf }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => if self.heap_headers.is_empty() { &self.inline_headers[..self.hdr_len] } else { &self.heap_headers }, "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => if self.heap_headers.is_empty() { self.hdr_len } else { self.heap_headers.len() }, "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.len() == 0, "Returns `true` when no headers are stored.";
    }
    compact_items! {
        /// Creates an empty scratch buffer backed purely by inline storage (zero heap allocations).
        #[inline] pub const fn new() -> Self {
            const Z: SpanHeader = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
            Self {
                inline_buf: [0u8; INLINE_BUF_CAP + FIELD_BLOCK_INLINE_PAD], buf_len: 0, heap_buf: Vec::new(),
                inline_headers: [Z; INLINE_HDR_CAP], hdr_len: 0, heap_headers: Vec::new(),
                valid_name_mask: 0, valid_val_mask: 0, non_forbidden_mask: 0, valid_pchar_mask: 0, never_indexed_mask: 0, never_indexed_extra: Vec::new(),
                inline_prov_packed: 0, static_indices: [0; STATIC_FAST_CAP], priority_val: SPAN_NONE, static_only: false,
            }
        }
        /// Clears decoded headers while preserving any allocated capacity for reuse.
        #[inline(always)] pub fn clear(&mut self) {
            (self.buf_len, self.hdr_len, self.inline_prov_packed, self.never_indexed_mask, self.priority_val, self.static_only) = (0, 0, 0, 0, SPAN_NONE, false);
            if !self.heap_buf.is_empty() { self.heap_buf.clear(); }
            if !self.heap_headers.is_empty() {
                self.heap_headers.clear();
                (self.valid_name_mask, self.valid_val_mask, self.non_forbidden_mask, self.valid_pchar_mask) = (0, 0, 0, 0);
            }
            if !self.never_indexed_extra.is_empty() { self.never_indexed_extra.clear(); }
        }
        #[cold] #[inline(never)] fn spill_buf(&mut self, extra: usize) { self.heap_buf.reserve(self.buf_len + extra); self.heap_buf.extend_from_slice(&self.inline_buf[..self.buf_len]); }
        #[cold] #[inline(never)] fn spill_headers(&mut self) {
            self.heap_headers.reserve(INLINE_HDR_CAP * 2);
            self.heap_headers.extend_from_slice(&self.inline_headers[..self.hdr_len]);
            let p = self.inline_prov_packed;
            (self.valid_name_mask, self.valid_val_mask, self.non_forbidden_mask, self.valid_pchar_mask) = (p & 0xFFFF, (p >> 16) & 0xFFFF, (p >> 32) & 0xFFFF, p >> 48);
        }
        #[cold] #[inline(never)] fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
            if self.heap_buf.is_empty() { self.spill_buf(bytes.len()); }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(bytes);
            Span { off: start as u32, len: bytes.len() as u32 }
        }
        #[inline(always)] fn append_bytes(&mut self, bytes: &[u8]) -> Span {
            let len = bytes.len();
            if self.heap_buf.is_empty() && self.buf_len + len <= INLINE_BUF_CAP {
                let start = self.buf_len;
                self.inline_buf[start..start + len].copy_from_slice(bytes);
                self.buf_len = start + len;
                return Span { off: start as u32, len: len as u32 };
            }
            self.append_bytes_heap(bytes)
        }
        #[inline(always)] fn append_bytes_padded(&mut self, src: &[u8], src_off: usize, len: usize) -> Span {
            if self.heap_buf.is_empty() && self.buf_len + len <= INLINE_BUF_CAP {
                let start = self.buf_len;
                copy_padded_inline(&mut self.inline_buf, start, src, src_off, len);
                self.buf_len = start + len;
                return Span { off: start as u32, len: len as u32 };
            }
            self.append_bytes_heap(&src[src_off..src_off + len])
        }
        #[cold] #[inline(never)] fn push_hdr_slow(&mut self, hdr: SpanHeader, flags: u8) {
            if self.heap_headers.is_empty() { self.spill_headers(); }
            let idx = self.heap_headers.len();
            self.heap_headers.push(hdr);
            let f = flags as u64;
            if idx < 64 {
                self.valid_name_mask |= (f & 1) << idx; self.valid_val_mask |= ((f >> 1) & 1) << idx;
                self.non_forbidden_mask |= ((f >> 2) & 1) << idx; self.valid_pchar_mask |= ((f >> 3) & 1) << idx;
                self.never_indexed_mask |= ((f >> 4) & 1) << idx;
            } else if (flags & 0x10) != 0 {
                let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
                if self.never_indexed_extra.len() <= word { self.never_indexed_extra.resize(word + 1, 0); }
                self.never_indexed_extra[word] |= 1u64 << bit;
            }
        }
        #[inline(always)] fn push_hdr(&mut self, hdr: SpanHeader, flags: u8) {
            let i = self.hdr_len;
            if self.heap_headers.is_empty() && i < INLINE_HDR_CAP {
                (self.inline_headers[i], self.hdr_len) = (hdr, i + 1);
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                self.never_indexed_mask |= (((flags >> 4) & 1) as u64) << i;
                return;
            }
            self.push_hdr_slow(hdr, flags);
        }
        #[inline(always)] fn push_pair_padded(&mut self, src: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let off = self.append_bytes_padded(src, src_off, len).off;
            self.push_hdr(SpanHeader { name: Span { off, len: name_len as u32 }, value: Span { off: off + name_len as u32, len: (len - name_len) as u32 } }, flags);
        }
        #[cold] #[inline(never)] fn materialize_static(&mut self) {
            if !self.static_only { return; }
            self.static_only = false;
            let n = self.hdr_len;
            self.hdr_len = 0;
            for i in 0..n {
                let idx = self.static_indices[i] as usize;
                let (off, nlen, total) = STATIC_PACKED.1[idx];
                self.push_pair_padded(&STATIC_PACKED.0, off as usize, total as usize, nlen as usize, STATIC_PROV_FLAGS[idx]);
            }
        }
        /// Returns `(name, value)` byte slices for header index `idx`.
        #[inline] pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(idx)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`, RFC 7541 §6.2.3).
        #[inline] pub fn is_never_indexed(&self, idx: usize) -> bool {
            if self.static_only || idx >= self.len() { false }
            else if idx < 64 { (self.never_indexed_mask & (1u64 << idx)) != 0 }
            else { self.never_indexed_extra.get((idx - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((idx - 64) & 63))) != 0) }
        }
        /// Appends a `(name, value)` pair directly into the scratch buffer (useful for tests/bridges).
        #[inline(always)] pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> { self.push_raw_prefixed(name, &[], value).map(|_| ()) }
        #[inline(always)] pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
            if !self.heap_headers.is_empty() { return ValidationProvenance { valid_name: self.valid_name_mask, valid_value: self.valid_val_mask, non_forbidden: self.non_forbidden_mask, valid_pchar: self.valid_pchar_mask }; }
            let p = if !self.static_only {
                self.inline_prov_packed
            } else {
                let mut acc = 0u64;
                for (i, &idx) in self.static_indices[..self.hdr_len].iter().enumerate() { acc |= PROV_PACK[(STATIC_PROV_FLAGS[(idx & 63) as usize] & 0x0F) as usize] << i; }
                acc
            };
            ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
        }
        #[inline(always)] pub(crate) const fn priority_value(&self) -> Option<Span> { if self.priority_val.off == u32::MAX { None } else { Some(self.priority_val) } }
        #[inline] pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
            if self.static_only { self.materialize_static(); }
            ensure!(self.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
            let ns = self.append_bytes(name);
            let vs = if val_prefix.is_empty() { self.append_bytes(value) } else { let p = self.append_bytes(val_prefix); let v = self.append_bytes(value); Span { off: p.off, len: p.len + v.len } };
            let hdr = SpanHeader { name: ns, value: vs };
            self.push_hdr(hdr, 0);
            Ok(hdr)
        }
        #[inline] pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
            if self.static_only { self.materialize_static(); }
            ensure!(self.buffer().len().saturating_add(name.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
            let ns = self.append_bytes(name);
            if self.heap_buf.is_empty() { self.inline_buf[ns.as_range()].make_ascii_lowercase(); } else { self.heap_buf[ns.as_range()].make_ascii_lowercase(); }
            let hdr = SpanHeader { name: ns, value: self.append_bytes(value) };
            self.push_hdr(hdr, 0);
            Ok(hdr)
        }
        #[cold] #[inline(never)] fn decode_str_slow(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H2Error> {
            let &first = buf.first().ok_or(H2Error::CompressionError)?;
            let (is_huff, low) = ((first & 0x80) != 0, first & 0x7F);
            let (len, int_len) = if low < 0x7F { (low as usize, 1) } else { decode_int(buf, 7)? };
            let end = int_len.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?;
            ensure!(buf.len() >= end, H2Error::CompressionError);
            let raw = &buf[int_len..end];
            if !is_huff { ensure!(raw.len() <= max_add, H2Error::HeaderListTooLarge); return Ok((self.append_bytes(raw), end, 0)); }
            let max_possible = raw.len().saturating_mul(8) / 5;
            if self.heap_buf.is_empty() {
                let start = self.buf_len;
                if start.saturating_add(max_possible.min(max_add)) <= INLINE_BUF_CAP {
                    let cap = max_add.min(INLINE_BUF_CAP - start);
                    let (n, flags) = huffman_decode_into_slice_checked(raw, &mut self.inline_buf[start..start + cap]).map_err(|e| match e { HuffmanError::InvalidCode => H2Error::InvalidHuffman, HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge })?;
                    self.buf_len = start + n;
                    return Ok((Span { off: start as u32, len: n as u32 }, end, flags));
                }
                self.spill_buf(max_possible.min(max_add));
            }
            let start = self.heap_buf.len();
            shared_huff_decode(raw, &mut self.heap_buf, start.saturating_add(max_add)).map_err(|e| match e { HuffmanError::InvalidCode => H2Error::InvalidHuffman, HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge })?;
            Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, end, 0))
        }
        #[inline(always)] fn decode_str(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H2Error> {
            if let Some(&first) = buf.first() {
                let low = (first & 0x7F) as usize;
                if low < 0x7F && buf.len() > low {
                    let raw = &buf[1..1 + low];
                    if (first & 0x80) == 0 {
                        ensure!(low <= max_add, H2Error::HeaderListTooLarge);
                        return Ok((self.append_bytes(raw), 1 + low, 0));
                    }
                    if self.heap_buf.is_empty() {
                        let start = self.buf_len;
                        let cap = max_add.min(INLINE_BUF_CAP - start);
                        if cap >= low {
                            let res = huff_decode_fast(raw, &mut self.inline_buf[start..start + cap + 16]);
                            if res != u64::MAX {
                                let (n, flags) = ((res >> 8) as usize, res as u8);
                                if n <= cap {
                                    self.buf_len = start + n;
                                    return Ok((Span { off: start as u32, len: n as u32 }, 1 + low, flags));
                                }
                            }
                        }
                    }
                }
            }
            self.decode_str_slow(buf, max_add)
        }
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
        #[inline] pub const fn new(protocol_max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: None, has_dyn_priority: false } }
        /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory dynamic table size update when reduced.
        #[inline] pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
            self.protocol_max_table_size = max_size;
            if max_size < self.dynamic.max_size() {
                self.dynamic.set_max_size(max_size);
                self.required_table_size_update = Some(self.required_table_size_update.map_or(max_size, |m| m.min(max_size)));
            } else if let Some(req) = self.required_table_size_update { self.required_table_size_update = Some(req.min(max_size)); }
        }
        /// Raises the initial table size ceiling before initial `SETTINGS ACK` without requiring a size update.
        #[inline] pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
            if max_size > self.protocol_max_table_size { self.protocol_max_table_size = max_size; }
            if max_size > self.dynamic.max_size() { self.dynamic.set_max_size(max_size); }
        }
        #[inline(always)] fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            if index <= STATIC_TABLE.len() {
                let (off, nlen, total) = STATIC_PACKED.1[index];
                *list_size = list_size.saturating_add(total as usize + HPACK_ENTRY_OVERHEAD);
                ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
                scratch.push_pair_padded(&STATIC_PACKED.0, off as usize, total as usize, nlen as usize, STATIC_PROV_FLAGS[index]);
                return Ok(());
            }
            let (padded, off, total, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
            *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
            ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
            scratch.push_pair_padded(padded, off, total, nlen, meta & 0x0F);
            if (meta & DYN_META_IS_PRIORITY) != 0 && scratch.priority_val.off == u32::MAX {
                if let Some(h) = scratch.headers().last() { scratch.priority_val = h.value; }
            }
            Ok(())
        }
        /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
        #[inline(always)] pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
            let max_list = max_header_list_size.min(u32::MAX as usize);
            if self.required_table_size_update.is_none()
                & self.dynamic.is_empty()
                & (block.len() <= STATIC_FAST_CAP)
                & (max_list >= STATIC_FAST_CAP * 60)
                & scratch.heap_buf.is_empty()
                & scratch.heap_headers.is_empty()
                & scratch.never_indexed_extra.is_empty()
            {
                let mut ok = true;
                for ((dst_h, dst_i), &b) in scratch.inline_headers.iter_mut().zip(&mut scratch.static_indices).zip(block) {
                    let idx0 = b.wrapping_sub(0x81);
                    ok &= idx0 < 61;
                    *dst_h = STATIC_SPAN_HEADERS[(idx0 & 63) as usize];
                    *dst_i = idx0.wrapping_add(1);
                }
                if ok {
                    (scratch.buf_len, scratch.hdr_len, scratch.inline_prov_packed, scratch.never_indexed_mask, scratch.static_only, scratch.priority_val) = (0, block.len(), 0, 0, true, SPAN_NONE);
                    return Ok(());
                }
            }
            scratch.clear();
            self.decode_loop(block, max_list, scratch)
        }
        #[cold] #[inline(never)] fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
            let (mut pos, mut size_updates) = (0usize, 0u8);
            while pos < block.len() && (block[pos] & 0xE0) == 0x20 {
                size_updates += 1;
                ensure!(size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
                let (new_max, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
                self.dynamic.set_max_size(new_max);
                if self.required_table_size_update.is_some_and(|req| new_max <= req) { self.required_table_size_update = None; }
            }
            ensure!(self.required_table_size_update.is_none(), H2Error::InvalidDynamicTableSizeUpdate);
            Ok(pos)
        }
        #[inline(never)] fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (mut pos, mut list_size) = (0usize, 0usize);
            if self.required_table_size_update.is_some() || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) { pos = self.decode_leading_size_updates(block)?; }
            while pos < block.len() {
                let b = block[pos];
                if b > 0x80 && b < 0xFF {
                    if !self.has_dyn_priority && scratch.heap_buf.is_empty() && scratch.heap_headers.is_empty() {
                        let dyn_padded = self.dynamic.arena.padded_buffer();
                        let (start_bpos, start_hpos) = (scratch.buf_len, scratch.hdr_len);
                        let (mut bpos, mut hpos, mut prov) = (start_bpos, start_hpos, scratch.inline_prov_packed);
                        let fast_budget = list_size.saturating_add(INLINE_BUF_CAP - start_bpos + (INLINE_HDR_CAP - start_hpos) * HPACK_ENTRY_OVERHEAD) <= max_list;
                        while pos < block.len() && hpos < INLINE_HDR_CAP {
                            let bx = block[pos];
                            if bx <= 0x80 || bx == 0xFF { break; }
                            let idx = (bx & 0x7F) as usize;
                            let (total, nlen, flags) = if idx <= STATIC_TABLE.len() {
                                let (off, nl, tot) = STATIC_PACKED.1[idx];
                                let total = tot as usize;
                                if total > INLINE_BUF_CAP - bpos { break; }
                                if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                                copy_32(&mut scratch.inline_buf, bpos, &STATIC_PACKED.0, off as usize);
                                (total, nl as usize, STATIC_PROV_FLAGS[idx])
                            } else {
                                let e = self.dynamic.arena.get_newest_meta(idx - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                                let total = (e.name_len + e.val_len) as usize;
                                if total > INLINE_BUF_CAP - bpos { break; }
                                if !fast_budget { list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(list_size <= max_list, H2Error::HeaderListTooLarge); }
                                copy_padded_inline(&mut scratch.inline_buf, bpos, dyn_padded, e.off as usize, total);
                                (total, e.name_len as usize, e.meta & 0x0F)
                            };
                            scratch.inline_headers[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                            prov |= PROV_PACK[(flags & 0x0F) as usize] << hpos;
                            bpos += total; hpos += 1; pos += 1;
                        }
                        if fast_budget { list_size += (bpos - start_bpos) + (hpos - start_hpos) * HPACK_ENTRY_OVERHEAD; }
                        (scratch.buf_len, scratch.hdr_len, scratch.inline_prov_packed) = (bpos, hpos, prov);
                        if pos < block.len() && block[pos] > 0x80 && block[pos] < 0xFF {
                            let idx = (block[pos] & 0x7F) as usize;
                            pos += 1;
                            self.decode_indexed_nonzero(idx, &mut list_size, max_list, scratch)?;
                        }
                        continue;
                    }
                    pos += 1;
                    self.decode_indexed_nonzero((b & 0x7F) as usize, &mut list_size, max_list, scratch)?;
                    continue;
                }
                if (b & 0x80) != 0 {
                    ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                    let (index, n) = decode_int(&block[pos..], 7)?;
                    pos += n;
                    self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                    continue;
                }
                if (b & 0xE0) == 0x20 { return Err(H2Error::InvalidDynamicTableSizeUpdate); }
                let (prefix_bits, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
                let low = b & mask;
                let index = if low < mask { pos += 1; low as usize }
                else if let Some(&b1) = block.get(pos + 1) {
                    if b1 < 0x80 { pos += 2; (mask as usize) + (b1 as usize) } else { let (idx, n) = decode_int(&block[pos..], prefix_bits)?; pos += n; idx }
                } else { return Err(H2Error::CompressionError); };
                let rem_budget = max_list.saturating_sub(list_size);
                ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
                let max_kv_bytes = rem_budget - HPACK_ENTRY_OVERHEAD;
                let (name_span, name_prov, is_prio) = if index != 0 && index <= STATIC_TABLE.len() {
                    let (off, nlen, _) = STATIC_PACKED.1[index];
                    let nl = nlen as usize;
                    ensure!(nl <= max_kv_bytes, H2Error::HeaderListTooLarge);
                    let span = if scratch.heap_buf.is_empty() && nl <= INLINE_BUF_CAP - scratch.buf_len {
                        let start = scratch.buf_len;
                        copy_32(&mut scratch.inline_buf, start, &STATIC_PACKED.0, off as usize);
                        scratch.buf_len = start + nl;
                        Span { off: start as u32, len: nlen as u32 }
                    } else { scratch.append_bytes_heap(&STATIC_PACKED.0[off as usize..off as usize + nl]) };
                    (span, STATIC_PROV_FLAGS[index] & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), false)
                } else if index == 0 {
                    let (span, n, nf) = scratch.decode_str(&block[pos..], max_kv_bytes)?;
                    pos += n;
                    let nb = span.as_slice(scratch.buffer());
                    let is_p = span.len == 8 && eq_bytes(nb, b"priority");
                    let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0;
                    let non_forb = clean_n && nb != b"te" && !is_forbidden_header_name(nb);
                    (span, u8::from(clean_n) | (u8::from(non_forb) << 2), is_p)
                } else {
                    let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?;
                    ensure!(nlen <= max_kv_bytes, H2Error::HeaderListTooLarge);
                    (scratch.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta & DYN_META_IS_PRIORITY) != 0)
                };
                let (val_span, n, vf) = scratch.decode_str(&block[pos..], max_kv_bytes - name_span.len as usize)?;
                pos += n;
                list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
                let hdr_flags = name_prov | ((vf & (HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR)) << 1) | ((mode & 1) << 4);
                scratch.push_hdr(SpanHeader { name: name_span, value: val_span }, hdr_flags);
                if is_prio && scratch.priority_val.off == u32::MAX { scratch.priority_val = val_span; }
                if mode == 2 {
                    let buf = scratch.buffer();
                    let (nb, vb) = (name_span.as_slice(buf), val_span.as_slice(buf));
                    let nc = (name_prov & PROV_VALID_NAME) != 0 || is_clean_name_plain(nb);
                    let nf = (name_prov & PROV_NON_FORBIDDEN) != 0 || (nc && nb != b"te" && !is_forbidden_header_name(nb));
                    let vc = (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_clean_val_plain(vb);
                    let meta = u8::from(nc) | (u8::from(vc) << 1) | (u8::from(nf) << 2) | ((vf & HUFF_FLAG_CLEAN_PCHAR) << 1) | (u8::from(is_prio) << 7);
                    if is_prio { self.has_dyn_priority = true; }
                    self.dynamic.insert_with_meta(nb, vb, meta);
                }
            }
            Ok(())
        }
    }
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
    }
    compact_items! {
        /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
        #[inline] pub const fn new(max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(max_table_size), exact_slots: TwoWayIndex::new(EXACT_SETS), name_slots: TwoWayIndex::new(NAME_SETS), use_huffman: true, announced_size: max_table_size, pending_min_size: None, pending_final_size: None } }
        /// Enables or disables automatic Huffman encoding of string literals.
        #[inline] pub fn set_use_huffman(&mut self, use_huffman: bool) { self.use_huffman = use_huffman; }
        /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
        pub fn set_max_table_size(&mut self, new_max: usize) {
            if new_max == self.dynamic.max_size() && new_max >= self.announced_size && self.pending_min_size.is_none() { return; }
            self.queue_size_update(new_max);
        }
        #[inline] pub(crate) fn queue_size_update(&mut self, new_max: usize) {
            self.dynamic.set_max_size(new_max);
            (self.pending_min_size, self.pending_final_size) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max));
        }
        #[inline(always)] pub(crate) fn has_pending_size_updates(&self) -> bool { self.pending_min_size.is_some() }
        #[inline(always)] fn find_dyn_exact_static(&self, h_exact: usize, static_idx: u8, value: &[u8]) -> Option<usize> {
            let buf = self.dynamic.arena.buffer();
            for tag in self.exact_slots.get(h_exact) {
                if tag == 0 { break; }
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                    if e.meta == static_idx && e.val_len as usize == value.len() && eq_bytes(&buf[e.off as usize + e.name_len as usize..e.off as usize + e.name_len as usize + value.len()], value) { return Some(idx); }
                }
            }
            None
        }
        #[inline(always)] fn find_dyn_exact_custom(&self, h_exact: usize, name: &[u8], value: &[u8]) -> Option<usize> {
            let buf = self.dynamic.arena.buffer();
            for tag in self.exact_slots.get(h_exact) {
                if tag == 0 { break; }
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                    if e.meta == 0 && e.name_len as usize == name.len() && e.val_len as usize == value.len() {
                        let (start, vs) = (e.off as usize, e.off as usize + name.len());
                        if eq_bytes(&buf[vs..vs + value.len()], value) && eq_bytes(&buf[start..vs], name) { return Some(idx); }
                    }
                }
            }
            None
        }
        #[inline(always)] fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
            let buf = self.dynamic.arena.buffer();
            for tag in self.name_slots.get(h_name) {
                if tag == 0 { break; }
                if let Some((idx, e)) = self.dynamic.get_meta_by_tag(tag) {
                    if e.meta == 0 && e.name_len as usize == name.len() && eq_bytes(&buf[e.off as usize..e.off as usize + name.len()], name) { return Some(idx); }
                }
            }
            None
        }
        #[inline] fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
            if self.dynamic.max_size() == 0 { return; }
            let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else { return };
            let tag = abs + 1;
            self.exact_slots.insert(h_exact, tag);
            if static_idx == 0 { self.name_slots.insert(h_name, tag); }
        }
        #[inline(never)] fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(usize, usize)>, out: &mut Vec<u8>) {
            let sensitive = static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0;
            let volatile = static_idx != 0 && ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0;
            let max_sz = self.dynamic.max_size();
            let anti_thrash_cap = if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            let can_index = !sensitive && !volatile && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= anti_thrash_cap;
            if sensitive { encode_int(name_idx, 4, 0x10, out); } else if !can_index { encode_int(name_idx, 4, 0x00, out); } else { encode_int(name_idx, 6, 0x40, out); }
            if name_idx == 0 { encode_string(name, self.use_huffman, out); }
            encode_string(value, self.use_huffman, out);
            if can_index {
                let (hn, he) = hashes.unwrap_or_else(|| if static_idx != 0 { (0, hash_static_exact(static_idx, value)) } else { (fast_hash_slice(name) as usize, fast_hash_pair(name, value) as usize) });
                self.insert_dyn(hn, he, static_idx, name, value);
            }
        }
        #[inline] fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
            if let Some(min_sz) = self.pending_min_size.take() {
                encode_int(min_sz, 5, 0x20, out);
                self.announced_size = min_sz;
                if let Some(final_sz) = self.pending_final_size.take() {
                    if final_sz != min_sz {
                        encode_int(final_sz, 5, 0x20, out);
                        self.announced_size = final_sz;
                    }
                }
            }
        }
        #[inline] fn encode_literal_no_index(&self, name: &[u8], value: &[u8], prefix_mask: u8, out: &mut Vec<u8>) {
            if let Some((idx, _)) = find_static(name, value) { encode_int(idx, 4, prefix_mask, out); }
            else if !self.dynamic.is_empty() {
                if let Some(nidx) = self.find_dyn_name(fast_hash_slice(name) as usize, name) { encode_int(nidx, 4, prefix_mask, out); }
                else { out.push(prefix_mask); encode_string(name, self.use_huffman, out); }
            } else { out.push(prefix_mask); encode_string(name, self.use_huffman, out); }
            encode_string(value, self.use_huffman, out);
        }
        #[inline(always)] fn encode_indexed_header(&mut self, name: &[u8], value: &[u8], dyn_active: bool, out: &mut Vec<u8>) {
            match find_static(name, value) {
                Some((idx, true)) => out.push(0x80 | (idx as u8)),
                Some((idx, false)) => {
                    if dyn_active {
                        let he = hash_static_exact(idx as u8, value);
                        if let Some(didx) = self.find_dyn_exact_static(he, idx as u8, value) { if didx < 127 { out.push(0x80 | (didx as u8)); } else { encode_int(didx, 7, 0x80, out); } return; }
                        self.encode_literal_field(idx, idx as u8, name, value, Some((0, he)), out);
                    } else { self.encode_literal_field(idx, idx as u8, name, value, None, out); }
                }
                None => {
                    if dyn_active {
                        let he = fast_hash_pair(name, value) as usize;
                        if let Some(didx) = self.find_dyn_exact_custom(he, name, value) { if didx < 127 { out.push(0x80 | (didx as u8)); } else { encode_int(didx, 7, 0x80, out); } return; }
                        let hn = fast_hash_slice(name) as usize;
                        self.encode_literal_field(self.find_dyn_name(hn, name).unwrap_or(0), 0, name, value, Some((hn, he)), out);
                    } else { self.encode_literal_field(0, 0, name, value, None, out); }
                }
            }
        }
        #[inline(never)] fn encode_no_dyn<const HUFF: bool>(headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            for &(name, value) in headers {
                match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => {
                        let p = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10u8 } else { 0x00 };
                        if idx < 15 { out.push(p | (idx as u8)); } else { out.extend_from_slice(&[p | 0x0F, (idx - 15) as u8]); }
                        encode_string(value, HUFF, out);
                    }
                    None => { out.push(0x00); encode_string(name, HUFF, out); encode_string(value, HUFF, out); }
                }
            }
        }
        /// Encodes a slice of `(name, value)` header pairs into `out`.
        pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            self.flush_pending_size_updates(out);
            out.reserve(headers.len() * 2);
            if self.dynamic.max_size() == 0 { if self.use_huffman { Self::encode_no_dyn::<true>(headers, out); } else { Self::encode_no_dyn::<false>(headers, out); } return; }
            let mut dyn_active = !self.dynamic.is_empty();
            for &(n, v) in headers {
                self.encode_indexed_header(n, v, dyn_active, out);
                if !dyn_active { dyn_active = !self.dynamic.is_empty(); }
            }
        }
        /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
        #[inline] pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) { self.encode_headers_with_modes(&[(name, value, mode)], out); }
        /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
        pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
            self.flush_pending_size_updates(out);
            out.reserve(headers.len());
            let mut dyn_active = !self.dynamic.is_empty();
            for &(name, value, mode) in headers {
                match mode {
                    IndexingMode::Indexed => { self.encode_indexed_header(name, value, dyn_active, out); dyn_active = !self.dynamic.is_empty(); }
                    IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, 0x00, out),
                    IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
                }
            }
        }
        /// Encodes a single sensitive header with the Never-Indexed representation (RFC 7541 §6.2.3).
        pub fn encode_never_indexed(&self, name: &[u8], value: &[u8], out: &mut Vec<u8>) { self.encode_literal_no_index(name, value, 0x10, out); }
    }
}
