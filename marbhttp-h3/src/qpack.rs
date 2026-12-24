//! RFC 9204 QPACK header compression codec (99-entry static table, shared flat-arena dynamic table,
//! O(1) hash indexing, O(1) RIC-bucketed blocked-stream wakeup, encoder/decoder stream instructions,
//! KRC gating, bounded tracking, and zero-copy [`QpackScratch`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::binary_http::{
    copy_short_padded, decode_string_prefixed as shared_decode_string, encode_string_prefixed_vec as encode_string_prefixed, fast_hash_pair, fast_hash_slice as shared_hash_slice, is_forbidden_header_name, DynamicArena,
    IntMap, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME,
    PROV_VALID_PCHAR, PROV_VALID_VALUE,
};
use marbhttp_header_secure::huffman as shared_huff;
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{Header as SpanHeader, Span};

use crate::error::H3Error;

pub_consts! {
    "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
}

compact_items! {
    const SAFE_STATIC_NAME_BIT: u32 = 1u32 << 31; const SAFE_VAL_BIT: u32 = 1u32 << 30; const SAFE_NON_FORBIDDEN_BIT: u32 = 1u32 << 29; const SAFE_PCHAR_BIT: u32 = 1u32 << 28;
    const SAFE_META_MASK: u32 = SAFE_STATIC_NAME_BIT | SAFE_VAL_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_PCHAR_BIT; const REF_COUNT_MASK: u32 = (1u32 << 28) - 1;
    const CC_NOT_NAME: u32 = 1 << 12; const CC_OWS: u32 = 1 << 13; const CC_NOT_PCHAR: u32 = 1 << 14; const CC_NOT_VCHAR: u32 = 1 << 15; const CC_SLOW_ALL: u32 = CC_NOT_NAME | CC_NOT_PCHAR | CC_NOT_VCHAR;
    const HF_VAL: u8 = 1; const HF_NAME: u8 = 2; const HF_PCHAR: u8 = 4;
    const HUFF_CODES: [u32; 257] = [
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef,
        0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb,
        0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29,
        0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6,
        0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6,
        0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
        0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8,
        0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea,
        0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee, 0x3fffffff,
    ];
    const HUFF_LENS: [u8; 257] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6,
        6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15,
        11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21,
        21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21,
        21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
    ];
    const STRICT_LOWER_NAME: [bool; 256] = {
        let (mut t, mut i) = ([false; 256], 0usize);
        while i < 256 { let b = i as u8; t[i] = b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'`' | b'|' | b'~'); i += 1; }
        t
    };
    const fn byte_cc(b: u8) -> u32 {
        (if !STRICT_LOWER_NAME[b as usize] { CC_NOT_NAME } else { 0 }) | (if b == b' ' || b == b'\t' { CC_OWS } else { 0 })
            | (if !matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?') { CC_NOT_PCHAR } else { 0 })
            | (if b < 0x20 || b == 0x7f || b >= 0x80 { CC_NOT_VCHAR } else { 0 })
    }
    struct HuffTables { fast: [u32; 4096], first_code: [u32; 31], end_code: [u32; 31], base_off: [u16; 31], slow_syms: [u16; 257] }
    const HUFF: HuffTables = {
        let (mut fast, mut first_code, mut end_code, mut base_off, mut slow_syms, mut s1) = ([0u32; 4096], [0u32; 31], [0u32; 31], [0u16; 31], [0u16; 257], 0usize);
        while s1 < 256 {
            let l1 = HUFF_LENS[s1] as usize;
            if l1 <= 12 {
                let (cc1, base1, span1, mut k) = (byte_cc(s1 as u8), (HUFF_CODES[s1] as usize) << (12 - l1), 1usize << (12 - l1), 0usize);
                let single = (l1 as u32) | cc1 | ((s1 as u32) << 16);
                while k < span1 { fast[base1 + k] = single; k += 1; }
                if l1 <= 7 {
                    let mut s2 = 0usize;
                    while s2 < 256 {
                        let l2 = HUFF_LENS[s2] as usize;
                        if l1 + l2 <= 12 {
                            let (rem, mut j) = (12 - l1 - l2, 0usize);
                            let (base2, pair) = (base1 | ((HUFF_CODES[s2] as usize) << rem), ((l1 + l2) as u32) | (1u32 << 8) | (((l1 - 4) as u32) << 9) | cc1 | byte_cc(s2 as u8) | ((s1 as u32) << 16) | ((s2 as u32) << 24));
                            while j < (1usize << rem) { fast[base2 + j] = pair; j += 1; }
                        }
                        s2 += 1;
                    }
                }
            }
            s1 += 1;
        }
        let (mut off, mut len) = (0usize, 13usize);
        while len <= 30 {
            let (mut min_c, mut max_c, mut found, mut s) = (u32::MAX, 0u32, false, 0usize);
            while s < 257 { if HUFF_LENS[s] as usize == len { let c = HUFF_CODES[s]; min_c = if c < min_c { c } else { min_c }; max_c = if c > max_c { c } else { max_c }; found = true; } s += 1; }
            if found {
                (first_code[len], end_code[len], base_off[len]) = (min_c, max_c + 1, off as u16);
                let mut s = 0usize;
                while s < 257 { if HUFF_LENS[s] as usize == len { slow_syms[off + (HUFF_CODES[s] - min_c) as usize] = s as u16; } s += 1; }
                off += (max_c - min_c + 1) as usize;
            }
            len += 1;
        }
        HuffTables { fast, first_code, end_code, base_off, slow_syms }
    };
    #[cold] #[inline(never)] fn huff_decode_slow_sym(bits: u64, avail: u32) -> Result<(u8, u32, u32), H3Error> {
        let top32 = (bits >> 32) as u32;
        for len in 13..=30usize {
            let end = HUFF.end_code[len];
            if end != 0 && (top32 >> (32 - len)) < end {
                bail_if!((len as u32) > avail, H3Error::InvalidHuffman);
                let sym = HUFF.slow_syms[(HUFF.base_off[len] as usize) + ((top32 >> (32 - len)) - HUFF.first_code[len]) as usize];
                bail_if!(sym == 256, H3Error::InvalidHuffman);
                let b = sym as u8; return Ok((b, len as u32, CC_SLOW_ALL | if b == b'\t' { CC_OWS } else { 0 }));
            }
        }
        Err(H3Error::InvalidHuffman)
    }
    #[inline(always)] fn huff_load_tail(input: &[u8]) -> (u64, u32) { let (mut b, mut a) = (0u64, 0u32); for &x in input { b |= (x as u64) << (56 - a); a += 8; } (b, a) }
    #[inline(never)] fn huff_decode_fast(input: &[u8], dst: &mut [u8]) -> Result<(usize, u8), H3Error> {
        let (fast, mut pos, mut cc_acc, in_len, mut rp, mut bit_off) = (&HUFF.fast, 0usize, 0u32, input.len(), 0usize, 0u32);
        while rp + 8 <= in_len {
            let Some(w) = dst.get_mut(pos..pos + 8) else { break };
            let mut bits = u64::from_be_bytes(*input[rp..].first_chunk::<8>().unwrap()) << bit_off;
            let e1 = fast[(bits >> 52) as usize];
            if e1 == 0 {
                let (sym, s, cc) = huff_decode_slow_sym(bits, 64 - bit_off)?;
                w[0] = sym; pos += 1; cc_acc |= cc; bit_off += s; rp += (bit_off >> 3) as usize; bit_off &= 7; continue;
            }
            let c1 = 1 + ((e1 >> 8) & 1) as usize; w[0..2].copy_from_slice(&((e1 >> 16) as u16).to_le_bytes()); cc_acc |= e1; bits <<= e1 & 63;
            let e2 = fast[(bits >> 52) as usize];
            if e2 == 0 { pos += c1; bit_off += (e1 as u8) as u32; rp += (bit_off >> 3) as usize; bit_off &= 7; continue; }
            let c2 = 1 + ((e2 >> 8) & 1) as usize; w[c1..c1 + 2].copy_from_slice(&((e2 >> 16) as u16).to_le_bytes()); cc_acc |= e2; bits <<= e2 & 63;
            let p2 = c1 + c2;
            let e3 = fast[(bits >> 52) as usize];
            if e3 == 0 { pos += p2; bit_off += (e1 as u8) as u32 + (e2 as u8) as u32; rp += (bit_off >> 3) as usize; bit_off &= 7; continue; }
            let c3 = 1 + ((e3 >> 8) & 1) as usize; w[p2..p2 + 2].copy_from_slice(&((e3 >> 16) as u16).to_le_bytes()); cc_acc |= e3; bits <<= e3 & 63;
            let p3 = p2 + c3;
            let e4 = fast[(bits >> 52) as usize];
            if e4 == 0 { pos += p3; bit_off += (e1 as u8) as u32 + (e2 as u8) as u32 + (e3 as u8) as u32; rp += (bit_off >> 3) as usize; bit_off &= 7; continue; }
            let c4 = 1 + ((e4 >> 8) & 1) as usize; w[p3..p3 + 2].copy_from_slice(&((e4 >> 16) as u16).to_le_bytes()); cc_acc |= e4; pos += p3 + c4;
            bit_off += (e1 as u8) as u32 + (e2 as u8) as u32 + (e3 as u8) as u32 + (e4 as u8) as u32; rp += (bit_off >> 3) as usize; bit_off &= 7;
        }
        let rem = in_len - rp;
        let (mut bits, mut avail) = if rem == 0 { (0u64, 0u32) } else if in_len >= 8 {
            let raw = u64::from_be_bytes(*input[in_len - 8..].first_chunk::<8>().unwrap());
            (raw << ((((8 - rem) as u32) << 3) + bit_off), ((rem as u32) << 3) - bit_off)
        } else { huff_load_tail(input) };
        while avail >= 12 {
            let e = fast[(bits >> 52) as usize];
            if e != 0 {
                let count = 1 + ((e >> 8) & 1) as usize;
                if let Some(w) = dst.get_mut(pos..pos + 2) { w.copy_from_slice(&((e >> 16) as u16).to_le_bytes()); }
                pos += count; cc_acc |= e; bits <<= e & 63; avail -= (e as u8) as u32;
            } else {
                let (sym, s, cc) = huff_decode_slow_sym(bits, avail)?;
                if let Some(slot) = dst.get_mut(pos) { *slot = sym; }
                pos += 1; cc_acc |= cc; bits <<= s; avail -= s;
            }
        }
        if avail >= 5 {
            let e = fast[(bits >> 52) as usize];
            let (lt, l0_code) = ((e as u8) as u32, (e >> 9) & 3);
            if lt != 0 && lt <= avail {
                let count = 1 + ((e >> 8) & 1) as usize;
                if let Some(w) = dst.get_mut(pos..pos + 2) { w.copy_from_slice(&((e >> 16) as u16).to_le_bytes()); }
                pos += count; cc_acc |= e; bits <<= e & 63; avail -= lt;
            } else if l0_code != 0 && l0_code + 4 <= avail {
                let s0 = (e >> 16) as u8;
                if let Some(slot) = dst.get_mut(pos) { *slot = s0; }
                pos += 1; cc_acc |= byte_cc(s0); let l0 = l0_code + 4; bits <<= l0; avail -= l0;
            }
        }
        bail_if!(avail > 7 || (avail > 0 && (bits | (u64::MAX >> avail)) != u64::MAX), H3Error::InvalidHuffman);
        let clean_val = (cc_acc & CC_NOT_VCHAR) == 0 && ((cc_acc & CC_OWS) == 0 || pos == 0 || (!matches!(dst[0], b' ' | b'\t') && !matches!(dst[pos - 1], b' ' | b'\t')));
        Ok((pos, u8::from(clean_val) | (u8::from(pos > 0 && (cc_acc & CC_NOT_NAME) == 0) << 1) | (u8::from((cc_acc & CC_NOT_PCHAR) == 0) << 2)))
    }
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

compact_items! {
    const STATIC_BLOB_LEN: usize = { let (mut t, mut i) = (0usize, 0usize); while i < QPACK_STATIC_TABLE.len() { t += QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len(); i += 1; } t };
    const MAX_STATIC_FAST_ENTRY_SIZE: usize = { let (mut m, mut i) = (0usize, 0usize); while i < 63 { let s = QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len() + QPACK_ENTRY_OVERHEAD; if s > m { m = s; } i += 1; } m };
    struct StaticData { blob: [u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], meta: [(u16, u8, u8); 99], spans: [SpanHeader; 99], regular_mask_lo: u64, exact_ht: [u8; 256], name_ht: [u8; 256] }
    #[inline(always)] const fn static_hash_slice(s: &[u8]) -> u64 {
        let n = s.len();
        if n == 0 { 0 } else { ((n as u64) | ((s[0] as u64) << 8) | ((s[n - 1] as u64) << 16) | ((s[n >> 1] as u64) << 24) | ((s[n >> 2] as u64) << 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15) }
    }
    #[inline(always)] const fn const_eq(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } let mut i = 0; while i < a.len() { if a[i] != b[i] { return false; } i += 1; } true }
    const STATIC: StaticData = {
        let z = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
        let (mut blob, mut meta, mut spans, mut regular_mask_lo, mut exact_ht, mut name_ht, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 99], [z; 99], 0u64, [0u8; 256], [0u8; 256], 0usize, 0usize);
        while i < QPACK_STATIC_TABLE.len() {
            let (n, v) = QPACK_STATIC_TABLE[i];
            assert!(!const_eq(n, b"connection") && !const_eq(n, b"upgrade") && !const_eq(n, b"keep-alive") && !const_eq(n, b"proxy-connection") && !const_eq(n, b"transfer-encoding") && !const_eq(n, b"te"));
            assert!(v.is_empty() || (!matches!(v[0], b' ' | b'\t') && !matches!(v[v.len() - 1], b' ' | b'\t')));
            let (start, mut j) = (off, 0);
            while j < n.len() { blob[off] = n[j]; off += 1; j += 1; }
            j = 0; while j < v.len() { blob[off] = v[j]; off += 1; j += 1; }
            let is_reg = n[0] != b':';
            if is_reg && i < 64 { regular_mask_lo |= 1u64 << i; }
            meta[i] = (start as u16, (n.len() as u8) | if is_reg { 0x80 } else { 0 }, v.len() as u8);
            spans[i] = SpanHeader { name: Span { off: start as u32, len: n.len() as u32 }, value: Span { off: (start + n.len()) as u32, len: v.len() as u32 } };
            let hn = static_hash_slice(n);
            let mut h_ex = ((hn ^ static_hash_slice(v).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
            while exact_ht[h_ex] != 0 { h_ex = (h_ex + 1) & 255; }
            exact_ht[h_ex] = (i + 1) as u8;
            let mut h_nm = (hn >> 56) as usize;
            while name_ht[h_nm] != 0 { if const_eq(QPACK_STATIC_TABLE[((name_ht[h_nm] & 0x7f) - 1) as usize].0, n) { name_ht[h_nm] |= 0x80; break; } h_nm = (h_nm + 1) & 255; }
            if name_ht[h_nm] == 0 { name_ht[h_nm] = (i + 1) as u8; }
            i += 1;
        }
        StaticData { blob, meta, spans, regular_mask_lo, exact_ht, name_ht }
    };
    /// O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`).
    #[inline(always)] pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> { (idx < QPACK_STATIC_TABLE.len() as u64).then(|| QPACK_STATIC_TABLE[idx as usize]) }
    /// Searches the QPACK static table for `(name, value)`, returning `(index, exact_value_match)`.
    #[inline] pub fn static_lookup(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if name.len() < 3 { return None; }
        if name[0] == b':' {
            return match name.len() {
                5 if name == b":path" => Some((1, value == b"/")),
                7 => match name[1] {
                    b'm' if name == b":method" => Some(match value { b"GET" => (17, true), b"POST" => (20, true), b"HEAD" => (18, true), b"PUT" => (21, true), b"DELETE" => (16, true), b"OPTIONS" => (19, true), b"CONNECT" => (15, true), _ => (15, false) }),
                    b's' if name == b":scheme" => Some(match value { b"https" => (23, true), b"http" => (22, true), _ => (22, false) }),
                    b's' if name == b":status" => Some(match value { b"200" => (25, true), b"304" => (26, true), b"404" => (27, true), b"503" => (28, true), b"103" => (24, true), b"100" => (63, true), b"204" => (64, true), b"206" => (65, true), b"302" => (66, true), b"400" => (67, true), b"403" => (68, true), b"421" => (69, true), b"425" => (70, true), b"500" => (71, true), _ => (24, false) }),
                    _ => None,
                },
                10 if name == b":authority" => Some((0, value.is_empty())),
                _ => None,
            };
        }
        let (hn, mut h_nm) = (static_hash_slice(name), (static_hash_slice(name) >> 56) as usize);
        let (first_idx, multi) = loop {
            let slot = STATIC.name_ht[h_nm]; if slot == 0 { return None; }
            let idx = ((slot & 0x7f) - 1) as usize;
            let (sn, sv) = QPACK_STATIC_TABLE[idx];
            if sn == name { if sv == value { return Some((idx, true)); } break (idx, (slot & 0x80) != 0); }
            h_nm = (h_nm + 1) & 255;
        };
        if !multi { return Some((first_idx, false)); }
        let mut h_ex = ((hn ^ static_hash_slice(value).wrapping_mul(0x517c_c1b7_2722_0a95)) >> 56) as usize;
        loop {
            let slot = STATIC.exact_ht[h_ex]; if slot == 0 { return Some((first_idx, false)); }
            let idx = (slot - 1) as usize;
            if QPACK_STATIC_TABLE[idx] == (name, value) { return Some((idx, true)); }
            h_ex = (h_ex + 1) & 255;
        }
    }
    #[inline(always)] fn is_valid_strict_val(val: &[u8]) -> bool {
        if let (Some(&f), Some(&l)) = (val.first(), val.last()) { if matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t') { return false; } }
        let (chunks, rem) = val.as_chunks::<8>();
        for &c in chunks { let w = u64::from_ne_bytes(c); if ((w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080) != 0 { return false; } }
        rem.iter().all(|&b| b.wrapping_sub(0x20) <= 0x5e)
    }
    #[inline(always)] fn is_valid_strict_pchar(val: &[u8]) -> bool { val.iter().all(|&b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?')) }
    #[inline(always)] fn is_valid_strict_name(name: &[u8]) -> bool { !name.is_empty() && name.iter().all(|&b| STRICT_LOWER_NAME[b as usize]) }
}

compact_items! {
    #[derive(Clone, Copy, Debug)] struct FastReqCache { method: Span, scheme: Span, authority: Span, path: Span, cl: Span, max_name_len: u16, regular_start: u8, has_cl: bool, valid: bool }
    /// Reusable, zero-per-header-allocation inline-first scratch buffer for QPACK-decoded field sections.
    ///
    /// Includes a zero-copy static-only fast path referencing `STATIC` directly and fused
    /// validation provenance masks so `validate_h3_request`/`validate_h3_response`/`validate_h3_trailers`
    /// avoid re-scanning already-validated decoded bytes.
    #[derive(Clone, Debug)] pub struct QpackScratch {
        hdr_len: usize, buf_len: usize, static_only: bool, valid_name_mask: u64, valid_val_mask: u64, non_forbidden_mask: u64, pchar_val_mask: u64, never_indexed_mask: u64,
        heap_hdrs: Vec<SpanHeader>, heap_buf: Vec<u8>, never_indexed_extra: Vec<u64>,
        inline_hdrs: [SpanHeader; FIELD_BLOCK_INLINE_HDRS], fast_req: FastReqCache, inline_buf: [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
    }
    impl_default!(QpackScratch => Self::new(););
    impl QpackScratch {
        /// Creates an empty [`QpackScratch`] backed purely by inline storage (zero heap allocations).
        #[inline] pub const fn new() -> Self {
            let z = Span { off: 0, len: 0 };
            Self {
                inline_buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: 0, heap_buf: Vec::new(), inline_hdrs: [SpanHeader { name: z, value: z }; FIELD_BLOCK_INLINE_HDRS],
                hdr_len: 0, heap_hdrs: Vec::new(), valid_name_mask: 0, valid_val_mask: 0, non_forbidden_mask: 0, pchar_val_mask: 0, never_indexed_mask: 0, never_indexed_extra: Vec::new(),
                static_only: false, fast_req: FastReqCache { method: z, scheme: z, authority: z, path: z, cl: z, max_name_len: 0, regular_start: 0, has_cl: false, valid: false },
            }
        }
        /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
        #[inline(always)] pub fn clear(&mut self) {
            (self.buf_len, self.hdr_len, self.valid_name_mask, self.valid_val_mask, self.non_forbidden_mask, self.pchar_val_mask, self.never_indexed_mask, self.static_only, self.fast_req.valid) = (0, 0, 0, 0, 0, 0, 0, false, false);
            if !self.heap_buf.is_empty() { self.heap_buf.clear(); }
            if !self.heap_hdrs.is_empty() { self.heap_hdrs.clear(); }
            if !self.never_indexed_extra.is_empty() { self.never_indexed_extra.clear(); }
        }
        #[cold] #[inline(never)] fn spill_buf(&mut self, extra: usize) { self.heap_buf.reserve(self.buf_len + extra); self.heap_buf.extend_from_slice(&self.inline_buf[..self.buf_len]); }
        #[cold] #[inline(never)] fn spill_hdrs(&mut self) { self.heap_hdrs.reserve(FIELD_BLOCK_INLINE_HDRS * 2); self.heap_hdrs.extend_from_slice(&self.inline_hdrs[..self.hdr_len]); }
        #[cold] #[inline(never)] fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span { if self.heap_buf.is_empty() { self.spill_buf(bytes.len()); } let start = self.heap_buf.len(); self.heap_buf.extend_from_slice(bytes); Span { off: start as u32, len: bytes.len() as u32 } }
        #[inline(always)] fn append_bytes(&mut self, bytes: &[u8]) -> Span {
            if self.heap_buf.is_empty() && self.buf_len + bytes.len() <= FIELD_BLOCK_INLINE_BUF {
                let start = self.buf_len; self.inline_buf[start..start + bytes.len()].copy_from_slice(bytes); self.buf_len = start + bytes.len(); return Span { off: start as u32, len: bytes.len() as u32 };
            }
            self.append_bytes_heap(bytes)
        }
        #[inline(always)] fn append_bytes_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize) -> Span {
            if self.heap_buf.is_empty() && self.buf_len + len <= FIELD_BLOCK_INLINE_BUF {
                let start = self.buf_len; copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len); self.buf_len = start + len; return Span { off: start as u32, len: len as u32 };
            }
            self.append_bytes_heap(&src_padded[src_off..src_off + len])
        }
        #[inline(always)] fn apply_prov_bits(&mut self, idx: usize, flags: u8) {
            let f = flags as u64;
            self.valid_name_mask |= (f & 1) << idx; self.valid_val_mask |= ((f >> 1) & 1) << idx; self.non_forbidden_mask |= ((f >> 2) & 1) << idx;
            self.pchar_val_mask |= ((f >> 3) & 1) << idx; self.never_indexed_mask |= ((f >> 4) & 1) << idx;
        }
        #[cold] #[inline(never)] fn push_hdr_slow(&mut self, hdr: SpanHeader, flags: u8) {
            let idx = if self.heap_hdrs.is_empty() { let i = self.hdr_len; self.spill_hdrs(); self.heap_hdrs.push(hdr); i } else { let i = self.heap_hdrs.len(); self.heap_hdrs.push(hdr); i };
            if idx < 64 { self.apply_prov_bits(idx, flags); } else if (flags & PROV_NEVER_INDEXED) != 0 {
                let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
                if self.never_indexed_extra.len() <= word { self.never_indexed_extra.resize(word + 1, 0); }
                self.never_indexed_extra[word] |= 1u64 << bit;
            }
        }
        #[inline(always)] fn push_hdr_flags(&mut self, hdr: SpanHeader, flags: u8) {
            let i = self.hdr_len;
            if self.heap_hdrs.is_empty() && i < FIELD_BLOCK_INLINE_HDRS { (self.inline_hdrs[i], self.hdr_len) = (hdr, i + 1); self.apply_prov_bits(i, flags); return; }
            self.push_hdr_slow(hdr, flags);
        }
        #[inline(always)] fn push_packed_pair_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let start = self.append_bytes_padded(src_padded, src_off, len).off;
            self.push_hdr_flags(SpanHeader { name: Span { off: start, len: name_len as u32 }, value: Span { off: start + name_len as u32, len: (len - name_len) as u32 } }, flags);
        }
        #[cold] #[inline(never)] fn decode_huff_heap(&mut self, raw: &[u8], max_add: usize) -> Result<Span, H3Error> {
            let max_possible = raw.len().saturating_mul(8) / 5;
            if self.heap_buf.is_empty() { self.spill_buf(max_possible.min(max_add)); }
            let start = self.heap_buf.len();
            shared_huff::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add)).map_err(|e| match e { shared_huff::HuffmanError::InvalidCode => H3Error::InvalidHuffman, shared_huff::HuffmanError::OutputTooLarge => H3Error::FieldSectionTooLarge })?;
            Ok(Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 })
        }
        #[inline] fn decode_str_general<const PREFIX_BITS: u8, const H_BIT: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H3Error> {
            let &first = buf.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let (mask, low) = ((1u8 << PREFIX_BITS) - 1, first & ((1u8 << PREFIX_BITS) - 1));
            let (len, int_len) = if low < mask { (low as usize, 1) } else { let (v, n) = decode_prefixed_int(buf, PREFIX_BITS).map_err(|e| if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e })?; (usize::try_from(v).map_err(|_| H3Error::FieldSectionTooLarge)?, n) };
            let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
            bail_if!(buf.len() < end, H3Error::QpackDecompressionFailed);
            let raw = &buf[int_len..end];
            if (first & H_BIT) == 0 { bail_if!(raw.len() > max_add, H3Error::FieldSectionTooLarge); return Ok((self.append_bytes(raw), end, 0)); }
            if self.heap_buf.is_empty() {
                let (start, max_possible) = (self.buf_len, raw.len().saturating_mul(8) / 5);
                if max_possible <= max_add && start + max_possible <= FIELD_BLOCK_INLINE_BUF {
                    let (n, flags) = huff_decode_fast(raw, &mut self.inline_buf[start..start + max_possible + 8])?;
                    self.buf_len = start + n; return Ok((Span { off: start as u32, len: n as u32 }, end, flags));
                }
            }
            Ok((self.decode_huff_heap(raw, max_add)?, end, 0))
        }
        #[cold] #[inline(never)] fn materialize_static(&mut self) {
            if !self.static_only { return; }
            let (len, mask, saved) = (self.hdr_len, self.valid_name_mask, self.inline_hdrs);
            self.clear();
            for (i, &h) in saved[..len].iter().enumerate() {
                let flags = if ((mask >> i) & 1) != 0 { PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN } else { PROV_VALID_VALUE };
                self.push_packed_pair_padded(&STATIC.blob, h.name.off as usize, (h.name.len + h.value.len) as usize, h.name.len as usize, flags);
            }
        }
        /// Returns the contiguous backing byte buffer.
        #[inline(always)] pub fn buffer(&self) -> &[u8] { if self.static_only { &STATIC.blob[..STATIC_BLOB_LEN] } else if self.heap_buf.is_empty() { &self.inline_buf[..self.buf_len] } else { &self.heap_buf } }
        /// Returns the decoded [`SpanHeader`] span slice.
        #[inline(always)] pub fn headers(&self) -> &[SpanHeader] { if self.heap_hdrs.is_empty() { &self.inline_hdrs[..self.hdr_len] } else { &self.heap_hdrs } }
        /// Returns the number of decoded headers.
        #[inline(always)] pub fn len(&self) -> usize { if self.heap_hdrs.is_empty() { self.hdr_len } else { self.heap_hdrs.len() } }
        /// Returns `true` if no headers are stored.
        #[inline(always)] pub fn is_empty(&self) -> bool { self.len() == 0 }
        /// Returns validation provenance bitmasks `(valid_name_mask, valid_val_mask)`.
        #[inline(always)] pub const fn static_masks(&self) -> (u64, u64) { (self.valid_name_mask, self.valid_val_mask) }
        /// Returns full per-header validation provenance bitmasks for zero-rescan validation.
        #[inline(always)] pub const fn validation_provenance(&self) -> ValidationProvenance { ValidationProvenance { valid_name: self.valid_name_mask, valid_value: self.valid_val_mask, non_forbidden: self.non_forbidden_mask, valid_pchar: self.pchar_val_mask } }
        #[inline] pub(crate) fn try_fast_request(&self, cfg: &marbhttp_header_secure::SecureConfig) -> Option<marbhttp_header_secure::binary_http::BinaryRequestHead> {
            if self.static_only || !self.fast_req.valid { return None; }
            let f = self.fast_req;
            if self.hdr_len > cfg.max_headers || (f.max_name_len as usize) > cfg.max_name || self.buf_len > cfg.max_value || (f.path.len as usize) > cfg.max_target { return None; }
            let buf = &self.inline_buf[..self.buf_len]; let (auth, path) = (f.authority.as_slice(buf), f.path.as_slice(buf));
            if path.first() != Some(&b'/') || path.get(1) == Some(&b'/') || !marbhttp_header_secure::host_valid(auth) { return None; }
            let content_length = if f.has_cl {
                let s = f.cl.as_slice(buf); if s.is_empty() || s.len() > 19 { return None; }
                let mut v = 0u64; for &b in s { let d = b.wrapping_sub(b'0'); if d > 9 { return None; } v = v * 10 + d as u64; }
                if v > cfg.max_content_length { return None; } Some(v)
            } else { None };
            Some(marbhttp_header_secure::binary_http::BinaryRequestHead { method: f.method, scheme: Some(f.scheme), authority: Some(f.authority), path: Some(f.path), protocol: None, host: None, priority: None, content_length, regular_start: f.regular_start as usize, header_count: self.hdr_len })
        }
        /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
        #[inline] pub fn is_never_indexed(&self, index: usize) -> bool {
            if self.static_only || index >= self.len() { false } else if index < 64 { (self.never_indexed_mask & (1u64 << index)) != 0 }
            else { self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0) }
        }
        /// Returns `(name, value)` byte slices for header `index`.
        #[inline] pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(index)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value, never_indexed)` tuples.
        #[inline] pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        /// Appends a `(name, value)` header pair directly into the scratch buffer.
        #[inline] pub fn push(&mut self, name: &[u8], value: &[u8]) { self.push_with_flags(name, value, false, false, false); }
        /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
        #[inline] pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
            if self.static_only { self.materialize_static(); }
            let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
            self.push_hdr_flags(SpanHeader { name: ns, value: vs }, u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(never_indexed) << 4));
        }
    }
    /// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`).
    #[inline(always)] pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
        prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Incomplete => H3Error::Incomplete, PrefixedIntError::Overflow => H3Error::QpackIntegerOverflow })
    }
    /// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
    #[inline(always)] pub fn encode_prefixed_int(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { prefixed_int::encode(value, prefix_bits, first_byte_prefix, out); }
    #[inline] fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
        shared_decode_string(buf, prefix_bits, h_bit_mask, out, max_out_len).map_err(|e| match e {
            StringCodecError::Incomplete => H3Error::Incomplete, StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow,
            StringCodecError::TooLarge => H3Error::FieldSectionTooLarge, StringCodecError::InvalidHuffman => H3Error::InvalidHuffman,
        })
    }
    #[derive(Clone, Debug, Default)] struct DynHashIndex { slots: Vec<(u64, u64)>, len: usize }
    impl DynHashIndex {
        #[inline(always)] const fn new() -> Self { Self { slots: Vec::new(), len: 0 } }
        #[inline(always)] const fn len(&self) -> usize { self.len }
        #[inline(always)] const fn is_empty(&self) -> bool { self.len == 0 }
        #[inline] fn clear(&mut self) { self.slots.clear(); self.len = 0; }
        #[cold] #[inline(never)] fn grow(&mut self) {
            let cap = (self.slots.len() * 2).max(16); let mut next = alloc::vec![(0u64, 0u64); cap]; let mask = cap - 1;
            for &(h, v) in &self.slots { if v != 0 { let mut i = (h as usize) & mask; while next[i].1 != 0 { i = (i + 1) & mask; } next[i] = (h, v); } }
            self.slots = next;
        }
        #[inline] fn insert(&mut self, hash: u64, abs: u64) {
            if self.slots.is_empty() || (self.len + 1) * 4 > self.slots.len() * 3 { self.grow(); }
            let (mask, mut i) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
            loop { let (k, v) = self.slots[i]; if v == 0 { self.slots[i] = (hash, abs + 1); self.len += 1; return; } else if k == hash { self.slots[i].1 = abs + 1; return; } i = (i + 1) & mask; }
        }
        #[inline(always)] fn get(&self, hash: u64) -> Option<u64> {
            if self.len == 0 { return None; }
            let (mask, mut i) = (self.slots.len() - 1, (hash as usize) & (self.slots.len() - 1));
            loop { let (k, v) = self.slots[i]; if v == 0 { return None; } else if k == hash { return Some(v - 1); } i = (i + 1) & mask; }
        }
    }
    /// Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by shared [`DynamicArena`] and lazily allocated O(1) hash tables.
    #[derive(Clone, Debug)] pub struct QpackDynamicTable { arena: DynamicArena<u32>, exact_index: DynHashIndex, name_index: DynHashIndex, max_capacity: usize }
}

impl QpackDynamicTable {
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
    compact_items! {
        /// Creates a new [`QpackDynamicTable`] with `max_capacity` (and initial capacity `max_capacity`, zero heap allocations until first insert).
        #[inline] pub fn new(max_capacity: usize) -> Self { Self { arena: DynamicArena::new(max_capacity), exact_index: DynHashIndex::new(), name_index: DynHashIndex::new(), max_capacity } }
        #[inline] fn new_zero_capacity(max_capacity: usize) -> Self { let mut arena = DynamicArena::new(max_capacity); arena.set_capacity(0); Self { arena, exact_index: DynHashIndex::new(), name_index: DynHashIndex::new(), max_capacity } }
        #[inline(always)] fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool {
            self.arena.get_absolute_meta(abs_idx).is_some_and(|e| { let (s, buf) = (e.off as usize, self.arena.buffer()); (e.name_len as usize) == name.len() && (e.val_len as usize) == value.len() && &buf[s..s + name.len()] == name && &buf[s + name.len()..s + name.len() + value.len()] == value })
        }
        #[inline(always)] fn matches_name(&self, abs_idx: u64, name: &[u8]) -> bool { self.arena.get_absolute_meta(abs_idx).is_some_and(|e| (e.name_len as usize) == name.len() && &self.arena.buffer()[e.off as usize..e.off as usize + name.len()] == name) }
        #[inline(always)] fn get_padded_abs(&self, abs: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> { if abs >= ric { return None; } let e = self.arena.get_absolute_meta(abs)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta)) }
        #[inline(always)] fn get_relative_padded(&self, base: u64, rel_idx: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> { (rel_idx < base).then(|| base - 1 - rel_idx).and_then(|abs| self.get_padded_abs(abs, ric)) }
        #[inline(always)] fn get_post_base_padded(&self, base: u64, post_idx: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> { base.checked_add(post_idx).and_then(|abs| self.get_padded_abs(abs, ric)) }
        #[inline(always)] fn add_ref(&mut self, abs_idx: u64) { if let Some(m) = self.arena.meta_mut_absolute(abs_idx) { *m = (*m & SAFE_META_MASK) | ((*m & REF_COUNT_MASK).saturating_add(1).min(REF_COUNT_MASK)); } }
        #[inline(always)] fn release_ref(&mut self, abs_idx: u64) { if let Some(m) = self.arena.meta_mut_absolute(abs_idx) { *m = (*m & SAFE_META_MASK) | (*m & REF_COUNT_MASK).saturating_sub(1); } }
        /// Updates the active table capacity, evicting oldest entries as needed (RFC 9204 §3.2.2 forbids evicting referenced entries).
        pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
            bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
            if new_capacity < self.size() {
                let mut rem = self.size();
                for e in self.arena.iter_oldest_to_newest() { if rem <= new_capacity { break; } bail_if!((e.meta & REF_COUNT_MASK) > 0, H3Error::QpackEncoderStreamError); rem -= e.size(); }
            }
            self.arena.set_capacity(new_capacity);
            if self.arena.is_empty() { self.exact_index.clear(); self.name_index.clear(); }
            Ok(())
        }
        #[cold] #[inline(never)] fn rebuild_indices(&mut self) {
            self.exact_index.clear(); self.name_index.clear();
            let (dropped, buf) = (self.dropped_count(), self.arena.buffer());
            for (i, e) in self.arena.iter_oldest_to_newest().enumerate() {
                let (abs, s, nl, vl) = (dropped + i as u64, e.off as usize, e.name_len as usize, e.val_len as usize);
                let (name, val) = (&buf[s..s + nl], &buf[s + nl..s + nl + vl]);
                self.exact_index.insert(fast_hash_pair(name, val), abs); self.name_index.insert(shared_hash_slice(name), abs);
            }
        }
        #[inline] fn index_entry(&mut self, abs_idx: u64) {
            let cap = self.len().saturating_mul(2) + 16;
            if self.exact_index.len() > cap || self.name_index.len() > cap { self.rebuild_indices(); return; }
            if let Some((name, val)) = self.arena.get_absolute(abs_idx) { let (eh, nh) = (fast_hash_pair(name, val), shared_hash_slice(name)); self.exact_index.insert(eh, abs_idx); self.name_index.insert(nh, abs_idx); }
        }
        #[inline] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u32) -> Result<u64, H3Error> { let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?; self.index_entry(abs); Ok(abs) }
        #[inline] fn val_meta(is_path: bool, value: &[u8]) -> u32 { (if is_valid_strict_val(value) { SAFE_VAL_BIT } else { 0 }) | (if is_path && is_valid_strict_pchar(value) { SAFE_PCHAR_BIT } else { 0 }) }
        /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
        pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
            let meta = if is_valid_strict_name(name) { SAFE_STATIC_NAME_BIT | if !is_forbidden_header_name(name) && name != b"te" { SAFE_NON_FORBIDDEN_BIT } else { 0 } } else { 0 } | Self::val_meta(name == b":path", value);
            self.insert_with_meta(name, value, meta)
        }
        #[inline] fn insert_unvalidated(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> { self.insert_with_meta(name, value, 0) }
        fn insert_static_name(&mut self, name: &[u8], value: &[u8], is_safe_regular: bool) -> Result<u64, H3Error> { self.insert_with_meta(name, value, if is_safe_regular { SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT } else { 0 } | Self::val_meta(name == b":path", value)) }
        fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
            let src_entry = self.insert_count().checked_sub(rel_idx.checked_add(1).ok_or(H3Error::QpackEncoderStreamError)?).and_then(|a| self.arena.get_absolute_meta(a));
            let src_meta = src_entry.map_or(0, |e| e.meta & SAFE_META_MASK);
            let meta = match override_val { Some(v) => (src_meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT)) | Self::val_meta(src_entry.is_some_and(|e| &self.arena.buffer()[e.off as usize..e.off as usize + e.name_len as usize] == b":path"), v), None => src_meta };
            let abs = self.arena.insert_from_self(rel_idx, override_val, meta).ok_or(H3Error::QpackEncoderStreamError)?;
            self.index_entry(abs); Ok(abs)
        }
        #[inline] fn would_evict(&self, entry_size: usize, min_abs: u64) -> bool {
            if self.size().saturating_add(entry_size) <= self.capacity() { return false; }
            let (target, mut rem, mut next_drop) = (self.capacity() - entry_size, self.size(), self.dropped_count());
            for e in self.arena.iter_oldest_to_newest() { if rem <= target { break; } else if (e.meta & REF_COUNT_MASK) > 0 || next_drop >= min_abs { return true; } rem -= e.size(); next_drop += 1; }
            next_drop > min_abs
        }
        #[inline(always)] fn find_exact_fast(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> {
            let dropped = self.dropped_count(); if self.exact_index.is_empty() || max_abs_exclusive <= dropped { return None; }
            let abs = self.exact_index.get(fast_hash_pair(name, value))?; (abs >= dropped && abs < max_abs_exclusive && self.matches_exact(abs, name, value)).then_some(abs)
        }
        #[inline(always)] fn find_name_fast(&self, name: &[u8], max_abs_exclusive: u64) -> Option<u64> {
            let dropped = self.dropped_count(); if self.name_index.is_empty() || max_abs_exclusive <= dropped { return None; }
            let abs = self.name_index.get(shared_hash_slice(name))?; (abs >= dropped && abs < max_abs_exclusive && self.matches_name(abs, name)).then_some(abs)
        }
        #[inline(always)] fn is_draining(&self, abs: u64) -> bool { let len = self.len() as u64; len >= 4 && self.size().saturating_mul(4) >= self.capacity().saturating_mul(3) && abs.saturating_sub(self.dropped_count()) < (len >> 2) }
        /// Searches resident dynamic entries in O(1) for `(name, value)`, returning `(abs_idx, exact_value_match)`.
        #[inline] pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> { self.find_bounded(name, value, u64::MAX) }
        #[inline] fn find_bounded(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<(u64, bool)> {
            let dropped = self.dropped_count();
            if self.is_empty() || max_abs_exclusive <= dropped { return None; }
            if let Some(abs) = self.find_exact_fast(name, value, max_abs_exclusive) { return Some((abs, true)); }
            let abs = self.find_name_fast(name, max_abs_exclusive)?;
            Some((abs, self.matches_exact(abs, name, value)))
        }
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
doc_enum! {
    /// RFC 9204 §4.4 QPACK decoder stream instructions.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum QpackDecoderInstruction {
        "`1xxxxxxx`: Section Acknowledgment for `stream_id`." => SectionAck(u64);
        "`01xxxxxx`: Stream Cancellation for `stream_id`." => StreamCancellation(u64);
        "`00xxxxxx`: Insert Count Increment (`increment > 0`)." => InsertCountIncrement(u64);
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

compact_items! {
    /// Encodes a [`QpackEncoderInstruction`] into `out`.
    pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) {
        match inst {
            QpackEncoderInstruction::SetDynamicTableCapacity(cap) => encode_prefixed_int(*cap, 5, 0x20, out),
            QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => { encode_prefixed_int(*name_index, 6, if *is_static { 0xc0 } else { 0x80 }, out); encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out); }
            QpackEncoderInstruction::InsertWithLiteralName { name, value } => { encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out); encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out); }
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
        if (first & 0x80) != 0 { decode_prefixed_int(buf, 7).map(|(id, n)| (QpackDecoderInstruction::SectionAck(id), n)) }
        else if (first & 0x40) != 0 { decode_prefixed_int(buf, 6).map(|(id, n)| (QpackDecoderInstruction::StreamCancellation(id), n)) }
        else { let (inc, n) = decode_prefixed_int(buf, 6)?; bail_if!(inc == 0, H3Error::QpackDecoderStreamError); Ok((QpackDecoderInstruction::InsertCountIncrement(inc), n)) }
    }
    #[inline] pub(crate) fn drain_decoder_stream<F: FnMut(QpackDecoderInstruction) -> Result<(), H3Error>>(buf: &[u8], mut on_inst: F) -> Result<usize, H3Error> {
        let mut pos = 0;
        while pos < buf.len() {
            match decode_decoder_instruction(&buf[pos..]) {
                Ok((inst, n)) => { on_inst(inst)?; pos += n; }
                Err(H3Error::Incomplete) => break,
                Err(H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackDecoderStreamError),
                Err(e) => return Err(e),
            }
        }
        Ok(pos)
    }
    #[inline(always)] fn decode_required_insert_count(encoded_ric: u64, max_table_capacity: usize, total_inserts: u64) -> Result<u64, H3Error> {
        if encoded_ric == 0 { return Ok(0); }
        let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
        let full_range = max_entries.checked_mul(2).filter(|&fr| fr > 0 && encoded_ric <= fr).ok_or(H3Error::QpackDecompressionFailed)?;
        let max_value = total_inserts.saturating_add(max_entries);
        let max_wrapped = if max_value < full_range { 0 } else if full_range.is_power_of_two() { max_value & !(full_range - 1) } else { (max_value / full_range) * full_range };
        let mut ric = max_wrapped.saturating_add(encoded_ric).saturating_sub(1);
        if ric > max_value { bail_if!(ric <= full_range, H3Error::QpackDecompressionFailed); ric -= full_range; }
        if ric == 0 { Err(H3Error::QpackDecompressionFailed) } else { Ok(ric) }
    }
    #[inline(always)] fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 {
        let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
        if ric == 0 || max_entries == 0 { return 0; }
        let full_range = 2 * max_entries;
        (if ric < full_range { ric } else if full_range.is_power_of_two() { ric & (full_range - 1) } else { ric % full_range }) + 1
    }

    #[derive(Clone, Debug)] struct BlockedSection { required_insert_count: u64, wait_ric: u64, base: u64, block: Vec<u8>, max_field_section_size: usize }
    #[derive(Clone, Debug)] struct BlockedStreamState { sections: VecDeque<BlockedSection>, wait_ric: u64, prev: Option<u64>, next: Option<u64> }
}

compact_items! {
    const MAX_BLOCKED_SECTIONS_PER_STREAM: usize = 2; const DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM: usize = 65_536; const MAX_DEFAULT_BLOCKED_BYTES: usize = 4 * 1024 * 1024;
    /// RFC 9204 QPACK decoder with dynamic table (starting at capacity 0 per RFC 9204 §3.2.3),
    /// O(1) RIC-bucketed blocked-stream buffering, and bomb guards.
    #[derive(Clone, Debug)] pub struct QpackDecoder {
        dynamic: QpackDynamicTable, max_blocked_streams: u64, max_blocked_bytes: usize, blocked_bytes: usize, total_blocked_sections: usize,
        blocked_by_stream: IntMap<BlockedStreamState>, waiters_by_ric: IntMap<(u64, u64)>, ready_list: Option<(u64, u64)>, ready_count: usize, acknowledged_insert_count: u64,
    }
    impl_default! { QpackDynamicTable => Self::new(DEFAULT_QPACK_TABLE_CAPACITY); QpackDecoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0); QpackEncoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true); }
}

impl QpackDecoder {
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
        "Returns `true` if `stream_id` currently has a buffered blocked field section." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool { self.blocked_by_stream.contains_key(stream_id) };
    }
    compact_items! {
        /// Creates a new [`QpackDecoder`] with `max_table_capacity` (initial active capacity `0` per RFC 9204 §3.2.3) and `max_blocked_streams`.
        pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
            let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES);
            Self { dynamic: QpackDynamicTable::new_zero_capacity(max_table_capacity), max_blocked_streams, max_blocked_bytes, blocked_bytes: 0, total_blocked_sections: 0, blocked_by_stream: IntMap::new(), waiters_by_ric: IntMap::new(), ready_list: None, ready_count: 0, acknowledged_insert_count: 0 }
        }
        /// Overrides the maximum total buffered bytes permitted across all QPACK-blocked streams.
        #[inline] pub const fn with_max_blocked_bytes(mut self, max_blocked_bytes: usize) -> Self { self.max_blocked_bytes = max_blocked_bytes; self }
        /// Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into `out` if `insert_count > acknowledged_insert_count`.
        #[inline] pub fn emit_insert_count_increment(&mut self, out: &mut Vec<u8>) -> u64 {
            let ic = self.dynamic.insert_count();
            if ic > self.acknowledged_insert_count { let inc = ic - self.acknowledged_insert_count; encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(inc), out); self.acknowledged_insert_count = ic; inc } else { 0 }
        }
        /// Removes any buffered blocked header sections for `stream_id` in O(1), returning `true` if any existed.
        #[inline] pub fn cancel_stream(&mut self, stream_id: u64) -> bool {
            let Some(st) = self.blocked_by_stream.remove(stream_id) else { return false };
            self.unlink_waiter(st.wait_ric, st.prev, st.next);
            self.blocked_bytes = self.blocked_bytes.saturating_sub(st.sections.iter().map(|b| b.block.len()).sum::<usize>());
            self.total_blocked_sections = self.total_blocked_sections.saturating_sub(st.sections.len());
            true
        }
        #[inline] fn unlink_waiter(&mut self, wait_ric: u64, prev: Option<u64>, next: Option<u64>) {
            if let Some(p) = prev { self.blocked_by_stream.get_mut(p).unwrap().next = next; }
            if let Some(n) = next { self.blocked_by_stream.get_mut(n).unwrap().prev = prev; }
            if wait_ric == 0 {
                self.ready_count = self.ready_count.saturating_sub(1);
                match (prev, next) { (None, None) => self.ready_list = None, (None, Some(n)) => self.ready_list.as_mut().unwrap().0 = n, (Some(p), None) => self.ready_list.as_mut().unwrap().1 = p, _ => {} }
            } else { match (prev, next) { (None, None) => { self.waiters_by_ric.remove(wait_ric); } (None, Some(n)) => self.waiters_by_ric.get_mut(wait_ric).unwrap().0 = n, (Some(p), None) => self.waiters_by_ric.get_mut(wait_ric).unwrap().1 = p, _ => {} } }
        }
        #[inline] fn enqueue_front_waiter(&mut self, stream_id: u64, ric: u64) {
            let (wait_ric, old_tail) = if ric <= self.dynamic.insert_count() {
                let ot = self.ready_list.map(|(_, t)| t);
                if ot.is_some() { self.ready_list.as_mut().unwrap().1 = stream_id; } else { self.ready_list = Some((stream_id, stream_id)); }
                self.ready_count += 1; (0, ot)
            } else { (ric, if let Some((_, t)) = self.waiters_by_ric.get_mut(ric) { let prev = *t; *t = stream_id; Some(prev) } else { self.waiters_by_ric.insert(ric, (stream_id, stream_id)); None }) };
            if let Some(t) = old_tail { self.blocked_by_stream.get_mut(t).unwrap().next = Some(stream_id); }
            let st = self.blocked_by_stream.get_mut(stream_id).unwrap(); (st.wait_ric, st.prev, st.next) = (wait_ric, old_tail, None);
        }
        #[inline] fn wake_for_insert_count(&mut self, ic: u64) {
            let Some((head, tail)) = self.waiters_by_ric.remove(ic) else { return };
            let mut cur = Some(head);
            while let Some(sid) = cur { let st = self.blocked_by_stream.get_mut(sid).unwrap(); st.wait_ric = 0; self.ready_count += 1; cur = st.next; }
            if let Some((_, old_tail)) = self.ready_list { self.blocked_by_stream.get_mut(old_tail).unwrap().next = Some(head); self.blocked_by_stream.get_mut(head).unwrap().prev = Some(old_tail); self.ready_list.as_mut().unwrap().1 = tail; }
            else { self.ready_list = Some((head, tail)); }
        }
        pub(crate) fn pop_unblocked_with_stream(&mut self, scratch: &mut QpackScratch) -> Option<(u64, Result<u64, H3Error>)> {
            let (stream_id, _) = self.ready_list?;
            let (wait_ric, prev, next) = { let st = self.blocked_by_stream.get(stream_id)?; (st.wait_ric, st.prev, st.next) };
            self.unlink_waiter(wait_ric, prev, next);
            let (e, next_ric) = { let st = self.blocked_by_stream.get_mut(stream_id)?; (st.sections.pop_front()?, st.sections.front().map(|n| n.wait_ric)) };
            self.blocked_bytes = self.blocked_bytes.saturating_sub(e.block.len()); self.total_blocked_sections = self.total_blocked_sections.saturating_sub(1);
            if let Some(nric) = next_ric { self.enqueue_front_waiter(stream_id, nric); } else { self.blocked_by_stream.remove(stream_id); }
            let res = if e.required_insert_count == 0 && e.base == 0 { self.decode_static_literal(&e.block, scratch, e.max_field_section_size) }
            else { self.decode_body_with_prefix(e.required_insert_count, e.base, &e.block, scratch, e.max_field_section_size) };
            Some((stream_id, res))
        }
        /// Pops and decodes the next unblocked buffered header section into `scratch` in O(1), returning `(stream_id, required_insert_count)`.
        #[inline] pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> { let (sid, res) = self.pop_unblocked_with_stream(scratch)?; Some(res.map(|ric| (sid, ric))) }
        /// Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed.
        pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
            let (mut pos, max_str) = (0, self.dynamic.max_capacity());
            while pos < buf.len() {
                let (inst, consumed) = match decode_encoder_instruction(&buf[pos..], max_str) {
                    Ok(v) => v, Err(H3Error::Incomplete) => break,
                    Err(H3Error::FieldSectionTooLarge | H3Error::InvalidHuffman | H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackEncoderStreamError),
                    Err(e) => return Err(e),
                };
                match inst {
                    QpackEncoderInstruction::SetDynamicTableCapacity(cap) => self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?,
                    QpackEncoderInstruction::InsertWithNameRef { is_static: true, name_index, value } => { let (name, _) = static_entry(name_index).ok_or(H3Error::QpackEncoderStreamError)?; self.dynamic.insert_static_name(name, &value, name[0] != b':')?; self.wake_for_insert_count(self.dynamic.insert_count()); }
                    QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index, value } => { self.dynamic.insert_from_self(name_index, Some(&value))?; self.wake_for_insert_count(self.dynamic.insert_count()); }
                    QpackEncoderInstruction::InsertWithLiteralName { name, value } => { self.dynamic.insert(&name, &value)?; self.wake_for_insert_count(self.dynamic.insert_count()); }
                    QpackEncoderInstruction::Duplicate(rel_idx) => { self.dynamic.insert_from_self(rel_idx, None)?; self.wake_for_insert_count(self.dynamic.insert_count()); }
                }
                pos += consumed;
            }
            Ok(pos)
        }
        #[inline(always)] fn map_int_err(e: H3Error) -> H3Error { if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e } }
        #[inline(always)] fn note_decoded(&mut self, ric: u64) -> u64 { if ric > self.acknowledged_insert_count { self.acknowledged_insert_count = ric; } ric }
        #[cold] #[inline(never)] fn buffer_blocked_section(&mut self, stream_id: u64, body: &[u8], full_len: usize, prefix: (u64, u64, u64), per_stream: usize, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
            let (ric, eff_ric, base) = prefix;
            bail_if!(full_len > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
            let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
            bail_if!((per_stream == 0 && (self.blocked_by_stream.len() as u64) >= self.max_blocked_streams) || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM || self.total_blocked_sections >= max_entries || self.blocked_bytes.saturating_add(body.len()) > self.max_blocked_bytes, H3Error::QpackBlockedStreamLimit);
            self.blocked_bytes += body.len(); self.total_blocked_sections += 1;
            self.blocked_by_stream.get_or_insert_with(stream_id, || BlockedStreamState { sections: VecDeque::new(), wait_ric: 0, prev: None, next: None }).sections.push_back(BlockedSection { required_insert_count: ric, wait_ric: eff_ric, base, block: body.to_vec(), max_field_section_size });
            if per_stream == 0 { self.enqueue_front_waiter(stream_id, eff_ric); }
            Ok(QpackDecodeStatus::Blocked { required_insert_count: eff_ric })
        }
        /// Decodes a QPACK-encoded field section for `stream_id`, buffering it if `Required Insert Count > insert_count`
        /// or if `stream_id` already has a blocked section queued, enforcing `max_blocked_streams`, per-stream, and total byte caps in O(1).
        #[inline] pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
            bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
            let prev_q = self.blocked_by_stream.get(stream_id).map(|st| &st.sections);
            let (prev_ric, per_stream) = (prev_q.and_then(|q| q.back().map(|b| b.wait_ric)), prev_q.map_or(0, VecDeque::len));
            if (block[0] | block[1]) == 0 && prev_ric.is_none() { return self.decode_field_section(block, scratch, max_field_section_size).map(QpackDecodeStatus::Decoded); }
            let (ric, base, body_off) = self.decode_section_prefix_unchecked(block)?;
            let eff_ric = ric.max(prev_ric.unwrap_or(0));
            if eff_ric > self.dynamic.insert_count() || prev_ric.is_some() { return self.buffer_blocked_section(stream_id, &block[body_off..], block.len(), (ric, eff_ric, base), per_stream, max_field_section_size); }
            if ric == 0 && base == 0 { self.decode_static_literal(&block[body_off..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded) }
            else { self.decode_body_with_prefix(ric, base, &block[body_off..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded) }
        }
        #[cold] #[inline(never)] fn decode_section_prefix_slow(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
            let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            let rest = &block[n1..]; let &sign_byte = rest.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let base = if (sign_byte & 0x80) == 0 { ric.checked_add(delta_base) } else { delta_base.checked_add(1).and_then(|d| ric.checked_sub(d)) }.ok_or(H3Error::QpackDecompressionFailed)?;
            Ok((ric, base, n1 + n2))
        }
        #[inline(always)] fn decode_section_prefix_unchecked(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
            let (b0, b1) = (block[0], block[1]);
            if b0 < 0xff && b1 < 0x7f {
                let ric = decode_required_insert_count(b0 as u64, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
                return Ok((ric, ric.checked_add(b1 as u64).ok_or(H3Error::QpackDecompressionFailed)?, 2));
            }
            self.decode_section_prefix_slow(block)
        }
        #[inline(always)] fn decode_section_prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
            let (ric, base, pos) = self.decode_section_prefix_unchecked(block)?;
            bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
            Ok((ric, base, pos))
        }
        #[inline(always)] const fn meta_to_prov_flags(meta: u32) -> u8 { let m = (meta >> 28) as u8; ((m >> 3) & 1) | (((m >> 2) & 1) << 1) | (((m >> 1) & 1) << 2) | ((m & 1) << 3) }
        #[inline(always)] fn push_packed_static(idx: usize, scratch: &mut QpackScratch) -> (usize, usize) {
            let (off, nlen_flag, vlen) = STATIC.meta[idx]; let (is_reg, nl, vl) = ((nlen_flag & 0x80) != 0, (nlen_flag & 0x7f) as usize, vlen as usize);
            scratch.push_packed_pair_padded(&STATIC.blob, off as usize, nl + vl, nl, PROV_VALID_VALUE | if is_reg { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if idx == 1 { PROV_VALID_PCHAR } else { 0 });
            (nl, vl)
        }
        #[cold] #[inline(never)] fn decode_post_base_or_dyn_literal(&self, cur: &[u8], base: u64, ric: u64, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
            let b = cur[0];
            if (b & 0x40) != 0 {
                let (idx, n1) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
                let (padded, off, _, nl, meta) = self.dynamic.get_relative_padded(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Ok(n1 + Self::decode_named_literal_padded(padded, (off, nl), Self::meta_to_prov_flags(meta) | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 }, &cur[n1..], scratch, section_size, max_size)?)
            } else if (b & 0x10) != 0 {
                let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
                let (padded, off, total, nl, meta) = self.dynamic.get_post_base_padded(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Self::account_size(section_size, nl, total - nl, max_size)?;
                scratch.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta)); Ok(n)
            } else {
                let (post_idx, n1) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?;
                let (padded, off, _, nl, meta) = self.dynamic.get_post_base_padded(base, post_idx, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                Ok(n1 + Self::decode_named_literal_padded(padded, (off, nl), Self::meta_to_prov_flags(meta) | if (b & 0x08) != 0 { PROV_NEVER_INDEXED } else { 0 }, &cur[n1..], scratch, section_size, max_size)?)
            }
        }
        /// Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning the decoded `Required Insert Count`.
        #[inline] pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
            if (block[0] | block[1]) == 0 {
                let body = &block[2..];
                if body.len() <= 8 && max_field_section_size >= 8 * MAX_STATIC_FAST_ENTRY_SIZE {
                    let mut mask = 0u64;
                    for (i, &b) in body.iter().enumerate() {
                        let idx = b.wrapping_sub(0xc0) as usize;
                        if idx >= 63 { return self.decode_static_literal(body, scratch, max_field_section_size); }
                        scratch.inline_hdrs[i] = STATIC.spans[idx];
                        mask |= ((STATIC.regular_mask_lo >> idx) & 1) << i;
                    }
                    if !scratch.static_only && !scratch.heap_hdrs.is_empty() { scratch.heap_hdrs.clear(); }
                    (scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask, scratch.static_only) = (body.len(), mask, mask, mask, 0, true);
                    return Ok(0);
                }
                return self.decode_static_literal(body, scratch, max_field_section_size);
            }
            self.decode_with_prefix(block, scratch, max_field_section_size)
        }
        #[inline(always)] fn decode_str_fast(rest: &[u8], prefix_bits: u8, h_bit: u8, buf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], off: usize) -> Result<Option<(Span, usize, u8)>, H3Error> {
            let &first = rest.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let (mask, low) = ((1u8 << prefix_bits) - 1, first & ((1u8 << prefix_bits) - 1));
            let (len, int_len) = if low < mask { (low as usize, 1) } else if rest.len() >= 2 && rest[1] < 0x80 { ((mask as usize) + (rest[1] as usize), 2) } else { let (v, n) = decode_prefixed_int(rest, prefix_bits).map_err(Self::map_int_err)?; (usize::try_from(v).map_err(|_| H3Error::FieldSectionTooLarge)?, n) };
            let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
            bail_if!(rest.len() < end, H3Error::QpackDecompressionFailed);
            let raw = &rest[int_len..end];
            if (first & h_bit) == 0 { if off + raw.len() > FIELD_BLOCK_INLINE_BUF { return Ok(None); } buf[off..off + raw.len()].copy_from_slice(raw); return Ok(Some((Span { off: off as u32, len: raw.len() as u32 }, end, 0))); }
            let max_possible = raw.len().saturating_mul(8) / 5;
            if off + max_possible > FIELD_BLOCK_INLINE_BUF { return Ok(None); }
            let (n, flags) = huff_decode_fast(raw, &mut buf[off..off + max_possible + 8])?;
            Ok(Some((Span { off: off as u32, len: n as u32 }, end, flags)))
        }
        #[cold] #[inline(never)] fn spill_static_literal(&mut self, tail: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
            let used: usize = scratch.inline_hdrs[..scratch.hdr_len].iter().map(|h| (h.name.len + h.value.len) as usize + QPACK_ENTRY_OVERHEAD).sum();
            self.decode_general(tail, 0, 0, used, scratch, max_size)
        }
        #[inline(never)] fn decode_static_literal(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
            scratch.clear();
            if max_size < FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_HDRS * QPACK_ENTRY_OVERHEAD { return self.decode_general(body, 0, 0, 0, scratch, max_size); }
            let (mut pos, mut buf_len, mut hdr_len, mut f_state) = (0usize, 0usize, 0usize, (1u32 << 5) | (1u32 << 6));
            while pos < body.len() {
                if hdr_len == FIELD_BLOCK_INLINE_HDRS { (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len); return self.spill_static_literal(&body[pos..], scratch, max_size); }
                let (b, bit) = (body[pos], 1u64 << hdr_len);
                if (b & 0xc0) == 0xc0 {
                    let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as usize, 1) } else if pos + 1 < body.len() && body[pos + 1] < 36 { (63 + body[pos + 1] as usize, 2) } else { let (v, n) = decode_prefixed_int(&body[pos..], 6).map_err(Self::map_int_err)?; bail_if!(v >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); (v as usize, n) };
                    let (off, nf, vl) = STATIC.meta[idx]; let (nl, total) = ((nf & 0x7f) as usize, ((nf & 0x7f) as usize) + (vl as usize));
                    if buf_len + total > FIELD_BLOCK_INLINE_BUF { (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len); return self.spill_static_literal(&body[pos..], scratch, max_size); }
                    copy_short_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, total);
                    let vs = Span { off: (buf_len + nl) as u32, len: vl as u32 };
                    scratch.inline_hdrs[hdr_len] = SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: vs };
                    scratch.valid_val_mask |= bit;
                    if (nf & 0x80) != 0 {
                        scratch.valid_name_mask |= bit; scratch.non_forbidden_mask |= bit;
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (nl as u32) > (f_state >> 16) { f_state = (f_state & 0xffff) | ((nl as u32) << 16); }
                        if idx == 4 { if (f_state & (1 << 4)) != 0 { f_state &= !(1 << 6); } else { f_state |= 1 << 4; scratch.fast_req.cl = vs; } }
                    } else if (f_state & (1 << 5)) != 0 {
                        match idx { 16..=21 if (f_state & 1) == 0 => { f_state |= 1; scratch.fast_req.method = vs; } 22 | 23 if (f_state & 2) == 0 => { f_state |= 2; scratch.fast_req.scheme = vs; } 1 if (f_state & 8) == 0 => { f_state |= 8; scratch.fast_req.path = vs; scratch.pchar_val_mask |= bit; } _ => f_state &= !(1 << 6) }
                    } else { f_state &= !(1 << 6); if idx == 1 { scratch.pchar_val_mask |= bit; } }
                    (buf_len, hdr_len, pos) = (buf_len + total, hdr_len + 1, pos + n); continue;
                }
                let (name_span, n1, never, kind) = if (b & 0x50) == 0x50 {
                    let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as usize, 1) } else if pos + 1 < body.len() && body[pos + 1] < 84 { (15 + body[pos + 1] as usize, 2) } else { let (v, n) = decode_prefixed_int(&body[pos..], 4).map_err(Self::map_int_err)?; bail_if!(v >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); (v as usize, n) };
                    let (off, nf, _) = STATIC.meta[idx]; let nl = (nf & 0x7f) as usize;
                    if buf_len + nl > FIELD_BLOCK_INLINE_BUF { (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len); return self.spill_static_literal(&body[pos..], scratch, max_size); }
                    copy_short_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, nl);
                    let kind = if (nf & 0x80) != 0 {
                        scratch.valid_name_mask |= bit; scratch.non_forbidden_mask |= bit; if (nl as u32) > (f_state >> 16) { f_state = (f_state & 0xffff) | ((nl as u32) << 16); }
                        if idx == 4 { 4u8 } else { 0u8 }
                    } else if idx == 0 { 1u8 } else if idx == 1 { 2u8 } else { 3u8 };
                    (Span { off: buf_len as u32, len: nl as u32 }, n1, (b & 0x20) != 0, kind)
                } else if (b & 0x60) == 0x20 {
                    let Some((ns, n1, nflags)) = Self::decode_str_fast(&body[pos..], 3, 0x08, &mut scratch.inline_buf, buf_len)? else { (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len); return self.spill_static_literal(&body[pos..], scratch, max_size); };
                    let mut kind = 3u8;
                    if (nflags & HF_NAME) != 0 {
                        scratch.valid_name_mask |= bit;
                        const FORBIDDEN_FIRST: u32 = (1 << (b'c' - b'a')) | (1 << (b'k' - b'a')) | (1 << (b'p' - b'a')) | (1 << (b't' - b'a')) | (1 << (b'u' - b'a'));
                        let first = scratch.inline_buf[buf_len]; let f = first.wrapping_sub(b'a');
                        if f >= 26 || (FORBIDDEN_FIRST & (1u32 << f)) == 0 {
                            scratch.non_forbidden_mask |= bit; if ns.len > (f_state >> 16) { f_state = (f_state & 0xffff) | (ns.len << 16); }
                            if !(ns.len == 4 && first == b'h') { kind = 0; }
                        }
                    }
                    (ns, n1, (b & 0x10) != 0, kind)
                } else { return Err(H3Error::QpackDecompressionFailed); };
                let val_off = buf_len + name_span.len as usize;
                let Some((val_span, n2, vflags)) = Self::decode_str_fast(&body[pos + n1..], 7, 0x80, &mut scratch.inline_buf, val_off)? else { (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len); return self.spill_static_literal(&body[pos..], scratch, max_size); };
                scratch.inline_hdrs[hdr_len] = SpanHeader { name: name_span, value: val_span };
                if (vflags & HF_VAL) != 0 { scratch.valid_val_mask |= bit; }
                if (vflags & HF_PCHAR) != 0 { scratch.pchar_val_mask |= bit; }
                if never { scratch.never_indexed_mask |= bit; }
                match kind {
                    0 => {
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (vflags & HF_VAL) == 0 { f_state &= !(1 << 6); }
                    }
                    1 if (f_state & ((1 << 5) | 4)) == (1 << 5) => { f_state |= 4; scratch.fast_req.authority = val_span; }
                    2 if (f_state & ((1 << 5) | 8)) == (1 << 5) && (vflags & HF_PCHAR) != 0 => { f_state |= 8; scratch.fast_req.path = val_span; }
                    4 => {
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (f_state & (1 << 4)) != 0 { f_state &= !(1 << 6); } else { f_state |= 1 << 4; scratch.fast_req.cl = val_span; }
                    }
                    _ => f_state &= !(1 << 6),
                }
                (buf_len, hdr_len, pos) = (val_off + val_span.len as usize, hdr_len + 1, pos + n1 + n2);
            }
            (scratch.buf_len, scratch.hdr_len) = (buf_len, hdr_len);
            if (f_state & 0x4f) == 0x4f { (scratch.fast_req.regular_start, scratch.fast_req.max_name_len, scratch.fast_req.has_cl, scratch.fast_req.valid) = (if (f_state & (1 << 5)) != 0 { hdr_len as u8 } else { ((f_state >> 8) & 0xff) as u8 }, (f_state >> 16) as u16, (f_state & (1 << 4)) != 0, true); }
            Ok(0)
        }
        #[inline(never)] fn decode_with_prefix(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            let (ric, base, pos) = self.decode_section_prefix(block)?;
            self.decode_body_with_prefix(ric, base, &block[pos..], scratch, max_field_section_size)
        }
        #[inline(never)] fn decode_body_with_prefix(&mut self, ric: u64, base: u64, tail: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
            scratch.clear();
            let dyn_buf = self.dynamic.arena.buffer();
            let max_fast_entry = (dyn_buf.len() + QPACK_ENTRY_OVERHEAD).max(MAX_STATIC_FAST_ENTRY_SIZE);
            if !dyn_buf.is_empty() && dyn_buf.len() <= 384 && tail.len() <= FIELD_BLOCK_INLINE_HDRS && max_field_section_size >= tail.len().saturating_mul(max_fast_entry) {
                scratch.inline_buf[..dyn_buf.len()].copy_from_slice(dyn_buf);
                let (mut buf_len, mut hdr_i, mut sn_m, mut sv_m, mut nf_m, mut pv_m, max_rel) = (dyn_buf.len(), 0usize, 0u64, 0u64, 0u64, 0u64, base.min(ric));
                for (p, &b) in tail.iter().enumerate() {
                    let mut spill = (b & 0x80) == 0 || (b & 0x3f) == 0x3f;
                    if !spill {
                        let (idx, bit) = ((b & 0x3f) as usize, 1u64 << hdr_i);
                        if (b & 0x40) != 0 {
                            let (off, nf, vl) = STATIC.meta[idx]; let (nl, total) = ((nf & 0x7f) as usize, ((nf & 0x7f) as usize) + (vl as usize));
                            if buf_len + total > FIELD_BLOCK_INLINE_BUF { spill = true; } else {
                                copy_short_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, total);
                                scratch.inline_hdrs[hdr_i] = SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: Span { off: (buf_len + nl) as u32, len: vl as u32 } };
                                sv_m |= bit; if (nf & 0x80) != 0 { sn_m |= bit; nf_m |= bit; }
                                if idx == 1 { pv_m |= bit; }
                                buf_len += total;
                            }
                        } else {
                            let idx = idx as u64; bail_if!(idx >= base, H3Error::QpackDecompressionFailed);
                            let abs = base - 1 - idx; bail_if!(abs >= max_rel, H3Error::QpackDecompressionFailed);
                            let e = self.dynamic.arena.get_absolute_meta(abs).ok_or(H3Error::QpackDecompressionFailed)?;
                            scratch.inline_hdrs[hdr_i] = SpanHeader { name: Span { off: e.off, len: e.name_len }, value: Span { off: e.off + e.name_len, len: e.val_len } };
                            let m = (e.meta >> 28) as u64;
                            sn_m |= ((m >> 3) & 1) << hdr_i; sv_m |= ((m >> 2) & 1) << hdr_i; nf_m |= ((m >> 1) & 1) << hdr_i; pv_m |= (m & 1) << hdr_i;
                        }
                    }
                    if spill {
                        (scratch.buf_len, scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask) = (buf_len, hdr_i, sn_m, sv_m, nf_m, pv_m);
                        let used: usize = scratch.inline_hdrs[..hdr_i].iter().map(|h| (h.name.len + h.value.len) as usize + QPACK_ENTRY_OVERHEAD).sum();
                        let res = self.decode_general(&tail[p..], ric, base, used, scratch, max_field_section_size)?;
                        return Ok(self.note_decoded(res));
                    }
                    hdr_i += 1;
                }
                (scratch.buf_len, scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask) = (buf_len, hdr_i, sn_m, sv_m, nf_m, pv_m);
                return Ok(self.note_decoded(ric));
            }
            let res = self.decode_general(tail, ric, base, 0, scratch, max_field_section_size)?;
            Ok(self.note_decoded(res))
        }
        #[cold] #[inline(never)] fn decode_general(&mut self, block: &[u8], ric: u64, base: u64, mut section_size: usize, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            let mut pos = 0usize;
            while pos < block.len() {
                let b = block[pos];
                if (b & 0x80) != 0 {
                    let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? };
                    pos += n;
                    if (b & 0x40) != 0 { bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); let (nl, vl) = Self::push_packed_static(idx as usize, scratch); Self::account_size(&mut section_size, nl, vl, max_field_section_size)?; }
                    else { let (padded, off, total, nl, meta) = self.dynamic.get_relative_padded(base, idx, ric).ok_or(H3Error::QpackDecompressionFailed)?; Self::account_size(&mut section_size, nl, total - nl, max_field_section_size)?; scratch.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta)); }
                } else if (b & 0x50) == 0x50 {
                    let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? };
                    pos += n1; bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                    let (off, nf, _) = STATIC.meta[idx as usize];
                    let flags = if (nf & 0x80) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 };
                    pos += Self::decode_named_literal_padded(&STATIC.blob, (off as usize, (nf & 0x7f) as usize), flags, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
                } else if (b & 0x60) == 0x20 {
                    let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                    let (name_span, n1, nflags) = scratch.decode_str_general::<3, 0x08>(&block[pos..], rem_budget)?; pos += n1;
                    let (value_span, n2, vflags) = scratch.decode_str_general::<7, 0x80>(&block[pos..], rem_budget.saturating_sub(name_span.len as usize))?; pos += n2;
                    section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                    let flags = if (nflags & HF_NAME) != 0 { PROV_VALID_NAME } else { 0 } | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 } | if (b & 0x10) != 0 { PROV_NEVER_INDEXED } else { 0 };
                    scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, flags);
                } else { pos += self.decode_post_base_or_dyn_literal(&block[pos..], base, ric, scratch, &mut section_size, max_field_section_size)?; }
            }
            Ok(ric)
        }
        #[inline(always)] fn decode_named_literal_padded(src_padded: &[u8], (src_off, nl): (usize, usize), flags: u8, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
            let base_cost = section_size.saturating_add(nl).saturating_add(QPACK_ENTRY_OVERHEAD);
            let name_span = scratch.append_bytes_padded(src_padded, src_off, nl);
            let (value_span, n, vflags) = scratch.decode_str_general::<7, 0x80>(rest, max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?)?;
            *section_size = base_cost + (value_span.len as usize);
            scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, flags | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 });
            Ok(n)
        }
        #[inline(always)] fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> {
            *section_size = section_size.saturating_add(name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD));
            bail_if!(*section_size > max_size, H3Error::FieldSectionTooLarge); Ok(())
        }
    }
}

compact_items! {
    const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256; const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4; const INLINE_SECTION_REFS: usize = 8;
    #[derive(Clone, Debug)] struct SectionRef { ric: u64, inline_refs: [u64; INLINE_SECTION_REFS], inline_len: u8, extra_refs: Vec<u64> }
    #[derive(Clone, Debug, Default)] struct StreamRefState { first: Option<SectionRef>, more: VecDeque<SectionRef>, max_ric: u64 }
    impl SectionRef {
        #[inline(always)] fn new(ric: u64) -> Self { Self { ric, inline_refs: [0; INLINE_SECTION_REFS], inline_len: 0, extra_refs: Vec::new() } }
        #[inline(always)] fn push(&mut self, abs: u64) { let len = self.inline_len as usize; if len < INLINE_SECTION_REFS { self.inline_refs[len] = abs; self.inline_len = (len + 1) as u8; } else { self.extra_refs.push(abs); } }
        #[inline(always)] fn release_all(self, dynamic: &mut QpackDynamicTable) { for &abs in &self.inline_refs[..self.inline_len as usize] { dynamic.release_ref(abs); } for abs in self.extra_refs { dynamic.release_ref(abs); } }
    }
    impl StreamRefState {
        #[inline(always)] fn len(&self) -> usize { usize::from(self.first.is_some()) + self.more.len() }
        #[inline(always)] fn is_empty(&self) -> bool { self.first.is_none() }
        #[inline(always)] fn push_back(&mut self, sec: SectionRef) { if self.first.is_none() { self.first = Some(sec); } else { self.more.push_back(sec); } }
        #[inline(always)] fn pop_front(&mut self) -> Option<SectionRef> { let sec = self.first.take()?; if !self.more.is_empty() { self.first = self.more.pop_front(); } Some(sec) }
        #[inline(always)] fn recompute_max_ric(&self) -> u64 { self.more.iter().fold(self.first.as_ref().map_or(0, |s| s.ric), |m, s| m.max(s.ric)) }
    }
    #[inline(always)] fn is_sensitive_header(name: &[u8]) -> bool { match name.len() { 6 => name.eq_ignore_ascii_case(b"cookie"), 10 => name.eq_ignore_ascii_case(b"set-cookie"), 13 => name.eq_ignore_ascii_case(b"authorization"), 19 => name.eq_ignore_ascii_case(b"proxy-authorization"), _ => false } }
    #[inline(always)] fn default_indexing_mode(name: &[u8]) -> IndexingMode { if is_sensitive_header(name) { IndexingMode::NeverIndexed } else { IndexingMode::Indexed } }
    #[inline(always)] fn encode_qpack_str(input: &[u8], prefix_bits: u8, h_bit: u8, prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
        let mask = ((1u16 << prefix_bits) - 1) as usize;
        if input.len() <= 128 {
            let mut tmp = [0u8; 130];
            if use_huffman && input.len() > 1 {
                if let Some(len) = shared_huff::huffman_encode_into_slice(input, &mut tmp[2..2 + input.len() - 1]) {
                    let pfx = prefix | h_bit;
                    if len < mask { tmp[1] = pfx | (len as u8); out.extend_from_slice(&tmp[1..2 + len]); } else { (tmp[0], tmp[1]) = (pfx | (mask as u8), (len - mask) as u8); out.extend_from_slice(&tmp[..2 + len]); }
                    return;
                }
            }
            out.reserve(2 + input.len());
            if input.len() < mask { out.push(prefix | (input.len() as u8)); } else { out.extend_from_slice(&[prefix | (mask as u8), (input.len() - mask) as u8]); }
            out.extend_from_slice(input); return;
        }
        encode_string_prefixed(input, prefix_bits, h_bit, prefix, use_huffman, out);
    }
    #[inline(always)] fn emit_indexed_6bit(val: u64, prefix: u8, out: &mut Vec<u8>) { if val < 63 { out.push(prefix | (val as u8)); } else { encode_prefixed_int(val, 6, prefix, out); } }
    #[inline(always)] fn emit_ric_and_zero_delta(ric: u64, max_cap: usize, out: &mut Vec<u8>) { let enc_ric = encode_required_insert_count(ric, max_cap); if enc_ric < 255 { out.push(enc_ric as u8); } else { encode_prefixed_int(enc_ric, 8, 0x00, out); } out.push(0x00); }
    /// RFC 9204 QPACK encoder supporting static/dynamic tables, O(1) KRC/blocked-stream gating,
    /// bounded reference tracking, decoder-stream feedback, `Duplicate`, per-header [`IndexingMode`], and Huffman compression.
    #[derive(Clone, Debug)] pub struct QpackEncoder {
        dynamic: QpackDynamicTable, use_huffman: bool, capacity_announced: bool, has_sensitive_dynamic: bool, known_received_count: u64, max_blocked_streams: u64,
        max_tracked_sections: usize, total_unacked_sections: usize, stream_refs: IntMap<StreamRefState>, blocked_streams_count: u64, ric_buckets: BTreeMap<u64, u64>,
    }
}

impl QpackEncoder {
    pub_getters! {
        "Returns a reference to the encoder's [`QpackDynamicTable`]." => pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic };
        "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." => pub const fn known_received_count(&self) -> u64 { self.known_received_count };
        "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit." => pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams };
        "Returns the configured maximum total unacknowledged sections tracked across streams." => pub const fn max_tracked_sections(&self) -> usize { self.max_tracked_sections };
        "Returns the total number of unacknowledged field sections currently tracked across all streams." => pub const fn unacked_section_count(&self) -> usize { self.total_unacked_sections };
        "Returns `true` if any unacknowledged field sections are currently tracked." => pub const fn has_tracked_sections(&self) -> bool { self.total_unacked_sections > 0 };
        "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)." => pub const fn potentially_blocked_stream_count(&self) -> u64 { self.blocked_streams_count };
    }
    pub_getters! {
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." => pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(None, headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." => pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { self.encode_inner(Some(stream_id), headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
    }
    compact_items! {
        /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
        #[inline] pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self { Self { dynamic: QpackDynamicTable::new(max_table_capacity), use_huffman, capacity_announced: max_table_capacity == 0, has_sensitive_dynamic: false, known_received_count: 0, max_blocked_streams: u64::MAX, max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS, total_unacked_sections: 0, stream_refs: IntMap::new(), blocked_streams_count: 0, ric_buckets: BTreeMap::new() } }
        #[inline] fn ensure_capacity_announced(&mut self, encoder_stream_out: &mut Vec<u8>) { if !self.capacity_announced && self.dynamic.capacity() > 0 { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, encoder_stream_out); self.capacity_announced = true; } }
        /// Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries).
        pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
            if self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity { if let Some(out) = encoder_stream_out { self.ensure_capacity_announced(out); } return; }
            let prev_max = self.dynamic.max_capacity; self.dynamic.max_capacity = max_capacity; if self.dynamic.set_capacity(max_capacity).is_err() { self.dynamic.max_capacity = prev_max; return; }
            if let Some(out) = encoder_stream_out { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(max_capacity as u64), self.use_huffman, out); self.capacity_announced = true; } else { self.capacity_announced = max_capacity == 0; }
        }
        /// Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx`.
        pub fn duplicate(&mut self, abs_idx: u64, encoder_stream_out: &mut Vec<u8>) -> Result<u64, H3Error> {
            let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?;
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            bail_if!(entry_size > self.dynamic.capacity() || self.dynamic.would_evict(entry_size, abs_idx), H3Error::QpackEncoderStreamError);
            let rel_idx = self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?;
            self.ensure_capacity_announced(encoder_stream_out); let new_abs = self.dynamic.insert_from_self(rel_idx, None)?;
            encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, encoder_stream_out); Ok(new_abs)
        }
        /// Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating.
        #[inline] pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) { self.max_blocked_streams = max_blocked_streams; }
        /// Configures the maximum total unacknowledged field sections tracked in `stream_refs` before falling back to `RIC = 0`.
        #[inline] pub fn set_max_tracked_sections(&mut self, max_tracked_sections: usize) { self.max_tracked_sections = max_tracked_sections; }
        #[inline] fn update_blocked_bucket(&mut self, old_max: u64, new_max: u64) {
            let krc = self.known_received_count;
            if old_max > krc { self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1); if let Some(c) = self.ric_buckets.get_mut(&old_max) { *c -= 1; if *c == 0 { self.ric_buckets.remove(&old_max); } } }
            if new_max > krc { self.blocked_streams_count += 1; *self.ric_buckets.entry(new_max).or_insert(0) += 1; }
        }
        #[inline] fn advance_krc(&mut self, new_krc: u64) {
            if new_krc <= self.known_received_count { return; }
            self.known_received_count = new_krc;
            while self.blocked_streams_count > 0 { let Some(entry) = self.ric_buckets.first_entry() else { break }; if *entry.key() > new_krc { break; } self.blocked_streams_count = self.blocked_streams_count.saturating_sub(entry.remove()); }
        }
        #[inline] fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) {
            let (old_max, new_max) = { let st = self.stream_refs.get_or_insert_with(sid, StreamRefState::default); let om = st.max_ric; st.push_back(sec); st.max_ric = om.max(ric); (om, st.max_ric) };
            if new_max != old_max { self.update_blocked_bucket(old_max, new_max); } self.total_unacked_sections += 1;
        }
        /// Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream in O(1).
        pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
            match inst {
                QpackDecoderInstruction::SectionAck(stream_id) => {
                    let (sec, old_max, new_max, remove_stream) = { let st = self.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?; let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?; let (om, nm) = (st.max_ric, st.recompute_max_ric()); st.max_ric = nm; (sec, om, nm, st.is_empty()) };
                    if remove_stream { self.stream_refs.remove(stream_id); } self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
                    if old_max != new_max { self.update_blocked_bucket(old_max, new_max); } let ric = sec.ric; sec.release_all(&mut self.dynamic); self.advance_krc(ric);
                }
                QpackDecoderInstruction::StreamCancellation(stream_id) => if let Some(st) = self.stream_refs.remove(stream_id) {
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.len()); if st.max_ric > 0 { self.update_blocked_bucket(st.max_ric, 0); }
                    if let Some(sec) = st.first { sec.release_all(&mut self.dynamic); } for sec in st.more { sec.release_all(&mut self.dynamic); }
                },
                QpackDecoderInstruction::InsertCountIncrement(inc) => { bail_if!(inc == 0, H3Error::QpackDecoderStreamError); let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?; bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError); self.advance_krc(next); }
            }
            Ok(())
        }
        /// Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed.
        pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst)) }
        /// Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`.
        #[inline] pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
            if encoder_stream_out.is_none() && !self.dynamic.is_empty() && headers.len() <= 16 && self.max_blocked_streams == u64::MAX && self.try_encode_warm_indexed_inner(None, headers, field_section_out) { return; }
            self.encode_inner(None, headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out);
        }
        /// Encodes `headers` for `stream_id` with dynamic-table reference tracking so referenced entries are not evicted until acknowledged.
        #[inline] pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
            if encoder_stream_out.is_none() && !self.dynamic.is_empty() && headers.len() <= 16 && self.total_unacked_sections < self.max_tracked_sections && self.try_encode_warm_indexed_inner(Some(stream_id), headers, field_section_out) { return; }
            self.encode_inner(Some(stream_id), headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out);
        }
        #[inline(always)] fn try_encode_warm_indexed_inner(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>) -> bool {
            let max_ref_abs = if let Some(sid) = stream_id {
                let existing_st = self.stream_refs.get(sid); if existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) { return false; }
                if self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (existing_st.is_some_and(|st| st.max_ric > self.known_received_count) || self.blocked_streams_count < self.max_blocked_streams)) { u64::MAX } else { self.known_received_count }
            } else { u64::MAX };
            const STATIC_BIT: u64 = 1u64 << 63;
            let (mut plans, mut ric, check_sens) = ([0u64; 16], 0u64, self.has_sensitive_dynamic);
            for (slot, &(name, value)) in plans[..headers.len()].iter_mut().zip(headers) {
                if let Some((s, true)) = static_lookup(name, value) { if s == 5 || s == 14 { return false; } *slot = STATIC_BIT | (s as u64); }
                else if check_sens && is_sensitive_header(name) { return false; }
                else if let Some(abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) { ric = ric.max(abs + 1); *slot = abs; }
                else { return false; }
            }
            if let Some(sid) = stream_id.filter(|_| ric > 0) {
                let mut sec = SectionRef::new(ric); for &p in &plans[..headers.len()] { if (p & STATIC_BIT) == 0 { self.dynamic.add_ref(p); sec.push(p); } }
                self.record_section_refs(sid, ric, sec);
            }
            field_section_out.reserve(headers.len() * 2 + 4); emit_ric_and_zero_delta(ric, self.dynamic.max_capacity(), field_section_out);
            for &p in &plans[..headers.len()] { if (p & STATIC_BIT) != 0 { emit_indexed_6bit(p & !STATIC_BIT, 0xc0, field_section_out); } else { emit_indexed_6bit(ric - p - 1, 0x80, field_section_out); } }
            true
        }
        #[inline] fn encode_static_only<'a, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>>(&self, headers: I, hdr_len: usize, field_section_out: &mut Vec<u8>) {
            field_section_out.reserve(hdr_len * 16 + 2); field_section_out.extend_from_slice(&[0x00, 0x00]);
            for (name, value, mode) in headers {
                let never = mode == IndexingMode::NeverIndexed;
                match static_lookup(name, value) {
                    Some((s_idx, true)) if mode == IndexingMode::Indexed => emit_indexed_6bit(s_idx as u64, 0xc0, field_section_out),
                    Some((s_idx, _)) => { encode_prefixed_int(s_idx as u64, 4, if never { 0x70 } else { 0x50 }, field_section_out); encode_qpack_str(value, 7, 0x80, 0x00, self.use_huffman, field_section_out); }
                    None => { encode_qpack_str(name, 3, 0x08, if never { 0x30 } else { 0x20 }, self.use_huffman, field_section_out); encode_qpack_str(value, 7, 0x80, 0x00, self.use_huffman, field_section_out); }
                }
            }
        }
        #[inline] fn encode_inner<'a, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(&mut self, stream_id: Option<u64>, headers: I, hdr_len: usize, field_section_out: &mut Vec<u8>, mut encoder_stream_out: Option<&mut Vec<u8>>) {
            let tracking_full = stream_id.is_some_and(|sid| self.total_unacked_sections >= self.max_tracked_sections || self.stream_refs.get(sid).is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
            let can_insert = !tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
            if tracking_full || (!can_insert && self.dynamic.insert_count() == 0) { self.encode_static_only(headers, hdr_len, field_section_out); return; }
            let can_block = self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (stream_id.is_some_and(|sid| self.stream_refs.get(sid).is_some_and(|st| st.max_ric > self.known_received_count)) || self.blocked_streams_count < self.max_blocked_streams));
            let max_ref_abs = if can_block { u64::MAX } else { self.known_received_count };
            if !can_insert && max_ref_abs <= self.dynamic.dropped_count() { self.encode_static_only(headers, hdr_len, field_section_out); return; }
            const TAG_SHIFT: u32 = 60; const NEVER_BIT: u64 = 1u64 << 59; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let (mut stack_plan, mut heap_plan) = ([0u64; 16], Vec::new());
            let plans: &mut [u64] = if hdr_len <= stack_plan.len() { &mut stack_plan[..hdr_len] } else { heap_plan.resize(hdr_len, 0); &mut heap_plan };
            let (mut ric, mut min_ref) = (0u64, u64::MAX);
            for (slot, (name, value, mode)) in plans.iter_mut().zip(headers.clone()) {
                let static_hit = static_lookup(name, value);
                if mode == IndexingMode::Indexed {
                    if let Some((s, true)) = static_hit { *slot = (1 << TAG_SHIFT) | (s as u64); continue; }
                    if let Some(mut abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) {
                        if can_insert && self.dynamic.is_draining(abs) { let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD); if esz * 2 <= self.dynamic.capacity() && !self.dynamic.would_evict(esz, min_ref.min(abs)) { if let Some(enc_out) = encoder_stream_out.as_deref_mut() { if let Ok(na) = self.duplicate(abs, enc_out) { if na < max_ref_abs { abs = na; } } } } }
                        (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue;
                    }
                }
                if mode != IndexingMode::Indexed || !can_insert {
                    let nf = if mode == IndexingMode::NeverIndexed { NEVER_BIT } else { 0 };
                    *slot = if let Some((s, _)) = static_hit { (3 << TAG_SHIFT) | nf | (s as u64) } else if let Some(abs) = self.dynamic.find_name_fast(name, max_ref_abs) { (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs)); (4 << TAG_SHIFT) | nf | abs } else { nf };
                    continue;
                }
                let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                if entry_size <= self.dynamic.capacity() && !self.dynamic.would_evict(entry_size, min_ref) {
                    let dyn_name_rel = if static_hit.is_none() { self.dynamic.find_name_fast(name, u64::MAX).filter(|&na| !self.dynamic.would_evict(entry_size, na)).and_then(|na| self.dynamic.insert_count().checked_sub(na + 1)) } else { None };
                    if let Ok(abs) = self.dynamic.insert_unvalidated(name, value) {
                        if is_sensitive_header(name) { self.has_sensitive_dynamic = true; }
                        if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                            if !self.capacity_announced { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, enc_out); self.capacity_announced = true; }
                            if let Some((s, _)) = static_hit { encode_prefixed_int(s as u64, 6, 0xc0, enc_out); } else if let Some(rel) = dyn_name_rel { encode_prefixed_int(rel, 6, 0x80, enc_out); } else { encode_qpack_str(name, 5, 0x20, 0x40, self.use_huffman, enc_out); }
                            encode_qpack_str(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                        }
                        if abs < max_ref_abs { (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue; }
                    }
                }
                if let Some((s, _)) = static_hit { *slot = (3 << TAG_SHIFT) | (s as u64); }
            }
            if let Some(sid) = stream_id.filter(|_| ric > 0) { let mut sec = SectionRef::new(ric); for &p in plans.iter() { if matches!(p >> TAG_SHIFT, 2 | 4) { let abs = p & VAL_MASK; self.dynamic.add_ref(abs); sec.push(abs); } } self.record_section_refs(sid, ric, sec); }
            field_section_out.reserve(hdr_len * 2 + 4); emit_ric_and_zero_delta(ric, self.dynamic.max_capacity(), field_section_out);
            for (&plan, (name, value, _)) in plans.iter().zip(headers) {
                let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
                match plan >> TAG_SHIFT {
                    1 => emit_indexed_6bit(val, 0xc0, field_section_out), 2 => emit_indexed_6bit(ric - val - 1, 0x80, field_section_out),
                    tag => { match tag { 3 => encode_prefixed_int(val, 4, if never { 0x70 } else { 0x50 }, field_section_out), 4 => encode_prefixed_int(ric - val - 1, 4, if never { 0x60 } else { 0x40 }, field_section_out), _ => encode_qpack_str(name, 3, 0x08, if never { 0x30 } else { 0x20 }, self.use_huffman, field_section_out) } encode_qpack_str(value, 7, 0x80, 0x00, self.use_huffman, field_section_out); }
                }
            }
        }
    }
}
