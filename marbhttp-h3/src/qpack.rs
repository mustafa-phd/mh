//! RFC 9204 QPACK header compression codec (99-entry static table, shared flat-arena dynamic table,
//! O(1) hash indexing, O(1) RIC-bucketed blocked-stream wakeup, encoder/decoder stream instructions,
//! KRC gating, bounded tracking, and zero-copy [`QpackScratch`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::binary_http::{
    copy_short_padded, decode_string_prefixed as shared_decode_string, encode_string_prefixed, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value,
    is_valid_strict_pchar, DynamicArena, IntMap, StringCodecError, TwoWayIndex, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED,
    PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
};
use marbhttp_header_secure::huffman::{self as shared_huff, HUFF_FLAG_CLEAN_NAME as HF_NAME, HUFF_FLAG_CLEAN_PCHAR as HF_PCHAR, HUFF_FLAG_CLEAN_VALUE as HF_VAL};
use marbhttp_header_secure::prefixed_int::{self, PrefixedIntError};
use marbhttp_header_secure::{parse_content_length, ByteSink, Header as SpanHeader, SliceSink, Span, TE_TOKEN_CHARS};

use crate::error::H3Error;
use crate::huffman::{huffman_decode, map_huff_err};

pub_consts! {
    "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
}

compact_items! {
    const SAFE_STATIC_NAME_BIT: u32 = 1u32 << 31; const SAFE_VAL_BIT: u32 = 1u32 << 30; const SAFE_NON_FORBIDDEN_BIT: u32 = 1u32 << 29; const SAFE_PCHAR_BIT: u32 = 1u32 << 28;
    const SAFE_META_MASK: u32 = SAFE_STATIC_NAME_BIT | SAFE_VAL_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_PCHAR_BIT; const REF_COUNT_MASK: u32 = (1u32 << 28) - 1;
    const HUFF_CC_NOT_NAME: u32 = 1 << 12; const HUFF_CC_NOT_PCHAR: u32 = 1 << 13; const HUFF_CC_OWS: u32 = 1 << 14;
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
    #[inline(never)] fn huff_decode_fast_13(raw: &[u8], dst: &mut [u8]) -> u64 {
        let rlen = raw.len();
        if rlen == 0 { return (HF_VAL | HF_PCHAR) as u64; }
        let (mut bit_pos, mut out_pos, mut cc) = (0usize, 0usize, 0u32);
        while (bit_pos >> 3) + 8 <= rlen {
            let Some(out_win) = dst.get_mut(out_pos..out_pos + 8) else { return u64::MAX; };
            let (bp, sh) = (bit_pos >> 3, (bit_pos & 7) as u32);
            let b0 = u64::from_be_bytes(*raw[bp..bp + 8].first_chunk::<8>().unwrap()) << sh;
            let e0 = FAST_HUFF[(b0 >> 51) as usize];
            let s1 = (e0 >> 3) & 0x18;
            let b1 = b0.wrapping_shl(e0);
            let e1 = FAST_HUFF[(b1 >> 51) as usize];
            let s2 = s1 + ((e1 >> 3) & 0x18);
            let b2 = b1.wrapping_shl(e1);
            let e2 = FAST_HUFF[(b2 >> 51) as usize];
            let s3 = s2 + ((e2 >> 3) & 0x18);
            let b3 = b2.wrapping_shl(e2);
            let e3 = FAST_HUFF[(b3 >> 51) as usize];
            if e3 == 0 { return u64::MAX; }
            let packed = ((e0 >> 16) as u64) | (((e1 >> 16) as u64) << s1) | (((e2 >> 16) as u64) << s2) | (((e3 >> 16) as u64) << s3);
            out_win.copy_from_slice(&packed.to_le_bytes());
            out_pos += ((s3 >> 3) + ((e3 >> 6) & 3)) as usize;
            cc |= e0 | e1 | e2 | e3;
            bit_pos += (e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) & 63) as usize;
        }
        let (mut avail, mut bits) = ((rlen * 8 - bit_pos) as u32, 0u64);
        if avail > 0 {
            bits = if let Some(last8) = raw.last_chunk::<8>() { u64::from_be_bytes(*last8) << (64 - avail) }
            else {
                let tail = &raw[bit_pos >> 3..];
                let mut b = 0u64;
                for (i, &x) in tail.iter().enumerate() { b |= (x as u64) << (56 - (i as u32) * 8); }
                b << (bit_pos & 7)
            };
        }
        while avail >= 26 {
            let Some(w) = dst.get_mut(out_pos..out_pos + 4) else { return u64::MAX; };
            let e0 = FAST_HUFF[(bits >> 51) as usize];
            let b1 = bits.wrapping_shl(e0);
            let e1 = FAST_HUFF[(b1 >> 51) as usize];
            if e1 == 0 { return u64::MAX; }
            let s1 = (e0 >> 3) & 0x18;
            let p = (e0 >> 16) | ((e1 >> 16) << s1);
            w.copy_from_slice(&p.to_le_bytes());
            out_pos += ((s1 >> 3) + ((e1 >> 6) & 3)) as usize;
            cc |= e0 | e1; bits = b1.wrapping_shl(e1); avail -= e0.wrapping_add(e1) & 63;
        }
        while avail >= 13 {
            let Some(w) = dst.get_mut(out_pos..out_pos + 2) else { return u64::MAX; };
            let e = FAST_HUFF[(bits >> 51) as usize];
            if e == 0 { return u64::MAX; }
            w.copy_from_slice(&((e >> 16) as u16).to_le_bytes());
            out_pos += ((e >> 6) & 3) as usize;
            cc |= e; bits = bits.wrapping_shl(e); avail -= e & 63;
        }
        while avail >= 5 {
            let e = FAST_HUFF[(bits >> 51) as usize];
            let (lt, l0) = (e & 63, (e >> 8) & 0xF);
            if lt != 0 && lt <= avail {
                let Some(w) = dst.get_mut(out_pos..out_pos + 2) else { return u64::MAX; };
                w.copy_from_slice(&((e >> 16) as u16).to_le_bytes());
                out_pos += ((e >> 6) & 3) as usize;
                cc |= e; bits <<= lt; avail -= lt;
            } else if l0 != 0 && l0 <= avail {
                let Some(slot) = dst.get_mut(out_pos) else { return u64::MAX; };
                let s0 = (e >> 16) as u8;
                *slot = s0;
                out_pos += 1;
                cc |= huff_cc(s0); bits <<= l0; avail -= l0;
            } else { break; }
        }
        if avail > 7 || (bits | (u64::MAX >> avail)) != u64::MAX { return u64::MAX; }
        let (clean_v, clean_n, clean_p) = ((cc & HUFF_CC_OWS) == 0 || out_pos == 0 || (dst[0] != b' ' && dst[out_pos - 1] != b' '), out_pos > 0 && (cc & HUFF_CC_NOT_NAME) == 0, (cc & HUFF_CC_NOT_PCHAR) == 0);
        ((out_pos as u64) << 8) | (u64::from(clean_v) | (u64::from(clean_n) << 1) | (u64::from(clean_p) << 2))
    }
    #[cold] #[inline(never)] fn huff_decode_slow_fallback(input: &[u8], dst: &mut [u8]) -> Result<(usize, u8), H3Error> { shared_huff::huffman_decode_into_slice_checked(input, dst).map_err(map_huff_err) }
    #[inline(always)] fn huff_decode_fast(input: &[u8], dst_padded: &mut [u8], max_cap: usize) -> Result<(usize, u8), H3Error> {
        let r = huff_decode_fast_13(input, dst_padded);
        if r != u64::MAX {
            let n = (r >> 8) as usize;
            if n <= max_cap { return Ok((n, r as u8)); }
        }
        huff_decode_slow_fallback(input, &mut dst_padded[..max_cap])
    }
    #[inline(always)] fn copy_32_padded(dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], doff: usize, src: &[u8], soff: usize, len: usize) {
        if len <= 32 {
            let a: [u8; 32] = *src[soff..soff + 32].first_chunk::<32>().unwrap();
            dst[doff..doff + 32].copy_from_slice(&a);
        } else {
            copy_short_padded(dst, doff, src, soff, len);
        }
    }
    #[inline(always)] fn split_qpack_str(buf: &[u8], prefix_bits: u8, h_bit: u8) -> Result<(&[u8], usize, bool), H3Error> {
        let &first = buf.first().ok_or(H3Error::QpackDecompressionFailed)?;
        let (mask, low) = ((1u8 << prefix_bits) - 1, first & ((1u8 << prefix_bits) - 1));
        let (len, int_len) = if low < mask { (low as usize, 1) } else if buf.len() >= 2 && buf[1] < 0x80 { ((mask as usize) + (buf[1] as usize), 2) } else { let (v, n) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e })?; (usize::try_from(v).map_err(|_| H3Error::FieldSectionTooLarge)?, n) };
        let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?;
        bail_if!(buf.len() < end, H3Error::QpackDecompressionFailed);
        Ok((&buf[int_len..end], end, (first & h_bit) != 0))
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
    const SM_REG: u8 = 1 << 7; const SM_PCHAR: u8 = 1 << 6; const SM_KIND_MASK: u8 = 0x07;
    const SM_KIND_REG: u8 = 0; const SM_KIND_METHOD: u8 = 1; const SM_KIND_SCHEME: u8 = 2; const SM_KIND_AUTHORITY: u8 = 3; const SM_KIND_PATH: u8 = 4; const SM_KIND_CL: u8 = 5; const SM_KIND_OTHER_PSEUDO: u8 = 6;
    struct StaticData { blob: [u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], meta: [(u16, u8, u8, u8); 99], spans: [SpanHeader; 99], regular_mask_lo: u64, exact_ht: [u8; 256], name_ht: [u8; 256] }
    #[inline(always)] const fn const_eq(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } let mut i = 0; while i < a.len() { if a[i] != b[i] { return false; } i += 1; } true }
    const STATIC: StaticData = {
        let z = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
        let (mut blob, mut meta, mut spans, mut regular_mask_lo, mut exact_ht, mut name_ht, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8, 0u8); 99], [z; 99], 0u64, [0u8; 256], [0u8; 256], 0usize, 0usize);
        while i < QPACK_STATIC_TABLE.len() {
            let (n, v) = QPACK_STATIC_TABLE[i];
            assert!(!const_eq(n, b"connection") && !const_eq(n, b"upgrade") && !const_eq(n, b"keep-alive") && !const_eq(n, b"proxy-connection") && !const_eq(n, b"transfer-encoding") && !const_eq(n, b"te"));
            assert!(v.is_empty() || (!matches!(v[0], b' ' | b'\t') && !matches!(v[v.len() - 1], b' ' | b'\t')));
            let (start, mut j) = (off, 0);
            while j < n.len() { blob[off] = n[j]; off += 1; j += 1; }
            j = 0; while j < v.len() { blob[off] = v[j]; off += 1; j += 1; }
            let is_reg = n[0] != b':';
            if is_reg && i < 64 { regular_mask_lo |= 1u64 << i; }
            let flags = if is_reg {
                SM_REG | if const_eq(n, b"content-length") { SM_KIND_CL } else { SM_KIND_REG }
            } else if const_eq(n, b":authority") { SM_KIND_AUTHORITY }
            else if const_eq(n, b":path") { SM_KIND_PATH | SM_PCHAR }
            else if const_eq(n, b":scheme") { SM_KIND_SCHEME }
            else if const_eq(n, b":method") && !const_eq(v, b"CONNECT") { SM_KIND_METHOD }
            else { SM_KIND_OTHER_PSEUDO };
            meta[i] = (start as u16, n.len() as u8, v.len() as u8, flags);
            spans[i] = SpanHeader { name: Span { off: start as u32, len: n.len() as u32 }, value: Span { off: (start + n.len()) as u32, len: v.len() as u32 } };
            let mut h_ex = (fast_hash_pair(n, v) >> 56) as usize;
            while exact_ht[h_ex] != 0 { h_ex = (h_ex + 1) & 255; }
            exact_ht[h_ex] = (i + 1) as u8;
            let mut h_nm = (fast_hash_slice(n) >> 56) as usize;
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
        let mut h_nm = (fast_hash_slice(name) >> 56) as usize;
        let (first_idx, multi) = loop {
            let slot = STATIC.name_ht[h_nm]; if slot == 0 { return None; }
            let idx = ((slot & 0x7f) - 1) as usize;
            let (sn, sv) = QPACK_STATIC_TABLE[idx];
            if sn == name { if sv == value { return Some((idx, true)); } break (idx, (slot & 0x80) != 0); }
            h_nm = (h_nm + 1) & 255;
        };
        if !multi { return Some((first_idx, false)); }
        let mut h_ex = (fast_hash_pair(name, value) >> 56) as usize;
        loop {
            let slot = STATIC.exact_ht[h_ex]; if slot == 0 { return Some((first_idx, false)); }
            let idx = (slot - 1) as usize;
            if QPACK_STATIC_TABLE[idx] == (name, value) { return Some((idx, true)); }
            h_ex = (h_ex + 1) & 255;
        }
    }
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
            huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
            Ok(Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 })
        }
        #[inline] fn decode_str_general<const PREFIX_BITS: u8, const H_BIT: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H3Error> {
            let (raw, end, is_huff) = split_qpack_str(buf, PREFIX_BITS, H_BIT)?;
            if !is_huff { bail_if!(raw.len() > max_add, H3Error::FieldSectionTooLarge); return Ok((self.append_bytes(raw), end, 0)); }
            if self.heap_buf.is_empty() {
                let (start, max_possible) = (self.buf_len, raw.len().saturating_mul(8) / 5);
                if max_possible <= max_add && start + max_possible <= FIELD_BLOCK_INLINE_BUF {
                    let (n, flags) = huff_decode_fast(raw, &mut self.inline_buf[start..], FIELD_BLOCK_INLINE_BUF - start)?;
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
            let content_length = if f.has_cl { Some(parse_content_length(f.cl.as_slice(buf)).filter(|&v| v <= cfg.max_content_length)?) } else { None };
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
    /// Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
    #[inline(always)] pub fn encode_prefixed_int_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), H3Error> { prefixed_int::encode_into(value, prefix_bits, first_byte_prefix, out).map_err(H3Error::from) }
    /// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`.
    #[inline(always)] pub fn encode_prefixed_int(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { prefixed_int::encode(value, prefix_bits, first_byte_prefix, out); }
    #[inline] fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
        shared_decode_string(buf, prefix_bits, h_bit_mask, out, max_out_len).map_err(|e| match e {
            StringCodecError::Incomplete => H3Error::Incomplete, StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow,
            StringCodecError::TooLarge => H3Error::FieldSectionTooLarge, StringCodecError::InvalidHuffman => H3Error::InvalidHuffman,
        })
    }
    const DYN_INDEX_SETS: usize = 64;
    /// Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by shared [`DynamicArena`] and lazily allocated O(1) [`TwoWayIndex`] tables.
    #[derive(Clone, Debug)] pub struct QpackDynamicTable { arena: DynamicArena<u32>, exact_index: TwoWayIndex, name_index: TwoWayIndex, max_capacity: usize, indexed: bool }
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
        #[inline] pub const fn new(max_capacity: usize) -> Self { Self { arena: DynamicArena::new(max_capacity), exact_index: TwoWayIndex::new(DYN_INDEX_SETS), name_index: TwoWayIndex::new(DYN_INDEX_SETS), max_capacity, indexed: true } }
        #[inline] fn new_decoder(max_capacity: usize) -> Self { let mut arena = DynamicArena::new(max_capacity); arena.set_capacity(0); Self { arena, exact_index: TwoWayIndex::new(0), name_index: TwoWayIndex::new(0), max_capacity, indexed: false } }
        #[inline(always)] fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool {
            self.arena.get_absolute_meta(abs_idx).is_some_and(|e| { let (s, buf) = (e.off as usize, self.arena.buffer()); (e.name_len as usize) == name.len() && (e.val_len as usize) == value.len() && &buf[s..s + name.len()] == name && &buf[s + name.len()..s + name.len() + value.len()] == value })
        }
        #[inline(always)] fn matches_name(&self, abs_idx: u64, name: &[u8]) -> bool { self.arena.get_absolute_meta(abs_idx).is_some_and(|e| (e.name_len as usize) == name.len() && &self.arena.buffer()[e.off as usize..e.off as usize + name.len()] == name) }
        #[inline(always)] fn get_padded_abs(&self, abs: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> { if abs >= ric { return None; } let e = self.arena.get_absolute_meta(abs)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta)) }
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
            if self.indexed && self.arena.is_empty() { self.exact_index.clear(); self.name_index.clear(); }
            Ok(())
        }
        #[inline] fn index_entry(&mut self, abs_idx: u64) {
            if !self.indexed { return; }
            if let Some((name, val)) = self.arena.get_absolute(abs_idx) { let tag = abs_idx + 1; self.exact_index.insert(fast_hash_pair(name, val) as usize, tag); self.name_index.insert(fast_hash_slice(name) as usize, tag); }
        }
        #[inline] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u32) -> Result<u64, H3Error> { let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?; self.index_entry(abs); Ok(abs) }
        #[inline] fn val_meta(is_path: bool, value: &[u8]) -> u32 { (if is_valid_strict_header_value(value) { SAFE_VAL_BIT } else { 0 }) | (if is_path && is_valid_strict_pchar(value) { SAFE_PCHAR_BIT } else { 0 }) }
        /// Inserts `(name, value)` into the dynamic table, returning its absolute index.
        pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
            let meta = if is_valid_strict_header_name(name) { SAFE_STATIC_NAME_BIT | if !is_forbidden_header_name(name) && name != b"te" { SAFE_NON_FORBIDDEN_BIT } else { 0 } } else { 0 } | Self::val_meta(name == b":path", value);
            self.insert_with_meta(name, value, meta)
        }
        #[inline] fn insert_unvalidated(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> { self.insert_with_meta(name, value, 0) }
        fn insert_static_name(&mut self, name: &[u8], value: &[u8], is_safe_regular: bool, is_path: bool) -> Result<u64, H3Error> { self.insert_with_meta(name, value, if is_safe_regular { SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT } else { 0 } | Self::val_meta(is_path, value)) }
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
            let dropped = self.dropped_count(); if max_abs_exclusive <= dropped { return None; }
            for tag in self.exact_index.get(fast_hash_pair(name, value) as usize) {
                if tag == 0 { break; }
                let abs = tag - 1;
                if abs >= dropped && abs < max_abs_exclusive && self.matches_exact(abs, name, value) { return Some(abs); }
            }
            None
        }
        #[inline(always)] fn find_name_fast(&self, name: &[u8], max_abs_exclusive: u64) -> Option<u64> {
            let dropped = self.dropped_count(); if max_abs_exclusive <= dropped { return None; }
            for tag in self.name_index.get(fast_hash_slice(name) as usize) {
                if tag == 0 { break; }
                let abs = tag - 1;
                if abs >= dropped && abs < max_abs_exclusive && self.matches_name(abs, name) { return Some(abs); }
            }
            None
        }
        #[inline(always)] fn is_draining(&self, abs: u64) -> bool { let len = self.len() as u64; len >= 4 && self.size().saturating_mul(4) >= self.capacity().saturating_mul(3) && abs.saturating_sub(self.dropped_count()) < (len >> 2) }
        /// Searches resident dynamic entries in O(1) for `(name, value)`, returning `(abs_idx, exact_value_match)`.
        #[inline] pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
            if self.is_empty() { return None; }
            if !self.indexed {
                let mut name_hit = None;
                for rel in 0..self.len() {
                    let abs = self.insert_count() - 1 - rel as u64;
                    if self.matches_exact(abs, name, value) { return Some((abs, true)); }
                    if name_hit.is_none() && self.matches_name(abs, name) { name_hit = Some(abs); }
                }
                return name_hit.map(|a| (a, false));
            }
            if let Some(abs) = self.find_exact_fast(name, value, u64::MAX) { return Some((abs, true)); }
            let abs = self.find_name_fast(name, u64::MAX)?;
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
    /// Encodes a [`QpackEncoderInstruction`] into any [`ByteSink`], returning bytes written.
    pub fn encode_encoder_instruction_into<S: ByteSink + ?Sized>(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut S) -> Result<usize, H3Error> {
        crate::write_atomic(out, |out| match inst {
            QpackEncoderInstruction::SetDynamicTableCapacity(cap) => encode_prefixed_int_into(*cap, 5, 0x20, out),
            QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => { encode_prefixed_int_into(*name_index, 6, if *is_static { 0xc0 } else { 0x80 }, out)?; encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from) }
            QpackEncoderInstruction::InsertWithLiteralName { name, value } => { encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out)?; encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from) }
            QpackEncoderInstruction::Duplicate(rel_idx) => encode_prefixed_int_into(*rel_idx, 5, 0x00, out),
        })
    }
    /// Encodes a [`QpackEncoderInstruction`] into `out`.
    #[inline] pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) { let _ = encode_encoder_instruction_into(inst, use_huffman, out); }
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
    /// Encodes a [`QpackDecoderInstruction`] into any [`ByteSink`], returning bytes written.
    pub fn encode_decoder_instruction_into<S: ByteSink + ?Sized>(inst: QpackDecoderInstruction, out: &mut S) -> Result<usize, H3Error> {
        crate::write_atomic(out, |out| match inst {
            QpackDecoderInstruction::SectionAck(id) => encode_prefixed_int_into(id, 7, 0x80, out),
            QpackDecoderInstruction::StreamCancellation(id) => encode_prefixed_int_into(id, 6, 0x40, out),
            QpackDecoderInstruction::InsertCountIncrement(inc) => encode_prefixed_int_into(inc, 6, 0x00, out),
        })
    }
    /// Encodes a [`QpackDecoderInstruction`] into `out`.
    #[inline] pub fn encode_decoder_instruction(inst: QpackDecoderInstruction, out: &mut Vec<u8>) { let _ = encode_decoder_instruction_into(inst, out); }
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
        enc_name_buf: Vec<u8>, enc_val_buf: Vec<u8>,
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
            Self { dynamic: QpackDynamicTable::new_decoder(max_table_capacity), max_blocked_streams, max_blocked_bytes, blocked_bytes: 0, total_blocked_sections: 0, blocked_by_stream: IntMap::new(), waiters_by_ric: IntMap::new(), ready_list: None, ready_count: 0, acknowledged_insert_count: 0, enc_name_buf: Vec::new(), enc_val_buf: Vec::new() }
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
        #[inline] fn decode_enc_str<'a>(buf: &'a [u8], prefix_bits: u8, h_bit: u8, max_str: usize, scratch: &'a mut Vec<u8>) -> Result<(&'a [u8], usize), H3Error> {
            let &first = buf.first().ok_or(H3Error::Incomplete)?;
            let (raw_len, int_len) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::Incomplete } else { H3Error::QpackEncoderStreamError })?;
            let raw_len = usize::try_from(raw_len).map_err(|_| H3Error::QpackEncoderStreamError)?;
            let is_huff = (first & h_bit) != 0;
            if !is_huff {
                bail_if!(raw_len > max_str, H3Error::QpackEncoderStreamError);
                let end = int_len.checked_add(raw_len).ok_or(H3Error::QpackEncoderStreamError)?;
                bail_if!(buf.len() < end, H3Error::Incomplete);
                return Ok((&buf[int_len..end], end));
            }
            let end = int_len.checked_add(raw_len).ok_or(H3Error::QpackEncoderStreamError)?;
            bail_if!(buf.len() < end, H3Error::Incomplete);
            scratch.clear();
            huffman_decode(&buf[int_len..end], scratch, max_str).map_err(|_| H3Error::QpackEncoderStreamError)?;
            Ok((scratch.as_slice(), end))
        }
        /// Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed.
        pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
            let (mut pos, max_str) = (0, self.dynamic.max_capacity());
            while pos < buf.len() {
                let cur = &buf[pos..];
                let first = cur[0];
                if (first & 0x80) != 0 {
                    let (name_index, n1) = match decode_prefixed_int(cur, 6) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(_) => return Err(H3Error::QpackEncoderStreamError) };
                    let (val_slice, n2) = match Self::decode_enc_str(&cur[n1..], 7, 0x80, max_str, &mut self.enc_val_buf) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(e) => return Err(e) };
                    if (first & 0x40) != 0 {
                        let idx = usize::try_from(name_index).ok().filter(|&i| i < QPACK_STATIC_TABLE.len()).ok_or(H3Error::QpackEncoderStreamError)?;
                        let flags = STATIC.meta[idx].3;
                        self.dynamic.insert_static_name(QPACK_STATIC_TABLE[idx].0, val_slice, (flags & SM_REG) != 0, (flags & SM_KIND_MASK) == SM_KIND_PATH)?;
                    } else {
                        self.dynamic.insert_from_self(name_index, Some(val_slice))?;
                    }
                    self.wake_for_insert_count(self.dynamic.insert_count());
                    pos += n1 + n2;
                } else if (first & 0x40) != 0 {
                    let (name_slice, n1) = match Self::decode_enc_str(cur, 5, 0x20, max_str, &mut self.enc_name_buf) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(e) => return Err(e) };
                    let (val_slice, n2) = match Self::decode_enc_str(&cur[n1..], 7, 0x80, max_str, &mut self.enc_val_buf) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(e) => return Err(e) };
                    self.dynamic.insert(name_slice, val_slice)?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
                    pos += n1 + n2;
                } else if (first & 0x20) != 0 {
                    let (cap, n) = match decode_prefixed_int(cur, 5) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(_) => return Err(H3Error::QpackEncoderStreamError) };
                    self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?;
                    pos += n;
                } else {
                    let (rel_idx, n) = match decode_prefixed_int(cur, 5) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(_) => return Err(H3Error::QpackEncoderStreamError) };
                    self.dynamic.insert_from_self(rel_idx, None)?;
                    self.wake_for_insert_count(self.dynamic.insert_count());
                    pos += n;
                }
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
            let (off, nl, vl, sf) = STATIC.meta[idx]; let (nl, vl) = (nl as usize, vl as usize);
            scratch.push_packed_pair_padded(&STATIC.blob, off as usize, nl + vl, nl, PROV_VALID_VALUE | if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (sf & SM_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 });
            (nl, vl)
        }
        #[cold] #[inline(never)] fn decode_post_base_or_dyn_literal(&self, cur: &[u8], (base, ric): (u64, u64), max_ref: &mut u64, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
            let b = cur[0];
            if (b & 0x40) != 0 {
                let (idx, n1) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
                let abs = base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?;
                let (padded, off, _, nl, meta) = self.dynamic.get_padded_abs(abs, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                *max_ref = (*max_ref).max(abs + 1);
                Ok(n1 + Self::decode_named_literal_padded(padded, (off, nl), Self::meta_to_prov_flags(meta) | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 }, &cur[n1..], scratch, section_size, max_size)?)
            } else if (b & 0x10) != 0 {
                let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
                let abs = base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?;
                let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                *max_ref = (*max_ref).max(abs + 1);
                Self::account_size(section_size, nl, total - nl, max_size)?;
                scratch.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta)); Ok(n)
            } else {
                let (post_idx, n1) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?;
                let abs = base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?;
                let (padded, off, _, nl, meta) = self.dynamic.get_padded_abs(abs, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                *max_ref = (*max_ref).max(abs + 1);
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
        #[cold] #[inline(never)] fn decode_static_literal_slow(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
            scratch.clear();
            self.decode_general(body, (0, 0), (0, 0), scratch, max_size)
        }
        #[inline(never)] fn decode_static_literal(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
            scratch.static_only = false;
            scratch.fast_req.valid = false;
            if !scratch.heap_buf.is_empty() { scratch.heap_buf.clear(); }
            if !scratch.heap_hdrs.is_empty() { scratch.heap_hdrs.clear(); }
            if !scratch.never_indexed_extra.is_empty() { scratch.never_indexed_extra.clear(); }
            if max_size < FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_HDRS * QPACK_ENTRY_OVERHEAD {
                return self.decode_static_literal_slow(body, scratch, max_size);
            }
            let (mut pos, mut buf_len, mut hdr_len, mut f_state) = (0usize, 0usize, 0usize, (1u32 << 5) | (1u32 << 6));
            let (mut sn_m, mut sv_m, mut nf_m, mut pv_m, mut ni_m) = (0u64, 0u64, 0u64, 0u64, 0u64);
            let (mut f_method, mut f_scheme, mut f_auth, mut f_path, mut f_cl) = (Span { off: 0, len: 0 }, Span { off: 0, len: 0 }, Span { off: 0, len: 0 }, Span { off: 0, len: 0 }, Span { off: 0, len: 0 });
            while pos < body.len() {
                if hdr_len == FIELD_BLOCK_INLINE_HDRS { return self.decode_static_literal_slow(body, scratch, max_size); }
                let (b, bit) = (body[pos], 1u64 << hdr_len);
                if (b & 0xc0) == 0xc0 {
                    let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as usize, 1) } else if pos + 1 < body.len() && body[pos + 1] < 36 { (63 + body[pos + 1] as usize, 2) } else { let (v, n) = decode_prefixed_int(&body[pos..], 6).map_err(Self::map_int_err)?; bail_if!(v >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); (v as usize, n) };
                    let (off, nl_u8, vl_u8, sf) = STATIC.meta[idx]; let (nl, vl, total) = (nl_u8 as usize, vl_u8 as usize, (nl_u8 as usize) + (vl_u8 as usize));
                    if buf_len + total > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                    copy_32_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, total);
                    let vs = Span { off: (buf_len + nl) as u32, len: vl as u32 };
                    scratch.inline_hdrs[hdr_len] = SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: vs };
                    sv_m |= bit;
                    if (sf & SM_REG) != 0 {
                        sn_m |= bit; nf_m |= bit;
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (nl as u32) > (f_state >> 16) { f_state = (f_state & 0xffff) | ((nl as u32) << 16); }
                        if (sf & SM_KIND_MASK) == SM_KIND_CL { if (f_state & (1 << 4)) != 0 { f_state &= !(1 << 6); } else { f_state |= 1 << 4; f_cl = vs; } }
                    } else if (f_state & (1 << 5)) != 0 {
                        match sf & SM_KIND_MASK {
                            SM_KIND_METHOD if (f_state & 1) == 0 => { f_state |= 1; f_method = vs; }
                            SM_KIND_SCHEME if (f_state & 2) == 0 => { f_state |= 2; f_scheme = vs; }
                            SM_KIND_PATH if (f_state & 8) == 0 => { f_state |= 8; f_path = vs; pv_m |= bit; }
                            _ => { f_state &= !(1 << 6); if (sf & SM_PCHAR) != 0 { pv_m |= bit; } }
                        }
                    } else { f_state &= !(1 << 6); if (sf & SM_PCHAR) != 0 { pv_m |= bit; } }
                    (buf_len, hdr_len, pos) = (buf_len + total, hdr_len + 1, pos + n); continue;
                }
                let (name_span, n1, never, kind) = if (b & 0x50) == 0x50 {
                    let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as usize, 1) } else if pos + 1 < body.len() && body[pos + 1] < 84 { (15 + body[pos + 1] as usize, 2) } else { let (v, n) = decode_prefixed_int(&body[pos..], 4).map_err(Self::map_int_err)?; bail_if!(v >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); (v as usize, n) };
                    let (off, nl_u8, _, sf) = STATIC.meta[idx]; let nl = nl_u8 as usize;
                    if buf_len + nl > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                    copy_32_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, nl);
                    if (sf & SM_REG) != 0 { sn_m |= bit; nf_m |= bit; if (nl as u32) > (f_state >> 16) { f_state = (f_state & 0xffff) | ((nl as u32) << 16); } }
                    let ns = Span { off: buf_len as u32, len: nl as u32 };
                    buf_len += nl;
                    (ns, n1, (b & 0x20) != 0, sf & SM_KIND_MASK)
                } else if (b & 0x60) == 0x20 {
                    const FORBIDDEN_FIRST: u32 = (1 << (b'c' - b'a')) | (1 << (b'k' - b'a')) | (1 << (b'p' - b'a')) | (1 << (b't' - b'a')) | (1 << (b'u' - b'a'));
                    let (raw, n1, is_huff) = split_qpack_str(&body[pos..], 3, 0x08)?;
                    let (ns, kind) = if !is_huff {
                        if buf_len + raw.len() > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                        scratch.inline_buf[buf_len..buf_len + raw.len()].copy_from_slice(raw);
                        let s = Span { off: buf_len as u32, len: raw.len() as u32 };
                        buf_len += raw.len(); (s, SM_KIND_OTHER_PSEUDO)
                    } else {
                        let max_possible = raw.len().saturating_mul(8) / 5;
                        if buf_len + max_possible > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                        let (n, nflags) = huff_decode_fast(raw, &mut scratch.inline_buf[buf_len..], FIELD_BLOCK_INLINE_BUF - buf_len)?;
                        let s = Span { off: buf_len as u32, len: n as u32 };
                        let mut k = SM_KIND_OTHER_PSEUDO;
                        if (nflags & HF_NAME) != 0 {
                            sn_m |= bit;
                            let first = scratch.inline_buf[buf_len]; let f = first.wrapping_sub(b'a');
                            if f >= 26 || (FORBIDDEN_FIRST & (1u32 << f)) == 0 {
                                nf_m |= bit;
                                if (n as u32) > (f_state >> 16) { f_state = (f_state & 0xffff) | ((n as u32) << 16); }
                                if !(n == 4 && first == b'h') { k = SM_KIND_REG; }
                            }
                        }
                        buf_len += n; (s, k)
                    };
                    (ns, n1, (b & 0x10) != 0, kind)
                } else { return Err(H3Error::QpackDecompressionFailed); };
                let (raw_v, n2, v_huff) = split_qpack_str(&body[pos + n1..], 7, 0x80)?;
                let (vs, vflags) = if !v_huff {
                    if buf_len + raw_v.len() > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                    scratch.inline_buf[buf_len..buf_len + raw_v.len()].copy_from_slice(raw_v);
                    let s = Span { off: buf_len as u32, len: raw_v.len() as u32 };
                    buf_len += raw_v.len(); (s, 0u8)
                } else {
                    let max_possible = raw_v.len().saturating_mul(8) / 5;
                    if buf_len + max_possible > FIELD_BLOCK_INLINE_BUF { return self.decode_static_literal_slow(body, scratch, max_size); }
                    let (n, vf) = huff_decode_fast(raw_v, &mut scratch.inline_buf[buf_len..], FIELD_BLOCK_INLINE_BUF - buf_len)?;
                    let s = Span { off: buf_len as u32, len: n as u32 };
                    buf_len += n; (s, vf)
                };
                scratch.inline_hdrs[hdr_len] = SpanHeader { name: name_span, value: vs };
                if (vflags & HF_VAL) != 0 { sv_m |= bit; }
                if (vflags & HF_PCHAR) != 0 { pv_m |= bit; }
                if never { ni_m |= bit; }
                match kind {
                    SM_KIND_REG => {
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (vflags & HF_VAL) == 0 { f_state &= !(1 << 6); }
                    }
                    SM_KIND_AUTHORITY if (f_state & ((1 << 5) | 4)) == (1 << 5) => { f_state |= 4; f_auth = vs; }
                    SM_KIND_PATH if (f_state & ((1 << 5) | 8)) == (1 << 5) && (vflags & HF_PCHAR) != 0 => { f_state |= 8; f_path = vs; }
                    SM_KIND_CL => {
                        if (f_state & (1 << 5)) != 0 { f_state = (f_state & !(1 << 5)) | ((hdr_len as u32) << 8); }
                        if (f_state & (1 << 4)) != 0 { f_state &= !(1 << 6); } else { f_state |= 1 << 4; f_cl = vs; }
                    }
                    _ => f_state &= !(1 << 6),
                }
                (hdr_len, pos) = (hdr_len + 1, pos + n1 + n2);
            }
            (scratch.buf_len, scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask, scratch.never_indexed_mask) = (buf_len, hdr_len, sn_m, sv_m, nf_m, pv_m, ni_m);
            if (f_state & 0x4f) == 0x4f {
                scratch.fast_req = FastReqCache { method: f_method, scheme: f_scheme, authority: f_auth, path: f_path, cl: f_cl, max_name_len: (f_state >> 16) as u16, regular_start: if (f_state & (1 << 5)) != 0 { hdr_len as u8 } else { ((f_state >> 8) & 0xff) as u8 }, has_cl: (f_state & (1 << 4)) != 0, valid: true };
            }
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
                let (mut buf_len, mut hdr_i, mut sn_m, mut sv_m, mut nf_m, mut pv_m, max_rel, mut max_ref) = (dyn_buf.len(), 0usize, 0u64, 0u64, 0u64, 0u64, base.min(ric), 0u64);
                for (p, &b) in tail.iter().enumerate() {
                    let mut spill = (b & 0x80) == 0 || (b & 0x3f) == 0x3f;
                    if !spill {
                        let (idx, bit) = ((b & 0x3f) as usize, 1u64 << hdr_i);
                        if (b & 0x40) != 0 {
                            let (off, nl_u8, vl_u8, sf) = STATIC.meta[idx]; let (nl, vl, total) = (nl_u8 as usize, vl_u8 as usize, (nl_u8 as usize) + (vl_u8 as usize));
                            if buf_len + total > FIELD_BLOCK_INLINE_BUF { spill = true; } else {
                                copy_32_padded(&mut scratch.inline_buf, buf_len, &STATIC.blob, off as usize, total);
                                scratch.inline_hdrs[hdr_i] = SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: Span { off: (buf_len + nl) as u32, len: vl as u32 } };
                                sv_m |= bit; if (sf & SM_REG) != 0 { sn_m |= bit; nf_m |= bit; }
                                if (sf & SM_PCHAR) != 0 { pv_m |= bit; }
                                buf_len += total;
                            }
                        } else {
                            let idx = idx as u64; bail_if!(idx >= base, H3Error::QpackDecompressionFailed);
                            let abs = base - 1 - idx; bail_if!(abs >= max_rel, H3Error::QpackDecompressionFailed);
                            let e = self.dynamic.arena.get_absolute_meta(abs).ok_or(H3Error::QpackDecompressionFailed)?;
                            max_ref = max_ref.max(abs + 1);
                            scratch.inline_hdrs[hdr_i] = SpanHeader { name: Span { off: e.off, len: e.name_len }, value: Span { off: e.off + e.name_len, len: e.val_len } };
                            let m = (e.meta >> 28) as u64;
                            sn_m |= ((m >> 3) & 1) << hdr_i; sv_m |= ((m >> 2) & 1) << hdr_i; nf_m |= ((m >> 1) & 1) << hdr_i; pv_m |= (m & 1) << hdr_i;
                        }
                    }
                    if spill {
                        (scratch.buf_len, scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask) = (buf_len, hdr_i, sn_m, sv_m, nf_m, pv_m);
                        let used: usize = scratch.inline_hdrs[..hdr_i].iter().map(|h| (h.name.len + h.value.len) as usize + QPACK_ENTRY_OVERHEAD).sum();
                        let res = self.decode_general(&tail[p..], (ric, base), (used, max_ref), scratch, max_field_section_size)?;
                        return Ok(self.note_decoded(res));
                    }
                    hdr_i += 1;
                }
                bail_if!(max_ref != ric, H3Error::QpackDecompressionFailed);
                (scratch.buf_len, scratch.hdr_len, scratch.valid_name_mask, scratch.valid_val_mask, scratch.non_forbidden_mask, scratch.pchar_val_mask) = (buf_len, hdr_i, sn_m, sv_m, nf_m, pv_m);
                return Ok(self.note_decoded(ric));
            }
            let res = self.decode_general(tail, (ric, base), (0, 0), scratch, max_field_section_size)?;
            Ok(self.note_decoded(res))
        }
        #[cold] #[inline(never)] fn decode_general(&mut self, block: &[u8], (ric, base): (u64, u64), (mut section_size, mut max_ref): (usize, u64), scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            let mut pos = 0usize;
            while pos < block.len() {
                let b = block[pos];
                if (b & 0x80) != 0 {
                    let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? };
                    pos += n;
                    if (b & 0x40) != 0 { bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); let (nl, vl) = Self::push_packed_static(idx as usize, scratch); Self::account_size(&mut section_size, nl, vl, max_field_section_size)?; }
                    else {
                        let abs = base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?;
                        let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, ric).ok_or(H3Error::QpackDecompressionFailed)?;
                        max_ref = max_ref.max(abs + 1);
                        Self::account_size(&mut section_size, nl, total - nl, max_field_section_size)?;
                        scratch.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta));
                    }
                } else if (b & 0x50) == 0x50 {
                    let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? };
                    pos += n1; bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed);
                    let (off, nl_u8, _, sf) = STATIC.meta[idx as usize];
                    let flags = if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 };
                    pos += Self::decode_named_literal_padded(&STATIC.blob, (off as usize, nl_u8 as usize), flags, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
                } else if (b & 0x60) == 0x20 {
                    let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                    let (name_span, n1, nflags) = scratch.decode_str_general::<3, 0x08>(&block[pos..], rem_budget)?; pos += n1;
                    let (value_span, n2, vflags) = scratch.decode_str_general::<7, 0x80>(&block[pos..], rem_budget.saturating_sub(name_span.len as usize))?; pos += n2;
                    section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                    let flags = if (nflags & HF_NAME) != 0 { PROV_VALID_NAME } else { 0 } | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 } | if (b & 0x10) != 0 { PROV_NEVER_INDEXED } else { 0 };
                    scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, flags);
                } else { pos += self.decode_post_base_or_dyn_literal(&block[pos..], (base, ric), &mut max_ref, scratch, &mut section_size, max_field_section_size)?; }
            }
            bail_if!(max_ref != ric, H3Error::QpackDecompressionFailed);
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
    #[inline(always)] fn emit_indexed_6bit<S: ByteSink + ?Sized>(val: u64, prefix: u8, out: &mut S) -> Result<(), H3Error> { if val < 63 { out.try_push(prefix | (val as u8))?; Ok(()) } else { encode_prefixed_int_into(val, 6, prefix, out) } }
    #[inline(always)] fn emit_ric_and_zero_delta<S: ByteSink + ?Sized>(ric: u64, max_cap: usize, out: &mut S) -> Result<(), H3Error> { let enc_ric = encode_required_insert_count(ric, max_cap); if enc_ric < 255 { out.try_push(enc_ric as u8)?; } else { encode_prefixed_int_into(enc_ric, 8, 0x00, out)?; } out.try_push(0x00)?; Ok(()) }
    /// RFC 9204 QPACK encoder supporting static/dynamic tables, O(1) KRC/blocked-stream gating,
    /// bounded reference tracking, decoder-stream feedback, `Duplicate`, per-header [`IndexingMode`], and Huffman compression.
    #[derive(Clone, Debug)] pub struct QpackEncoder {
        dynamic: QpackDynamicTable, use_huffman: bool, announced_capacity: usize, known_received_count: u64, max_blocked_streams: u64,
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
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." => pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_inner(None, headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." => pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_inner(Some(stream_id), headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out); };
    }
    compact_items! {
        /// Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman.
        #[inline] pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self { Self { dynamic: QpackDynamicTable::new(max_table_capacity), use_huffman, announced_capacity: 0, known_received_count: 0, max_blocked_streams: u64::MAX, max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS, total_unacked_sections: 0, stream_refs: IntMap::new(), blocked_streams_count: 0, ric_buckets: BTreeMap::new() } }
        #[inline] pub(crate) const fn needs_capacity_announcement(&self) -> bool { self.announced_capacity != self.dynamic.capacity() }
        #[inline] fn ensure_capacity_announced(&mut self, encoder_stream_out: &mut Vec<u8>) { if self.announced_capacity != self.dynamic.capacity() { encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, encoder_stream_out); self.announced_capacity = self.dynamic.capacity(); } }
        /// Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries).
        pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
            if self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity { if let Some(out) = encoder_stream_out { self.ensure_capacity_announced(out); } return; }
            let prev_max = self.dynamic.max_capacity; self.dynamic.max_capacity = max_capacity; if self.dynamic.set_capacity(max_capacity).is_err() { self.dynamic.max_capacity = prev_max; return; }
            if let Some(out) = encoder_stream_out { self.ensure_capacity_announced(out); }
        }
        /// Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx` into any [`ByteSink`].
        pub fn duplicate<S: ByteSink + ?Sized>(&mut self, abs_idx: u64, encoder_stream_out: &mut S) -> Result<u64, H3Error> {
            let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?;
            let entry_size = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
            bail_if!(entry_size > self.dynamic.capacity() || self.dynamic.would_evict(entry_size, abs_idx), H3Error::QpackEncoderStreamError);
            let rel_idx = self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?;
            let mut tmp = [0u8; 32];
            let mut sink = SliceSink::new(&mut tmp);
            let announce = self.announced_capacity != self.dynamic.capacity();
            if announce { encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, &mut sink)?; }
            encode_encoder_instruction_into(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, &mut sink)?;
            encoder_stream_out.try_extend_from_slice(sink.as_slice())?;
            if announce { self.announced_capacity = self.dynamic.capacity(); }
            self.dynamic.insert_from_self(rel_idx, None)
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
        /// Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`.
        #[inline] pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            if !self.dynamic.is_empty() && headers.len() <= 16 && self.announced_capacity == self.dynamic.capacity() {
                if let Some(res) = self.try_encode_warm_indexed_inner(None, headers, field_section_out, encoder_stream_out.is_some()) { return res; }
            }
            self.encode_inner(None, headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out)
        }
        /// Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written.
        #[inline] pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            if !self.dynamic.is_empty() && headers.len() <= 16 && self.announced_capacity == self.dynamic.capacity() && self.total_unacked_sections < self.max_tracked_sections {
                if let Some(res) = self.try_encode_warm_indexed_inner(Some(stream_id), headers, field_section_out, encoder_stream_out.is_some()) { return res; }
            }
            self.encode_inner(Some(stream_id), headers.iter().map(|&(n, v)| (n, v, default_indexing_mode(n))), headers.len(), field_section_out, encoder_stream_out)
        }
        /// Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written.
        #[inline] pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.encode_inner(None, headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out)
        }
        /// Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`], returning bytes written.
        #[inline] pub fn encode_field_section_for_stream_with_modes_into<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.encode_inner(Some(stream_id), headers.iter().copied(), headers.len(), field_section_out, encoder_stream_out)
        }
        /// Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`.
        #[inline] pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_into(headers, field_section_out, encoder_stream_out); }
        /// Encodes `headers` for `stream_id` with dynamic-table reference tracking so referenced entries are not evicted until acknowledged.
        #[inline] pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) { let _ = self.encode_field_section_for_stream_into(stream_id, headers, field_section_out, encoder_stream_out); }
        #[inline] pub(crate) fn encode_framed_headers<S: ByteSink + ?Sized, F: FnOnce(&mut Self, &mut Vec<u8>, Option<&mut Vec<u8>>) -> Result<usize, H3Error>>(
            &mut self,
            hdr_buf: &mut Vec<u8>,
            out: &mut S,
            mut encoder_stream_out: Option<&mut Vec<u8>>,
            encode_fn: F,
        ) -> Result<usize, H3Error> {
            let can_mutate = self.dynamic.capacity() > 0 || !self.dynamic.is_empty() || self.needs_capacity_announcement();
            let enc_start = encoder_stream_out.as_ref().map_or(0, |v| v.len());
            hdr_buf.clear();
            if !can_mutate {
                encode_fn(self, hdr_buf, encoder_stream_out)?;
                return crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out);
            }
            let backup = self.clone();
            if let Err(e) = encode_fn(self, hdr_buf, encoder_stream_out.as_deref_mut()) {
                *self = backup;
                if let Some(enc) = encoder_stream_out { enc.truncate(enc_start); }
                return Err(e);
            }
            match crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out) {
                Ok(n) => Ok(n),
                Err(e) => {
                    *self = backup;
                    if let Some(enc) = encoder_stream_out { enc.truncate(enc_start); }
                    Err(e)
                }
            }
        }
        #[inline(always)] fn try_encode_warm_indexed_inner<S: ByteSink + ?Sized>(&mut self, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool) -> Option<Result<usize, H3Error>> {
            let existing_st = stream_id.and_then(|sid| self.stream_refs.get(sid));
            if existing_st.is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM) { return None; }
            let max_ref_abs = if self.max_blocked_streams == u64::MAX
                || (self.max_blocked_streams > 0 && (existing_st.is_some_and(|st| st.max_ric > self.known_received_count) || self.blocked_streams_count < self.max_blocked_streams))
            { u64::MAX } else { self.known_received_count };
            let check_drain = has_enc_stream && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3);
            const STATIC_BIT: u64 = 1u64 << 63;
            let (mut plans, mut ric) = ([0u64; 16], 0u64);
            for (slot, &(name, value)) in plans[..headers.len()].iter_mut().zip(headers) {
                if let Some((s, true)) = static_lookup(name, value) { if s == 5 || s == 14 || s == 84 { return None; } *slot = STATIC_BIT | (s as u64); }
                else {
                    let abs = self.dynamic.find_exact_fast(name, value, max_ref_abs)?;
                    if check_drain && self.dynamic.is_draining(abs) { return None; }
                    ric = ric.max(abs + 1); *slot = abs;
                }
            }
            let enc_ric = encode_required_insert_count(ric, self.dynamic.max_capacity());
            let written = if enc_ric < 255 {
                let (mut buf, mut pos, mut overflow_small) = ([0u8; 36], 2usize, false);
                (buf[0], buf[1]) = (enc_ric as u8, 0);
                for &p in &plans[..headers.len()] {
                    let (v, pfx) = if (p & STATIC_BIT) != 0 { (p & !STATIC_BIT, 0xc0u8) } else { (ric - p - 1, 0x80u8) };
                    if v < 63 { buf[pos] = pfx | (v as u8); pos += 1; }
                    else if v < 191 { buf[pos] = pfx | 63; buf[pos + 1] = (v - 63) as u8; pos += 2; }
                    else { overflow_small = true; break; }
                }
                if !overflow_small {
                    match field_section_out.try_extend_from_slice(&buf[..pos]) { Ok(()) => pos, Err(e) => return Some(Err(e.into())) }
                } else {
                    match crate::write_atomic(field_section_out, |out| {
                        out.reserve(headers.len() * 2 + 4); emit_ric_and_zero_delta(ric, self.dynamic.max_capacity(), out)?;
                        for &p in &plans[..headers.len()] { if (p & STATIC_BIT) != 0 { emit_indexed_6bit(p & !STATIC_BIT, 0xc0, out)?; } else { emit_indexed_6bit(ric - p - 1, 0x80, out)?; } }
                        Ok(())
                    }) { Ok(n) => n, Err(e) => return Some(Err(e)) }
                }
            } else {
                match crate::write_atomic(field_section_out, |out| {
                    out.reserve(headers.len() * 2 + 4); emit_ric_and_zero_delta(ric, self.dynamic.max_capacity(), out)?;
                    for &p in &plans[..headers.len()] { if (p & STATIC_BIT) != 0 { emit_indexed_6bit(p & !STATIC_BIT, 0xc0, out)?; } else { emit_indexed_6bit(ric - p - 1, 0x80, out)?; } }
                    Ok(())
                }) { Ok(n) => n, Err(e) => return Some(Err(e)) }
            };
            if let Some(sid) = stream_id.filter(|_| ric > 0) {
                let mut sec = SectionRef::new(ric); for &p in &plans[..headers.len()] { if (p & STATIC_BIT) == 0 { self.dynamic.add_ref(p); sec.push(p); } }
                self.record_section_refs(sid, ric, sec);
            }
            Some(Ok(written))
        }
        #[inline(always)] fn stage_flush<S: ByteSink + ?Sized>(stage: &[u8], pos: &mut usize, out: &mut S) -> Result<(), H3Error> {
            if *pos > 0 { out.try_extend_from_slice(&stage[..*pos])?; *pos = 0; }
            Ok(())
        }
        #[inline(always)] fn stage_string<S: ByteSink + ?Sized>(stage: &mut [u8; 256], pos: &mut usize, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool, out: &mut S) -> Result<(), H3Error> {
            let mask = (1usize << prefix_bits) - 1;
            if input.len() < mask {
                if *pos + 1 + input.len() > stage.len() { Self::stage_flush(stage, pos, out)?; }
                let p = *pos;
                if use_huff && input.len() > 1 {
                    if let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut stage[p + 1..p + input.len()]) {
                        stage[p] = pfx | h_bit | (hlen as u8); *pos = p + 1 + hlen; return Ok(());
                    }
                }
                stage[p] = pfx | (input.len() as u8);
                stage[p + 1..p + 1 + input.len()].copy_from_slice(input);
                *pos = p + 1 + input.len();
                return Ok(());
            }
            if input.len() < mask + 128 && 2 + input.len() <= stage.len() {
                if *pos + 2 + input.len() > stage.len() { Self::stage_flush(stage, pos, out)?; }
                let p = *pos;
                if use_huff && input.len() > 1 {
                    if let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut stage[p + 2..p + 1 + input.len()]) {
                        if hlen >= mask {
                            stage[p] = pfx | h_bit | (mask as u8); stage[p + 1] = (hlen - mask) as u8; *pos = p + 2 + hlen;
                        } else {
                            stage[p] = pfx | h_bit | (hlen as u8); stage.copy_within(p + 2..p + 2 + hlen, p + 1); *pos = p + 1 + hlen;
                        }
                        return Ok(());
                    }
                }
                stage[p] = pfx | (mask as u8); stage[p + 1] = (input.len() - mask) as u8;
                stage[p + 2..p + 2 + input.len()].copy_from_slice(input);
                *pos = p + 2 + input.len();
                return Ok(());
            }
            Self::stage_flush(stage, pos, out)?;
            encode_string_prefixed(input, prefix_bits, h_bit, pfx, use_huff, out).map_err(H3Error::from)
        }
        #[inline] fn encode_static_only<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>>(&self, headers: I, hdr_len: usize, field_section_out: &mut S) -> Result<usize, H3Error> {
            crate::write_atomic(field_section_out, |out| {
                out.reserve(hdr_len * 16 + 2);
                let (mut stage, mut pos) = ([0u8; 256], 2usize);
                for (name, value, raw_mode) in headers {
                    let mode = if is_sensitive_header(name) { IndexingMode::NeverIndexed } else { raw_mode };
                    let never = mode == IndexingMode::NeverIndexed;
                    match static_lookup(name, value) {
                        Some((s_idx, true)) if mode == IndexingMode::Indexed => {
                            if pos + 2 > stage.len() { Self::stage_flush(&stage, &mut pos, out)?; }
                            if s_idx < 63 { stage[pos] = 0xc0 | (s_idx as u8); pos += 1; } else { stage[pos] = 0xff; stage[pos + 1] = (s_idx - 63) as u8; pos += 2; }
                        }
                        Some((s_idx, _)) => {
                            if pos + 2 > stage.len() { Self::stage_flush(&stage, &mut pos, out)?; }
                            let pfx = if never { 0x70u8 } else { 0x50u8 };
                            if s_idx < 15 { stage[pos] = pfx | (s_idx as u8); pos += 1; } else { stage[pos] = pfx | 15; stage[pos + 1] = (s_idx - 15) as u8; pos += 2; }
                            Self::stage_string(&mut stage, &mut pos, value, (7, 0x80, 0x00), self.use_huffman, out)?;
                        }
                        None => {
                            Self::stage_string(&mut stage, &mut pos, name, (3, 0x08, if never { 0x30 } else { 0x20 }), self.use_huffman, out)?;
                            Self::stage_string(&mut stage, &mut pos, value, (7, 0x80, 0x00), self.use_huffman, out)?;
                        }
                    }
                }
                Self::stage_flush(&stage, &mut pos, out)
            })
        }
        #[inline] fn encode_inner<'a, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)> + Clone>(&mut self, stream_id: Option<u64>, headers: I, hdr_len: usize, field_section_out: &mut S, mut encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let enc_start = encoder_stream_out.as_ref().map_or(0, |v| v.len());
            let mut dyn_backup: Option<(QpackDynamicTable, usize)> = None;
            let tracking_full = stream_id.is_some_and(|sid| self.total_unacked_sections >= self.max_tracked_sections || self.stream_refs.get(sid).is_some_and(|st| st.len() >= MAX_TRACKED_SECTIONS_PER_STREAM));
            let can_insert = !tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0;
            if self.announced_capacity != self.dynamic.capacity() && self.dynamic.capacity() == 0 {
                if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                    dyn_backup = Some((self.dynamic.clone(), self.announced_capacity));
                    self.ensure_capacity_announced(enc_out);
                }
            }
            if tracking_full || (!can_insert && self.dynamic.insert_count() == 0) {
                let res = self.encode_static_only(headers, hdr_len, field_section_out);
                if res.is_err() {
                    if let Some((d, a)) = dyn_backup { (self.dynamic, self.announced_capacity) = (d, a); }
                    if let Some(enc) = encoder_stream_out { enc.truncate(enc_start); }
                }
                return res;
            }
            let can_block = self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (stream_id.is_some_and(|sid| self.stream_refs.get(sid).is_some_and(|st| st.max_ric > self.known_received_count)) || self.blocked_streams_count < self.max_blocked_streams));
            let max_ref_abs = if can_block { u64::MAX } else { self.known_received_count };
            if !can_insert && max_ref_abs <= self.dynamic.dropped_count() {
                let res = self.encode_static_only(headers, hdr_len, field_section_out);
                if res.is_err() {
                    if let Some((d, a)) = dyn_backup { (self.dynamic, self.announced_capacity) = (d, a); }
                    if let Some(enc) = encoder_stream_out { enc.truncate(enc_start); }
                }
                return res;
            }
            const TAG_SHIFT: u32 = 60; const NEVER_BIT: u64 = 1u64 << 59; const VAL_MASK: u64 = (1u64 << 59) - 1;
            let (mut stack_plan, mut heap_plan) = ([0u64; 16], Vec::new());
            let plans: &mut [u64] = if hdr_len <= stack_plan.len() { &mut stack_plan[..hdr_len] } else { heap_plan.resize(hdr_len, 0); &mut heap_plan };
            let (mut ric, mut min_ref) = (0u64, u64::MAX);
            for (slot, (name, value, raw_mode)) in plans.iter_mut().zip(headers.clone()) {
                let mode = if is_sensitive_header(name) { IndexingMode::NeverIndexed } else { raw_mode };
                let static_hit = static_lookup(name, value);
                if mode == IndexingMode::Indexed {
                    if let Some((s, true)) = static_hit { *slot = (1 << TAG_SHIFT) | (s as u64); continue; }
                    if let Some(mut abs) = self.dynamic.find_exact_fast(name, value, max_ref_abs) {
                        if can_insert && self.dynamic.is_draining(abs) {
                            let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                            if esz * 2 <= self.dynamic.capacity() && !self.dynamic.would_evict(esz, min_ref.min(abs)) {
                                if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                                    if dyn_backup.is_none() { dyn_backup = Some((self.dynamic.clone(), self.announced_capacity)); }
                                    if let Ok(na) = self.duplicate(abs, enc_out) { if na < max_ref_abs { abs = na; } }
                                }
                            }
                        }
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
                    if dyn_backup.is_none() { dyn_backup = Some((self.dynamic.clone(), self.announced_capacity)); }
                    if let Ok(abs) = self.dynamic.insert_unvalidated(name, value) {
                        if let Some(enc_out) = encoder_stream_out.as_deref_mut() {
                            self.ensure_capacity_announced(enc_out);
                            if let Some((s, _)) = static_hit { encode_prefixed_int(s as u64, 6, 0xc0, enc_out); } else if let Some(rel) = dyn_name_rel { encode_prefixed_int(rel, 6, 0x80, enc_out); } else { let _ = encode_string_prefixed(name, 5, 0x20, 0x40, self.use_huffman, enc_out); }
                            let _ = encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, enc_out);
                        }
                        if abs < max_ref_abs { (ric, min_ref, *slot) = (ric.max(abs + 1), min_ref.min(abs), (2 << TAG_SHIFT) | abs); continue; }
                    }
                }
                if let Some((s, _)) = static_hit { *slot = (3 << TAG_SHIFT) | (s as u64); }
            }
            let written = match crate::write_atomic(field_section_out, |out| {
                out.reserve(hdr_len * 2 + 4); emit_ric_and_zero_delta(ric, self.dynamic.max_capacity(), out)?;
                for (&plan, (name, value, _)) in plans.iter().zip(headers) {
                    let (val, never) = (plan & VAL_MASK, (plan & NEVER_BIT) != 0);
                    match plan >> TAG_SHIFT {
                        1 => emit_indexed_6bit(val, 0xc0, out)?, 2 => emit_indexed_6bit(ric - val - 1, 0x80, out)?,
                        tag => { match tag { 3 => encode_prefixed_int_into(val, 4, if never { 0x70 } else { 0x50 }, out)?, 4 => encode_prefixed_int_into(ric - val - 1, 4, if never { 0x60 } else { 0x40 }, out)?, _ => encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, self.use_huffman, out)? } encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, out)?; }
                    }
                }
                Ok::<(), H3Error>(())
            }) {
                Ok(n) => n,
                Err(e) => {
                    if let Some((d, a)) = dyn_backup { (self.dynamic, self.announced_capacity) = (d, a); }
                    if let Some(enc) = encoder_stream_out { enc.truncate(enc_start); }
                    return Err(e);
                }
            };
            if let Some(sid) = stream_id.filter(|_| ric > 0) { let mut sec = SectionRef::new(ric); for &p in plans.iter() { if matches!(p >> TAG_SHIFT, 2 | 4) { let abs = p & VAL_MASK; self.dynamic.add_ref(abs); sec.push(abs); } } self.record_section_refs(sid, ric, sec); }
            Ok(written)
        }
    }
}
