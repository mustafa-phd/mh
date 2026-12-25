//! RFC 7541 HPACK header compression encoder, decoder, static table, and dynamic table backed by `marbhttp-header-secure`.

compact_items! {
    use crate::{error::H2Error, sched::next_seed32};
    use alloc::{boxed::Box, vec::Vec};
    use core::sync::atomic::{AtomicU32, Ordering};
    pub use marbhttp_header_secure::binary_http::IndexingMode;
    use marbhttp_header_secure::{binary_http::{copy_short_padded, encode_string_prefixed_vec, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_sensitive_header, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, BinaryRequestHead, DynamicArena, FieldBlock, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE}, host_valid, huffman::{huffman_decode_into_slice_checked, huffman_encode_into_slice, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE}, parse_content_length, prefixed_int::{self, PrefixedIntError}, Header as SpanHeader, SecureConfig, Span};
}

pub_consts! {
    "Per-entry RFC 7541 §4.1 overhead in bytes." => HPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
    "Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, 4096 bytes)." => DEFAULT_HEADER_TABLE_SIZE: usize = 4096;
}

macro_rules! static_tbl { ($($k:literal => $v:literal;)*) => { [$(($k, $v),)*] }; }

/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = static_tbl! {
    b":authority" => b""; b":method" => b"GET"; b":method" => b"POST"; b":path" => b"/"; b":path" => b"/index.html"; b":scheme" => b"http"; b":scheme" => b"https"; b":status" => b"200"; b":status" => b"204";
    b":status" => b"206"; b":status" => b"304"; b":status" => b"400"; b":status" => b"404"; b":status" => b"500"; b"accept-charset" => b""; b"accept-encoding" => b"gzip, deflate"; b"accept-language" => b"";
    b"accept-ranges" => b""; b"accept" => b""; b"access-control-allow-origin" => b""; b"age" => b""; b"allow" => b""; b"authorization" => b""; b"cache-control" => b""; b"content-disposition" => b"";
    b"content-encoding" => b""; b"content-language" => b""; b"content-length" => b""; b"content-location" => b""; b"content-range" => b""; b"content-type" => b""; b"cookie" => b""; b"date" => b"";
    b"etag" => b""; b"expect" => b""; b"expires" => b""; b"from" => b""; b"host" => b""; b"if-match" => b""; b"if-modified-since" => b""; b"if-none-match" => b""; b"if-range" => b"";
    b"if-unmodified-since" => b""; b"last-modified" => b""; b"link" => b""; b"location" => b""; b"max-forwards" => b""; b"proxy-authenticate" => b""; b"proxy-authorization" => b""; b"range" => b"";
    b"referer" => b""; b"refresh" => b""; b"retry-after" => b""; b"server" => b""; b"set-cookie" => b""; b"strict-transport-security" => b""; b"transfer-encoding" => b""; b"user-agent" => b"";
    b"vary" => b""; b"via" => b""; b"www-authenticate" => b"";
};

compact_items! {
    const STATIC_FAST_CAP: usize = 6; const DYN_META_IS_PRIORITY: u8 = 1 << 7; const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 }; const ZERO_SPAN: Span = Span { off: 0, len: 0 };
    const HASH_INIT_CAP: usize = 256; const HASH_MAX_PROBE: usize = 16; const LIT_SLOTS: usize = 64; const LIT_WIRE_MAX: usize = 48; const LIT_DEC_MAX: usize = 64;
    const BLOCK_SLOTS: usize = 4; const BLOCK_WIRE_MAX: usize = 256; const BLOCK_DEC_MAX: usize = FIELD_BLOCK_INLINE_BUF;
    const BF_READS_DYN: u8 = 1; const BF_MUTATES_DYN: u8 = 2; const BF_REQ_VALID: u8 = 4;
    const ENC_SEC_SLOTS: usize = 4; const ENC_SEC_HDR_MAX: usize = 12; const ENC_SEC_KV_MAX: usize = 320; const ENC_SEC_WIRE_MAX: usize = 256;
    const _: () = { assert!(core::mem::size_of::<LitSlot>() == 128); };
    const RK_REG: u8 = 0; const RK_METHOD: u8 = 1; const RK_SCHEME: u8 = 2; const RK_AUTH: u8 = 3; const RK_PATH: u8 = 4; const RK_CL: u8 = 5; const RK_OTHER: u8 = 6;
    const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
    const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
    #[inline(always)] fn eq_bytes_eq_len(a: &[u8], b: &[u8]) -> bool {
        let len = a.len();
        if len >= 32 {
            if ((u128::from_ne_bytes(*a.first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.first_chunk::<16>().unwrap())) | (u128::from_ne_bytes(*a[16..32].first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b[16..32].first_chunk::<16>().unwrap())) | (u128::from_ne_bytes(*a.last_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.last_chunk::<16>().unwrap()))) != 0 { return false; }
            let mut i = 32; while i + 32 <= len { if ((u128::from_ne_bytes(*a[i..].first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b[i..].first_chunk::<16>().unwrap())) | (u128::from_ne_bytes(*a[i + 16..].first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b[i + 16..].first_chunk::<16>().unwrap()))) != 0 { return false; } i += 32; }
            return i + 16 >= len || u128::from_ne_bytes(*a[i..].first_chunk::<16>().unwrap()) == u128::from_ne_bytes(*b[i..].first_chunk::<16>().unwrap());
        }
        if len >= 16 { return ((u128::from_ne_bytes(*a.first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.first_chunk::<16>().unwrap())) | (u128::from_ne_bytes(*a.last_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.last_chunk::<16>().unwrap()))) == 0; }
        if len >= 8 { ((u64::from_ne_bytes(*a.first_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.first_chunk::<8>().unwrap())) | (u64::from_ne_bytes(*a.last_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.last_chunk::<8>().unwrap()))) == 0 }
        else if len >= 4 { ((u32::from_ne_bytes(*a.first_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.first_chunk::<4>().unwrap())) | (u32::from_ne_bytes(*a.last_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.last_chunk::<4>().unwrap()))) == 0 }
        else { len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1]) }
    }
    #[inline(always)] fn eq_flat(a: &[u8], b: &[u8]) -> bool { let len = a.len();
        if len >= 16 { let d0 = (u128::from_ne_bytes(*a.first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.first_chunk::<16>().unwrap())) | (u128::from_ne_bytes(*a.last_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b.last_chunk::<16>().unwrap())); if len <= 32 { return d0 == 0; } else if len <= 48 { return (d0 | (u128::from_ne_bytes(*a[16..32].first_chunk::<16>().unwrap()) ^ u128::from_ne_bytes(*b[16..32].first_chunk::<16>().unwrap()))) == 0; } d0 == 0 && a[16..len - 16] == b[16..len - 16] }
        else if len >= 8 { ((u64::from_ne_bytes(*a.first_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.first_chunk::<8>().unwrap())) | (u64::from_ne_bytes(*a.last_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*b.last_chunk::<8>().unwrap()))) == 0 }
        else if len >= 4 { ((u32::from_ne_bytes(*a.first_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.first_chunk::<4>().unwrap())) | (u32::from_ne_bytes(*a.last_chunk::<4>().unwrap()) ^ u32::from_ne_bytes(*b.last_chunk::<4>().unwrap()))) == 0 }
        else { len == 0 || (a[0] == b[0] && a[len >> 1] == b[len >> 1] && a[len - 1] == b[len - 1]) } }
    #[inline(always)] fn eq_bytes(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && eq_bytes_eq_len(a, b) }
    #[inline(always)] fn copy_padded_32(dst: &mut [u8], src: &[u8], len: usize) { let mut i = 0usize; while i < len { dst[i..i + 32].copy_from_slice(&src[i..i + 32]); i += 32; } }
    #[inline(always)] fn copy_hdrs_fast(dst: &mut [SpanHeader; 24], src: &[SpanHeader; 16], len: usize) { let mut i = 0usize; while i < len { dst[i..i + 4].copy_from_slice(&src[i..i + 4]); i += 4; } }
    #[inline(always)] fn seeded_hash_slice(seed: u64, s: &[u8]) -> u64 { let mut h = fast_hash_slice(s) ^ seed; if s.len() > 8 { h ^= u32::from_ne_bytes(*s[s.len() >> 1..].first_chunk::<4>().unwrap()) as u64; } else if s.len() >= 3 { h ^= (s[s.len() >> 1] as u64) << 24; } let m = h.wrapping_mul(seed | 1); m ^ (m >> 32) }
    #[inline(always)] fn seeded_hash_pair(seed: u64, n: &[u8], v: &[u8]) -> u64 {
        let mut h = fast_hash_pair(n, v) ^ seed;
        if n.len() >= 3 { h ^= (n[n.len() >> 1] as u64) << 24; }
        if v.len() > 8 { h ^= (u32::from_ne_bytes(*v[v.len() >> 1..].first_chunk::<4>().unwrap()) as u64) << 16; } else if v.len() >= 3 { h ^= (v[v.len() >> 1] as u64) << 16; }
        let m = h.wrapping_mul(seed | 1); m ^ (m >> 32)
    }
    static BLOCK_STAMP: AtomicU32 = AtomicU32::new(1);
    #[inline(always)] fn next_block_stamp(seed: u32) -> u64 { ((seed as u64) << 32) | (BLOCK_STAMP.fetch_add(1, Ordering::Relaxed) as u64) }
    #[derive(Clone, Copy, Debug)] struct FastReqCache { method: Span, scheme: Span, authority: Span, path: Span, cl_val: u64, has_cl: bool }
    const EMPTY_FAST_REQ: FastReqCache = FastReqCache { method: ZERO_SPAN, scheme: ZERO_SPAN, authority: ZERO_SPAN, path: ZERO_SPAN, cl_val: 0, has_cl: false };
    #[repr(C, align(64))] #[derive(Clone, Copy, Debug)] struct LitSlot { first4: u32, wire_len: u8, nlen: u8, total: u8, meta: u8, mode: u8, _pad: [u8; 7], wire: [u8; LIT_WIRE_MAX], dec: [u8; LIT_DEC_MAX] }
    #[repr(C, align(64))] #[derive(Clone, Copy, Debug)] struct BlockSlot { stamp: u64, dyn_gen: u64, prov: u64, priority_val: Span, fast_req: FastReqCache, wire_len: u16, dec_len: u16, list_size: u16, max_name_len: u16, never_indexed_mask: u16, ins_mask: u16, hdr_len: u8, flags: u8, ins_meta: [u8; 16], headers: [SpanHeader; 16], wire: [u8; BLOCK_WIRE_MAX], dec: [u8; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD] }
    #[derive(Clone, Debug)] struct DecCache { seed: u32, lit: [LitSlot; LIT_SLOTS], blocks: [BlockSlot; BLOCK_SLOTS] }
    const EMPTY_LIT_SLOT: LitSlot = LitSlot { first4: 0, wire_len: 0, nlen: 0, total: 0, meta: 0, mode: 0, _pad: [0; 7], wire: [0; LIT_WIRE_MAX], dec: [0; LIT_DEC_MAX] };
    const EMPTY_BLOCK_SLOT: BlockSlot = BlockSlot { stamp: 0, dyn_gen: 0, prov: 0, priority_val: SPAN_NONE, fast_req: EMPTY_FAST_REQ, wire_len: 0, dec_len: 0, list_size: 0, max_name_len: 0, never_indexed_mask: 0, ins_mask: 0, hdr_len: 0, flags: 0, ins_meta: [0; 16], headers: [SpanHeader { name: ZERO_SPAN, value: ZERO_SPAN }; 16], wire: [0; BLOCK_WIRE_MAX], dec: [0; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD] };
    #[repr(C, align(64))] #[derive(Clone, Copy, Debug)] struct EncSecSlot { dyn_gen: u64, wire_len: u16, kv_len: u16, hdr_len: u8, flags: u8, lens: [u16; ENC_SEC_HDR_MAX], kv: [u8; ENC_SEC_KV_MAX], wire: [u8; ENC_SEC_WIRE_MAX] }
    #[derive(Clone, Debug)] struct EncCache { sections: [EncSecSlot; ENC_SEC_SLOTS], stage: [u8; 512] }
    const EMPTY_ENC_SEC: EncSecSlot = EncSecSlot { dyn_gen: 0, wire_len: 0, kv_len: 0, hdr_len: 0, flags: 0, lens: [0; ENC_SEC_HDR_MAX], kv: [0; ENC_SEC_KV_MAX], wire: [0; ENC_SEC_WIRE_MAX] };
    #[inline(always)] fn block_slot_idx(block: &[u8]) -> usize { let n = block.len(); let h = if n >= 8 { u64::from_ne_bytes(*block.first_chunk::<8>().unwrap()) ^ u64::from_ne_bytes(*block.last_chunk::<8>().unwrap()) ^ (n as u64) } else { (block[0] as u64) | ((block[n - 1] as u64) << 8) | ((n as u64) << 16) }; (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62) as usize }
    #[inline(always)] fn enc_sec_idx(headers: &[(&[u8], &[u8])], flags: u8) -> usize { let (first, last) = (headers[0], headers[headers.len() - 1]); ((((headers.len() as u32) ^ ((first.0.len() as u32) << 4) ^ ((first.1.len() as u32) << 10) ^ ((last.1.len() as u32) << 16) ^ ((flags as u32) << 24)).wrapping_mul(0x9e37_79b1)) >> 30) as usize }
    #[cold] #[inline(never)] fn decode_int_cold(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> { decode_int(buf, prefix_bits) }
    #[inline(always)] fn split_hpack_str_at(buf: &[u8], pos: usize) -> Result<(&[u8], usize, bool), H2Error> { let &first = buf.get(pos).ok_or(H2Error::CompressionError)?; let low = first & 0x7F; if low < 0x7F { let s = pos + 1; let e = s + (low as usize); return Ok((buf.get(s..e).ok_or(H2Error::CompressionError)?, e, (first & 0x80) != 0)); } let (len, ni) = if buf.get(pos + 1).is_some_and(|&b1| b1 < 0x80) { (0x7F + (buf[pos + 1] as usize), 2) } else { decode_int_cold(&buf[pos..], 7)? }; let s = pos + ni; let e = s.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?; Ok((buf.get(s..e).ok_or(H2Error::CompressionError)?, e, (first & 0x80) != 0)) }
    #[inline(always)] const fn static_name_slot(name: &[u8]) -> usize { let l = name.len(); (((((name[0] as u32) | ((name[1] as u32) << 8) | ((name[l - 2] as u32) << 16) | ((name[l - 1] as u32) << 24)) ^ ((l as u32) << 5)).wrapping_mul(1429) >> 14) & 127) as usize }
    const STATIC_NAME_HASH: [u8; 128] = { let (mut t, mut i) = ([0u8; 128], 14usize); while i < STATIC_TABLE.len() { let s = static_name_slot(STATIC_TABLE[i].0); assert!(t[s] == 0); t[s] = (i + 1) as u8; i += 1; } t };
    #[inline(always)] fn find_static_pseudo(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        match name.len() {
            5 if name == b":path" => Some(if value == b"/" { (4, true) } else if eq_bytes(value, b"/index.html") { (5, true) } else { (4, false) }),
            7 => match name[2] { b'e' if name == b":method" => Some(if value == b"GET" { (2, true) } else if value == b"POST" { (3, true) } else { (2, false) }), b'c' if name == b":scheme" => Some(if value == b"http" { (6, true) } else if value == b"https" { (7, true) } else { (6, false) }), b't' if name == b":status" => Some(match value { b"200" => (8, true), b"204" => (9, true), b"206" => (10, true), b"304" => (11, true), b"400" => (12, true), b"404" => (13, true), b"500" => (14, true), _ => (8, false) }), _ => None },
            10 if eq_bytes(name, b":authority") => Some((1, value.is_empty())), _ => None,
        }
    }
    #[cold] #[inline(never)] fn find_static_non_pseudo_exact(name: &[u8], value: &[u8]) -> Option<u8> { if value.is_empty() { if name.len() < 3 { return None; } let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize; return (idx != 0 && idx != 16 && eq_bytes(STATIC_TABLE[idx - 1].0, name)).then_some(0x80 | (idx as u8)); } (value.len() == 13 && name.len() == 15 && eq_bytes(value, b"gzip, deflate") && eq_bytes(name, b"accept-encoding")).then_some(0x80 | 16) }
    #[inline(always)] fn find_static_exact_warm(name: &[u8], value: &[u8]) -> Option<u8> { let vl = value.len(); if !name.is_empty() && name[0] == b':' { return if vl <= 11 { match find_static_pseudo(name, value) { Some((idx, true)) => Some(0x80 | (idx as u8)), _ => None } } else { None }; } else if vl == 0 || vl == 13 { return find_static_non_pseudo_exact(name, value); } None }
    #[inline(always)] fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> { if name.len() < 3 { return None; } else if name[0] == b':' { return find_static_pseudo(name, value); } let idx = STATIC_NAME_HASH[static_name_slot(name)] as usize; (idx != 0 && eq_bytes(STATIC_TABLE[idx - 1].0, name)).then(|| (idx, if idx == 16 { eq_bytes(value, b"gzip, deflate") } else { value.is_empty() })) }
    const STATIC_ARENA_LEN: usize = { let (mut s, mut i) = (0usize, 0usize); while i < STATIC_TABLE.len() { s += STATIC_TABLE[i].0.len() + STATIC_TABLE[i].1.len(); i += 1; } s };
    const STATIC_PACKED: ([u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(u16, u8, u8); 62]) = { let (mut buf, mut meta, mut off, mut i) = ([0u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8); 62], 0usize, 0usize); while i < STATIC_TABLE.len() { let (k, v) = STATIC_TABLE[i]; let (mut j, mut m) = (0usize, 0usize); while j < k.len() { buf[off + j] = k[j]; j += 1; } while m < v.len() { buf[off + k.len() + m] = v[m]; m += 1; } let t = k.len() + v.len(); meta[i + 1] = (off as u16, k.len() as u8, t as u8); off += t; i += 1; } (buf, meta) };
    const STATIC_SPAN_HEADERS: [SpanHeader; 64] = { let (mut h, mut i) = ([SpanHeader { name: ZERO_SPAN, value: ZERO_SPAN }; 64], 0usize); while i < STATIC_TABLE.len() { let (o, nl, t) = STATIC_PACKED.1[i + 1]; h[i] = SpanHeader { name: Span { off: o as u32, len: nl as u32 }, value: Span { off: (o as u32) + (nl as u32), len: (t - nl) as u32 } }; i += 1; } h };
    const PACK_PROV: [u64; 16] = { let (mut t, mut i) = ([0u64; 16], 0usize); while i < 16 { t[i] = (i as u64).wrapping_mul(0x0000_2000_4000_8001) & 0x0001_0001_0001_0001; i += 1; } t };
    #[inline(always)] const fn pack_prov(flags: u8) -> u64 { PACK_PROV[(flags & 0x0F) as usize] }
    const STATIC_PROV_FLAGS: [u8; 64] = { let (mut f, mut i) = ([0u8; 64], 1usize); while i <= STATIC_TABLE.len() { f[i] = PROV_VALID_VALUE | if i >= 15 && i != 57 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if i == 4 || i == 5 { PROV_VALID_PCHAR } else { 0 }; i += 1; } f };
    const STATIC_META_U32: [u32; 64] = { let (mut m, mut i) = ([0u32; 64], 1usize); while i <= STATIC_TABLE.len() { let ((o, nl, t), rk) = (STATIC_PACKED.1[i], match i { 1 => RK_AUTH, 2 | 3 => RK_METHOD, 4 | 5 => RK_PATH, 6 | 7 => RK_SCHEME, 28 => RK_CL, 8..=14 | 38 | 57 => RK_OTHER, _ => RK_REG }); m[i] = (o as u32) | ((nl as u32) << 12) | ((t as u32) << 18) | ((STATIC_PROV_FLAGS[i] as u32) << 24) | ((rk as u32) << 28); i += 1; } m };
    #[inline(always)] const fn map_str_err(e: StringCodecError) -> H2Error { match e { StringCodecError::IntegerOverflow => H2Error::IntegerOverflow, StringCodecError::TooLarge => H2Error::HeaderListTooLarge, StringCodecError::InvalidHuffman => H2Error::InvalidHuffman, _ => H2Error::CompressionError } }
    /// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
    #[inline] pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> { let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Overflow => H2Error::IntegerOverflow, _ => H2Error::CompressionError })?; Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n)) }
    /// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
    #[inline(always)] pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) { prefixed_int::encode(value as u64, prefix_bits, prefix_mask, out); }
    #[inline(always)] fn encode_string(s: &[u8], use_huffman: bool, out: &mut Vec<u8>) { let slen = s.len(); if slen < 127 { if use_huffman && slen > 2 { let start = out.len(); out.resize(start + slen, 0); if let Some(hlen) = huffman_encode_into_slice(s, &mut out[start + 1..]) { out[start] = 0x80 | (hlen as u8); out.truncate(start + 1 + hlen); return; } out.push(0); out[start] = slen as u8; out[start + 1..].copy_from_slice(s); return; } out.reserve(1 + slen); out.push(slen as u8); out.extend_from_slice(s); return; } encode_string_prefixed_vec(s, 7, 0x80, 0x00, use_huffman, out); }
    #[inline(always)] fn push_str_staged(stage: &mut [u8; 512], pos: &mut usize, out: &mut Vec<u8>, s: &[u8], use_huffman: bool) -> bool { let slen = s.len(); if slen < 127 { let mut flushed = false; if *pos + 1 + slen > stage.len() { out.extend_from_slice(&stage[..*pos]); *pos = 0; flushed = true; } let p = *pos; if use_huffman && slen > 2 && let Some(hlen) = huffman_encode_into_slice(s, &mut stage[p + 1..p + slen]) { stage[p] = 0x80 | (hlen as u8); *pos = p + 1 + hlen; return flushed; } stage[p] = slen as u8; stage[p + 1..p + 1 + slen].copy_from_slice(s); *pos = p + 1 + slen; flushed } else { if *pos > 0 { out.extend_from_slice(&stage[..*pos]); *pos = 0; } encode_string_prefixed_vec(s, 7, 0x80, 0x00, use_huffman, out); true } }
    #[inline] fn compute_fast_req(hdrs: &[SpanHeader], buf: &[u8], prov: u64, rk_p: u64) -> Option<FastReqCache> {
        let n = hdrs.len(); if !(4..=16).contains(&n) { return None; }
        let (m_sp, s_sp, a_sp, p_sp, a_i, p_i) = if (rk_p & 0xFFFF) == 0x4321 { (hdrs[0].value, hdrs[1].value, hdrs[2].value, hdrs[3].value, 2usize, 3usize) } else { let (mut idx, mut seen, mut p4) = ([0usize; 4], 0u8, (rk_p & 0xFFFF) as u16); for i in 0..4 { let r = (p4 & 0xF) as u8; p4 >>= 4; if r == 0 || r > 4 { return None; } let b = 1u8 << (r - 1); if (seen & b) != 0 { return None; } seen |= b; idx[(r - 1) as usize] = i; } (hdrs[idx[0]].value, hdrs[idx[1]].value, hdrs[idx[2]].value, hdrs[idx[3]].value, idx[2], idx[3]) };
        let rest = rk_p >> 16; let cl_idx = if rest == 0 { None } else { let tz = rest.trailing_zeros() & !3; if (rest >> tz) != 5 { return None; } Some(4 + ((tz >> 2) as usize)) };
        let mut reg_mask = ((1u64 << n) - 1) & !0xFu64; if let Some(ci) = cl_idx { reg_mask &= !(1u64 << ci); } let (valid_value, valid_pchar) = ((prov >> 16) & 0xFFFF, prov >> 48);
        if (valid_value & reg_mask) != reg_mask || ((valid_pchar >> p_i) & 1) == 0 { return None; }
        let path = p_sp.as_slice(buf); if path.first() != Some(&b'/') || path.get(1) == Some(&b'/') || (((valid_pchar >> a_i) & 1) == 0 && !host_valid(a_sp.as_slice(buf))) { return None; }
        let (has_cl, cl_val) = if let Some(ci) = cl_idx { (true, parse_content_length(hdrs[ci].value.as_slice(buf))?) } else { (false, 0) }; Some(FastReqCache { method: m_sp, scheme: s_sp, authority: a_sp, path: p_sp, cl_val, has_cl }) }
    #[derive(Clone, Copy, Debug, Default)] struct ExactSlot { tag: u32, off: u32, nl_vl: u32, hash: u32 }
    /// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction.
    #[derive(Clone, Debug)] pub struct DynamicTable { arena: DynamicArena<u8> }
    /// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
    #[derive(Clone, Debug)] pub struct HeaderBlockScratch { block: FieldBlock, block_stamp: u64, static_indices: [u8; STATIC_FAST_CAP], static_len: u8, priority_val: Span, fast_req: FastReqCache, max_name_len: u16, never_indexed_mask: u16, fast_req_valid: bool, slow_dirty: bool }
    /// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
    #[derive(Clone, Debug)] pub struct HpackDecoder { dynamic: DynamicTable, protocol_max_table_size: usize, required_table_size_update: Option<usize>, dyn_gen: u64, last_replace_gen: u64, last_replace_key: u64, has_dyn_priority: bool, cache: Option<Box<DecCache>> }
    /// RFC 7541 HPACK encoder with compact O(1) seeded bounded open-addressed dynamic-table hash indexing and single-pass Huffman compression.
    #[derive(Clone, Debug)] pub struct HpackEncoder { dynamic: DynamicTable, exact_slots: ExactHashIndex, name_slots: DynHashIndex, hash_seed: u64, last_data_len: usize, dyn_gen: u64, use_huffman: bool, announced_size: usize, pending_min_size: Option<usize>, pending_final_size: Option<usize>, enc_cache: Option<Box<EncCache>> }
}

macro_rules! define_hash_index {
    ($name:ident, $slot:ty, $empty:expr, |$s:ident| $tag:expr) => {
        #[derive(Clone, Debug)] struct $name { slots: Vec<$slot>, used: usize }
        impl $name {
            compact_items! {
                #[inline] const fn new() -> Self { Self { slots: Vec::new(), used: 0 } }
                #[inline] fn clear(&mut self) { if self.used > 0 { self.slots.fill($empty); self.used = 0; } }
                #[cold] #[inline(never)] fn init(&mut self, cap: usize) { self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), $empty); self.used = 0; }
                #[inline(always)] fn insert(&mut self, hash: usize, val: $slot, dropped: u32, count: u32) -> bool { if self.slots.is_empty() { self.init(HASH_INIT_CAP); } let (mask, mut i) = (self.slots.len() - 1, hash & (self.slots.len() - 1)); for _ in 0..HASH_MAX_PROBE { let $s = self.slots[i]; let cur: u32 = $tag; if cur == 0 { self.slots[i] = val; self.used += 1; return self.used * 4 >= self.slots.len() * 3; } else if cur.wrapping_sub(1).wrapping_sub(dropped) >= count { self.slots[i] = val; return false; } i = (i + 1) & mask; } self.slots[(i.wrapping_sub(1)) & mask] = val; self.slots.len() < (count as usize).saturating_mul(4).max(HASH_INIT_CAP) }
            }
        }
    };
}
define_hash_index!(ExactHashIndex, ExactSlot, ExactSlot::default(), |s| s.tag);
define_hash_index!(DynHashIndex, u32, 0, |s| s);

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
        #[inline(always)] headers(&self) -> &[SpanHeader] => self.block.headers(), "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => self.block.len(), "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.block.is_empty(), "Returns `true` when no headers are stored.";
    }
    compact_items! {
        /// Creates an empty scratch buffer backed purely by inline storage.
        #[inline] pub const fn new() -> Self { Self { block: FieldBlock::new(), block_stamp: 0, static_indices: [0; STATIC_FAST_CAP], static_len: 0, priority_val: SPAN_NONE, fast_req: EMPTY_FAST_REQ, max_name_len: 0, never_indexed_mask: 0, fast_req_valid: false, slow_dirty: false } }
        /// Clears decoded headers while preserving allocated capacity.
        #[inline(always)] pub fn clear(&mut self) { (self.block_stamp, self.static_len, self.priority_val, self.fast_req_valid, self.never_indexed_mask, self.slow_dirty) = (0, 0, SPAN_NONE, false, 0, false); self.block.clear(); }
        #[cold] #[inline(never)] fn materialize_static(&mut self) { let n = self.static_len as usize; if n == 0 { return; } (self.block_stamp, self.static_len, self.fast_req_valid, self.never_indexed_mask, self.slow_dirty) = (0, 0, false, 0, false); self.block.clear(); for i in 0..n { let idx = (self.static_indices[i] & 0x7F) as usize; let (off, nlen, total) = STATIC_PACKED.1[idx]; self.block.push_packed_pair_padded(&STATIC_PACKED.0, off as usize, total as usize, nlen as usize, STATIC_PROV_FLAGS[idx]); } }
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
        #[inline(always)] pub(crate) fn validation_provenance(&self) -> ValidationProvenance { if self.static_len == 0 { return self.block.validation_provenance(); } let mut p = 0u64; for (i, &raw) in self.static_indices[..self.static_len as usize].iter().enumerate() { p |= pack_prov(STATIC_PROV_FLAGS[(raw & 63) as usize]) << i; } ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 } }
        #[inline(always)] pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> { if !self.fast_req_valid { return None; } let (n, f) = (self.block.len(), self.fast_req); if n > cfg.max_headers || (self.max_name_len as usize) > cfg.max_name || self.block.buffer().len() > cfg.max_value || (f.path.len as usize) > cfg.max_target || (f.has_cl && f.cl_val > cfg.max_content_length) { return None; } Some(BinaryRequestHead { method: f.method, scheme: Some(f.scheme), authority: Some(f.authority), path: Some(f.path), protocol: None, host: None, priority: None, content_length: f.has_cl.then_some(f.cl_val), regular_start: 4, header_count: n }) }
        #[inline(always)] pub(crate) const fn priority_value(&self) -> Option<Span> { if self.priority_val.off == u32::MAX { None } else { Some(self.priority_val) } }
        #[inline] pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> { if self.static_len != 0 { self.materialize_static(); } (self.block_stamp, self.fast_req_valid) = (0, false); ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(val_prefix.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge); Ok(self.block.push_prefixed(name, val_prefix, value)) }
        #[inline] pub(crate) fn push_raw_lower_name(&mut self, name: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> { if self.static_len != 0 { self.materialize_static(); } (self.block_stamp, self.fast_req_valid) = (0, false); ensure!(self.block.buffer().len().saturating_add(name.len()).saturating_add(value.len()) <= u32::MAX as usize, H2Error::HeaderListTooLarge); Ok(self.block.push_lower_name(name, value)) }
        #[inline(always)] pub(crate) fn fresh_inline_parts(&mut self) -> marbhttp_header_secure::binary_http::FieldBlockInlineParts<'_> { self.block_stamp = 0; self.block.inline_parts_mut().unwrap() }
    }
}

type LitMiss = (usize, usize, usize, u8, u8, bool);
impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }
    compact_items! {
        /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
        #[inline] pub const fn new(protocol_max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: None, dyn_gen: 0, last_replace_gen: u64::MAX, last_replace_key: 0, has_dyn_priority: false, cache: None } }
        /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced.
        #[inline] pub fn set_protocol_max_table_size(&mut self, max_size: usize) { self.protocol_max_table_size = max_size; if max_size < self.dynamic.max_size() { self.dynamic.set_max_size(max_size); self.dyn_gen = self.dyn_gen.wrapping_add(1); self.required_table_size_update = Some(self.required_table_size_update.map_or(max_size, |m| m.min(max_size))); } else if let Some(req) = self.required_table_size_update { self.required_table_size_update = Some(req.min(max_size)); } }
        #[inline] pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) { self.protocol_max_table_size = self.protocol_max_table_size.max(max_size); if max_size > self.dynamic.max_size() { self.dynamic.set_max_size(max_size); self.dyn_gen = self.dyn_gen.wrapping_add(1); } }
        #[cold] #[inline(never)] fn alloc_cache(slot: &mut Option<Box<DecCache>>) -> &mut DecCache { slot.insert(Box::new(DecCache { seed: next_seed32(), lit: [EMPTY_LIT_SLOT; LIT_SLOTS], blocks: [EMPTY_BLOCK_SLOT; BLOCK_SLOTS] })) }
        #[inline(always)] fn replay_block_inserts(dynamic: &mut DynamicTable, has_dyn_priority: &mut bool, slot: &BlockSlot) -> bool {
            let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask); if max_sz == 0 { dynamic.arena.clear(); return true; }
            let (mut acc, mut surv, mut evicted) = (0usize, 0u16, false);
            while mask != 0 { let i = 15 - (mask.leading_zeros() as usize); mask &= !(1u16 << i); let h = slot.headers[i]; let esz = (h.name.len + h.value.len) as usize + HPACK_ENTRY_OVERHEAD; if acc + esz > max_sz { evicted = true; break; } acc += esz; surv |= 1u16 << i; }
            if evicted { dynamic.arena.clear(); }
            while surv != 0 { let i = surv.trailing_zeros() as usize; surv &= surv - 1; let (h, meta) = (slot.headers[i], slot.ins_meta[i]); if (meta & DYN_META_IS_PRIORITY) != 0 { *has_dyn_priority = true; } let (off, nl, tot) = (h.name.off as usize, h.name.len as usize, (h.name.len + h.value.len) as usize); dynamic.arena.insert_packed(&slot.dec[off..off + tot], nl, meta, true); }
            evicted }
        #[cold] #[inline(never)] fn decode_lit_miss(dynamic: &DynamicTable, cache: &mut [LitSlot; LIT_SLOTS], block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize) -> Result<Option<LitMiss>, H2Error> {
            let b = block[pos];
            if (b & 0x80) != 0 {
                if b == 0x80 || b == 0xFF { return Ok(None); } let idx = (b & 0x7F) as usize;
                let (total, nlen, meta, r_dyn) = if idx <= STATIC_TABLE.len() { let m = STATIC_META_U32[idx]; let total = ((m >> 18) & 0x3F) as usize; if bpos + total > FIELD_BLOCK_INLINE_BUF { return Ok(None); } let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]); (total, ((m >> 12) & 0x3F) as usize, ((m >> 24) as u8) & 0x7F, false) }
                else { let (padded, off, total, nl, meta) = dynamic.get_entry_padded(idx - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?; if bpos + total > FIELD_BLOCK_INLINE_BUF { return Ok(None); } copy_short_padded(ibuf, bpos, padded, off, total); (total, nl, meta, true) };
                return Ok(Some((pos + 1, nlen, total, meta, 0, r_dyn)));
            }
            let (index, mut vpos, mode) = if b < 0x20 { let low = b & 0x0F; let (idx, ni) = if low < 0x0F { (low as usize, 1) } else { decode_int_cold(&block[pos..], 4)? }; (idx, pos + ni, b >> 4) } else if (b & 0xC0) == 0x40 { let low = b & 0x3F; let (idx, ni) = if low < 0x3F { (low as usize, 1) } else { decode_int_cold(&block[pos..], 6)? }; (idx, pos + ni, 2u8) } else { return Err(H2Error::InvalidDynamicTableSizeUpdate); };
            let (nlen, name_prov, rk, is_prio, r_dyn) = if index.wrapping_sub(1) < STATIC_TABLE.len() {
                let m = STATIC_META_U32[index]; let nl = ((m >> 12) & 0x3F) as usize; if bpos + nl > FIELD_BLOCK_INLINE_BUF { return Ok(None); }
                let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]); let raw_rk = ((m >> 28) & 7) as u8;
                (nl, ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk }, false, false)
            } else if index == 0 {
                let (raw_n, np, n_huff) = split_hpack_str_at(block, vpos)?; vpos = np;
                let (nl, nf) = if n_huff && !raw_n.is_empty() { match huffman_decode_into_slice_checked(raw_n, &mut ibuf[bpos..FIELD_BLOCK_INLINE_BUF]) { Ok(v) => v, Err(HuffmanError::OutputTooLarge) => return Ok(None), Err(_) => return Err(H2Error::InvalidHuffman) } } else { let rl = raw_n.len(); if bpos + rl > FIELD_BLOCK_INLINE_BUF { return Ok(None); } ibuf[bpos..bpos + rl].copy_from_slice(raw_n); (rl, 0u8) };
                let nb = &ibuf[bpos..bpos + nl]; let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0 || (!n_huff && is_valid_strict_header_name(nb)); let non_forb = clean_n && nl > 0 && nb != b"te" && !is_forbidden_header_name(nb);
                let rk = if non_forb { if nl == 4 && nb == b"host" { RK_OTHER } else if nl == 14 && nb == b"content-length" { RK_CL } else { RK_REG } } else if nb == b":path" { RK_PATH } else if nb == b":authority" { RK_AUTH } else { RK_OTHER };
                (nl, u8::from(clean_n) | (u8::from(non_forb) << 2), rk, nl == 8 && nb == b"priority", false)
            } else { let (padded, off, _, nl, meta) = dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?; if bpos + nl > FIELD_BLOCK_INLINE_BUF { return Ok(None); } copy_short_padded(ibuf, bpos, padded, off, nl); (nl, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0, true) };
            let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?; let vstart = bpos + nlen;
            let (vlen, vf) = if v_huff && !raw_v.is_empty() { match huffman_decode_into_slice_checked(raw_v, &mut ibuf[vstart..FIELD_BLOCK_INLINE_BUF]) { Ok(v) => v, Err(HuffmanError::OutputTooLarge) => return Ok(None), Err(_) => return Err(H2Error::InvalidHuffman) } } else { let rl = raw_v.len(); if vstart + rl > FIELD_BLOCK_INLINE_BUF { return Ok(None); } ibuf[vstart..vstart + rl].copy_from_slice(raw_v); (rl, if v_huff { HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR } else { 0 }) };
            let vb = &ibuf[vstart..vstart + vlen]; let v_ok = (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb));
            let p_ok = if rk == RK_AUTH { host_valid(vb) } else { (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (!v_huff && rk == RK_PATH && is_valid_strict_pchar(vb)) };
            let (meta, total, wlen) = (name_prov | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3) | ((rk & 7) << 4) | (u8::from(is_prio) << 7), nlen + vlen, next_pos - pos);
            if !r_dyn && (4..=LIT_WIRE_MAX).contains(&wlen) && total <= LIT_DEC_MAX {
                let wire = &block[pos..next_pos]; let first4 = u32::from_ne_bytes(*wire.first_chunk::<4>().unwrap()); let base = (((first4.wrapping_mul(0x9e37_79b1)) >> 27) as usize) << 1;
                let way = if cache[base].wire_len == 0 || cache[base].first4 == first4 { 0 } else if cache[base + 1].wire_len == 0 || cache[base + 1].first4 == first4 { 1 } else { let w = (cache[base]._pad[0] & 1) as usize; cache[base]._pad[0] ^= 1; w };
                let s = &mut cache[base + way]; (s.first4, s.wire_len, s.nlen, s.total, s.meta, s.mode) = (first4, wlen as u8, nlen as u8, total as u8, meta, mode);
                s.wire[..wlen].copy_from_slice(wire); s.dec[..total].copy_from_slice(&ibuf[bpos..bpos + total]);
            } Ok(Some((next_pos, nlen, total, meta, mode, r_dyn)))
        }
        #[inline(always)] fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let (padded, off, total, nlen, meta) = if index <= STATIC_TABLE.len() { let m = STATIC_META_U32[index]; (&STATIC_PACKED.0[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8) } else { self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)? };
            *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD); ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge); scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
            if self.has_dyn_priority && (meta & DYN_META_IS_PRIORITY) != 0 && scratch.priority_val.off == u32::MAX && let Some(h) = scratch.block.headers().last() { scratch.priority_val = h.value; } Ok(())
        }
        /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
        #[inline(always)] pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
            let (max_list, len) = (max_header_list_size.min(u32::MAX as usize), block.len());
            if len != 0 && (scratch.static_len as usize) == len && self.required_table_size_update.is_none() && max_list >= STATIC_FAST_CAP * 60 && if len == 6 { ((u32::from_ne_bytes([scratch.static_indices[0], scratch.static_indices[1], scratch.static_indices[2], scratch.static_indices[3]]) ^ u32::from_ne_bytes([block[0], block[1], block[2], block[3]])) | ((u16::from_ne_bytes([scratch.static_indices[4], scratch.static_indices[5]]) ^ u16::from_ne_bytes([block[4], block[5]])) as u32)) == 0 } else { eq_flat(&scratch.static_indices[..len], block) } { return Ok(()); }
            if self.required_table_size_update.is_none() & !block.is_empty() & (len <= STATIC_FAST_CAP) & (max_list >= STATIC_FAST_CAP * 60) {
                if scratch.slow_dirty || scratch.block.len() > 16 || scratch.block.inline_parts_mut().is_none() { scratch.clear(); }
                if let Some(parts) = scratch.block.inline_parts_mut() { let mut ok = true; for i in 0..len { let b = block[i]; let idx0 = b.wrapping_sub(0x81); ok &= idx0 < 61; scratch.static_indices[i] = b; parts.headers[i] = STATIC_SPAN_HEADERS[(idx0 & 63) as usize]; } if ok { (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0); (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.fast_req_valid, scratch.never_indexed_mask) = (0, len as u8, SPAN_NONE, false, 0); return Ok(()); } (*parts.buf_len, *parts.hdr_len, *parts.prov_packed, scratch.block_stamp, scratch.static_len) = (0, 0, 0, 0, 0); } }
            self.decode_loop(block, max_list, scratch) }
        #[inline(always)] pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> { self.decode_loop(block, max_header_list_size.min(u32::MAX as usize), scratch) }
        #[cold] #[inline(never)] fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
            let (mut pos, mut updates) = (0usize, 0u8);
            while pos < block.len() && (block[pos] & 0xE0) == 0x20 { updates += 1; ensure!(updates <= 2, H2Error::InvalidDynamicTableSizeUpdate); let (new_max, n) = decode_int(&block[pos..], 5)?; pos += n; ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate); self.dynamic.set_max_size(new_max); self.dyn_gen = self.dyn_gen.wrapping_add(1); if self.required_table_size_update.is_some_and(|req| new_max <= req) { self.required_table_size_update = None; } }
            ensure!(self.required_table_size_update.is_none(), H2Error::InvalidDynamicTableSizeUpdate); Ok(pos)
        }
        #[cold] #[inline(never)] fn insert_dyn_cold(dynamic: &mut DynamicTable, has_dyn_priority: &mut bool, dyn_gen: &mut u64, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
            let ((name_prov, vf, name_known, is_prio), mut rk, (nb, vb)) = (((packed & 0xFF) as u8, ((packed >> 8) & 0xFF) as u8, (packed & (1 << 16)) != 0, (packed & (1 << 17)) != 0), ((packed >> 20) & 7) as u8, (name_span.as_slice(buf), val_span.as_slice(buf)));
            let (nc, nf) = if name_known { ((name_prov & PROV_VALID_NAME) != 0, (name_prov & PROV_NON_FORBIDDEN) != 0) } else { let c = (name_prov & PROV_VALID_NAME) != 0 || is_valid_strict_header_name(nb); let f = (name_prov & PROV_NON_FORBIDDEN) != 0 || (c && nb != b"te" && !is_forbidden_header_name(nb)); if !c && nb == b":path" { rk = RK_PATH; } else if !c && nb == b":authority" { rk = RK_AUTH; } else if c && f { rk = if nb.len() == 4 && nb == b"host" { RK_OTHER } else if nb.len() == 14 && nb == b"content-length" { RK_CL } else { RK_REG }; } (c, f) };
            let (vc, pc) = ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_valid_strict_header_value(vb), if rk == RK_AUTH { host_valid(vb) } else { (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (rk == RK_PATH && is_valid_strict_pchar(vb)) });
            if is_prio { *has_dyn_priority = true; } let meta = u8::from(nc) | (u8::from(vc) << 1) | (u8::from(nf) << 2) | (u8::from(pc) << 3) | ((rk & 7) << 4) | (u8::from(is_prio) << 7);
            if val_span.off == name_span.off + name_span.len { let s = name_span.off as usize; dynamic.arena.insert_packed(&buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta, true); } else { dynamic.insert_with_meta(nb, vb, meta); }
            *dyn_gen = dyn_gen.wrapping_add(1);
        }
        #[cold] #[inline(never)] fn clear_err(scratch: &mut HeaderBlockScratch, e: H2Error) -> H2Error { scratch.clear(); e }
        #[cold] #[inline(never)] fn copy_block_slot(slot: &BlockSlot, scratch: &mut HeaderBlockScratch) {
            if scratch.slow_dirty || scratch.block.len() > 16 || scratch.block.inline_parts_mut().is_none() { scratch.clear(); }
            let (parts, dl, hl) = (scratch.block.inline_parts_mut().unwrap(), slot.dec_len as usize, slot.hdr_len as usize);
            copy_padded_32(parts.buf, &slot.dec, dl); copy_hdrs_fast(parts.headers, &slot.headers, hl); (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
            (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) = (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
        }
        #[cold] #[inline(never)] fn replay_block_slot(&mut self, bidx: usize, rkey: u64) {
            let Self { dynamic, cache, has_dyn_priority, dyn_gen, last_replace_gen, last_replace_key, .. } = self;
            let evicted = Self::replay_block_inserts(dynamic, has_dyn_priority, &cache.as_deref().unwrap().blocks[bidx]);
            *dyn_gen = dyn_gen.wrapping_add(1);
            if evicted { (*last_replace_gen, *last_replace_key) = (*dyn_gen, rkey); }
        }
        #[inline(always)] fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let can_cache = self.required_table_size_update.is_none() && !block.is_empty() && block.len() <= BLOCK_WIRE_MAX && (block[0] & 0xE0) != 0x20;
            if can_cache && let Some(cache) = self.cache.as_deref() { let bidx = block_slot_idx(block); let slot = &cache.blocks[bidx];
                if (slot.wire_len as usize) == block.len() && max_list >= (slot.list_size as usize) && ((slot.flags & BF_READS_DYN) == 0 || slot.dyn_gen == self.dyn_gen) && eq_bytes_eq_len(&slot.wire[..block.len()], block) {
                    if scratch.block_stamp != slot.stamp { Self::copy_block_slot(slot, scratch); }
                    if (slot.flags & BF_MUTATES_DYN) != 0 {
                        let rkey = slot.dyn_gen.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((bidx as u64) << 56) ^ (self.dynamic.max_size() as u64);
                        if self.last_replace_gen != self.dyn_gen || self.last_replace_key != rkey { self.replay_block_slot(bidx, rkey); }
                    } return Ok(()); } }
            self.decode_loop_miss(block, max_list, can_cache, scratch)
        }
        #[cold] #[inline(never)] fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            let pos = if self.required_table_size_update.is_some() || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) { match self.decode_leading_size_updates(block) { Ok(p) => p, Err(e) => return Err(Self::clear_err(scratch, e)) } } else { 0 };
            let (mut pos, mut bpos, mut hpos, mut prov, mut rk_packed, mut max_nl) = (pos, 0usize, 0usize, 0u64, 0u64, 0u16);
            if !self.has_dyn_priority && FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD <= max_list {
                if scratch.slow_dirty || scratch.block.len() > 16 { scratch.clear(); }
                if let Some(parts) = scratch.block.inline_parts_mut() {
                    let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ins_meta) = (parts.buf, parts.headers, false, 0u16, [0u8; 16]);
                    let Self { dynamic, cache, has_dyn_priority, dyn_gen, .. } = self; let dc = match cache.as_deref_mut() { Some(c) => c, None => Self::alloc_cache(cache) };
                    if pos < block.len() && block[pos].wrapping_sub(0x81) < 126 {
                        let (entries, dyn_buf, head, count) = dynamic.arena.ring_parts(); let (count, mask, top) = (if entries.is_empty() { 0 } else { count }, entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                        while pos < block.len() && hpos < 16 {
                            let bx = block[pos]; if bx.wrapping_sub(0x81) >= 126 { break; } let idx = (bx & 0x7F) as usize;
                            let (total, nlen, flags, rk) = if idx <= STATIC_TABLE.len() { let m = STATIC_META_U32[idx]; let total = ((m >> 18) & 0x3F) as usize; if bpos + total > FIELD_BLOCK_INLINE_BUF { break; } let o = (m & 0xFFF) as usize; ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED.0[o..o + 32]); (total, ((m >> 12) & 0x3F) as usize, (m >> 24) as u8, ((m >> 28) & 7) as u8) }
                            else { reads_dyn = true; let dyn_idx = idx - STATIC_TABLE.len() - 1; if dyn_idx >= count { return Err(Self::clear_err(scratch, H2Error::InvalidTableIndex)); } let e = entries[top.wrapping_sub(dyn_idx) & mask]; let total = (e.name_len + e.val_len) as usize; if bpos + total > FIELD_BLOCK_INLINE_BUF { break; } copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total); (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7) };
                            ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                            prov |= pack_prov(flags) << hpos; rk_packed |= (rk as u64) << (hpos * 4); max_nl = max_nl.max(nlen as u16); bpos += total; hpos += 1; pos += 1; }
                        if pos == block.len() {
                            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, prov); let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], prov, rk_packed);
                            (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) = (0, 0, SPAN_NONE, 0, max_nl, freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some());
                            if can_cache { let stamp = next_block_stamp(dc.seed); let s = &mut dc.blocks[block_slot_idx(block)]; (s.stamp, s.dyn_gen, s.prov, s.priority_val, s.fast_req, s.wire_len, s.dec_len, s.list_size, s.max_name_len, s.never_indexed_mask, s.ins_mask, s.hdr_len, s.flags) = (stamp, *dyn_gen, prov, SPAN_NONE, scratch.fast_req, block.len() as u16, bpos as u16, (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u16, max_nl, 0, 0, hpos as u8, (u8::from(reads_dyn) * BF_READS_DYN) | (u8::from(freq.is_some()) * BF_REQ_VALID)); s.headers[..hpos].copy_from_slice(&ihdrs[..hpos]); s.wire[..block.len()].copy_from_slice(block); s.dec[..bpos].copy_from_slice(&ibuf[..bpos]); scratch.block_stamp = stamp; } return Ok(()); } }
                    let (mut ni_mask, mut prio_val) = (0u16, SPAN_NONE);
                    let res: Result<(), H2Error> = (|| {
                        while pos < block.len() && hpos < 16 {
                            let (next_pos, nlen, total, meta, mode, r_dyn) = if let Some(c4) = block[pos..].first_chunk::<4>() {
                                let first4 = u32::from_ne_bytes(*c4); let base = (((first4.wrapping_mul(0x9e37_79b1)) >> 27) as usize) << 1; let s = if dc.lit[base].first4 == first4 { &dc.lit[base] } else { &dc.lit[base + 1] }; let wlen = s.wire_len as usize;
                                if s.first4 == first4 && wlen != 0 && pos + wlen <= block.len() && eq_bytes_eq_len(&s.wire[..wlen], &block[pos..pos + wlen]) { let total = s.total as usize; if bpos + total > FIELD_BLOCK_INLINE_BUF { break; } ibuf[bpos..bpos + 32].copy_from_slice(&s.dec[..32]); if total > 32 { ibuf[bpos + total - 32..bpos + total].copy_from_slice(&s.dec[total - 32..total]); } (pos + wlen, s.nlen as usize, total, s.meta, s.mode, false) }
                                else { let Some(v) = Self::decode_lit_miss(dynamic, &mut dc.lit, block, pos, ibuf, bpos)? else { break }; v }
                            } else { let Some(v) = Self::decode_lit_miss(dynamic, &mut dc.lit, block, pos, ibuf, bpos)? else { break }; v };
                            reads_dyn |= r_dyn; let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                            ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                            prov |= pack_prov(meta) << hpos; rk_packed |= (((meta >> 4) & 7) as u64) << (hpos * 4); max_nl = max_nl.max(nlen as u16); ni_mask |= ((mode & 1) as u16) << hpos;
                            if (meta & DYN_META_IS_PRIORITY) != 0 && prio_val.off == u32::MAX { prio_val = val_span; }
                            let name_off = bpos; bpos += total; pos = next_pos;
                            if mode == 2 { ins_mask |= 1u16 << hpos; ins_meta[hpos] = meta; if (meta & DYN_META_IS_PRIORITY) != 0 { *has_dyn_priority = true; } dynamic.arena.insert_packed(&ibuf[name_off..bpos], nlen, meta, true); *dyn_gen = dyn_gen.wrapping_add(1); } hpos += 1; } Ok(()) })();
                    if let Err(e) = res { return Err(Self::clear_err(scratch, e)); }
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, prov); (scratch.block_stamp, scratch.static_len, scratch.never_indexed_mask, scratch.priority_val, scratch.max_name_len) = (0, 0, ni_mask, prio_val, max_nl);
                    if pos == block.len() {
                        let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], prov, rk_packed); (scratch.fast_req, scratch.fast_req_valid) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some());
                        if can_cache && !(reads_dyn && ins_mask != 0) { let stamp = next_block_stamp(dc.seed); let s = &mut dc.blocks[block_slot_idx(block)]; let fl = (u8::from(reads_dyn) * BF_READS_DYN) | (u8::from(ins_mask != 0) * BF_MUTATES_DYN) | (u8::from(freq.is_some()) * BF_REQ_VALID); (s.stamp, s.dyn_gen, s.prov, s.priority_val, s.fast_req, s.wire_len, s.dec_len, s.list_size, s.max_name_len, s.never_indexed_mask, s.ins_mask, s.hdr_len, s.flags, s.ins_meta) = (stamp, *dyn_gen, prov, prio_val, scratch.fast_req, block.len() as u16, bpos as u16, (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u16, max_nl, ni_mask, ins_mask, hpos as u8, fl, ins_meta); s.headers[..hpos].copy_from_slice(&ihdrs[..hpos]); s.wire[..block.len()].copy_from_slice(block); s.dec[..bpos].copy_from_slice(&ibuf[..bpos]); scratch.block_stamp = stamp; }
                        return Ok(()); }
                    return self.decode_loop_slow(block, (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list), scratch); } }
            scratch.clear(); self.decode_loop_slow(block, (pos, 0, max_list), scratch) }
        #[cold] #[inline(never)] fn decode_loop_slow(&mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
            (scratch.block_stamp, scratch.slow_dirty) = (0, true);
            while pos < block.len() {
                let b = block[pos];
                if (b & 0x80) != 0 { ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex); let (index, n) = if b < 0xFF { ((b & 0x7F) as usize, 1) } else { decode_int(&block[pos..], 7)? }; pos += n; self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?; continue; }
                ensure!((b & 0xE0) != 0x20, H2Error::InvalidDynamicTableSizeUpdate);
                let (pb, mask, mode) = if (b & 0xC0) == 0x40 { (6u8, 0x3Fu8, 2u8) } else { (4u8, 0x0Fu8, (b >> 4) & 1) };
                let low = b & mask; let index = if low < mask { pos += 1; low as usize } else { let (idx, n) = decode_int(&block[pos..], pb)?; pos += n; idx };
                let rem_budget = max_list.saturating_sub(list_size); ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge); let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
                let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_TABLE.len() {
                    let m = STATIC_META_U32[index]; let nl = ((m >> 12) & 0x3F) as usize; ensure!(nl <= max_kv, H2Error::HeaderListTooLarge); let raw_rk = ((m >> 28) & 7) as u8;
                    (scratch.block.append_bytes_padded(&STATIC_PACKED.0, (m & 0xFFF) as usize, nl), ((m >> 24) as u8) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
                } else if index == 0 {
                    let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?; pos += n;
                    let (nb, clean_n) = (span.as_slice(scratch.block.buffer()), (nf & HUFF_FLAG_CLEAN_NAME) != 0 && span.len != 0); let non_forb = clean_n && nb != b"te" && !is_forbidden_header_name(nb);
                    let rk = if non_forb { if nb.len() == 4 && nb == b"host" { RK_OTHER } else if nb.len() == 14 && nb == b"content-length" { RK_CL } else { RK_REG } } else { RK_OTHER };
                    (span, u8::from(clean_n) | (u8::from(non_forb) << 2), clean_n, rk, span.len == 8 && nb == b"priority")
                } else { let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_TABLE.len() - 1).ok_or(H2Error::InvalidTableIndex)?; ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge); (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0) };
                let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?; pos += n; list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
                scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, (vf & HUFF_FLAG_CLEAN_VALUE) != 0, (name_prov & PROV_NON_FORBIDDEN) != 0, (vf & HUFF_FLAG_CLEAN_PCHAR) != 0, (mode & 1) != 0);
                if is_prio && scratch.priority_val.off == u32::MAX { scratch.priority_val = val_span; }
                if mode == 2 { Self::insert_dyn_cold(&mut self.dynamic, &mut self.has_dyn_priority, &mut self.dyn_gen, scratch.block.buffer(), name_span, val_span, (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20)); }
            } scratch.fast_req_valid = false; Ok(())
        }
    }
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! { #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table."; }
    compact_items! {
        /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
        #[inline] pub const fn new(max_table_size: usize) -> Self { Self { dynamic: DynamicTable::new(max_table_size), exact_slots: ExactHashIndex::new(), name_slots: DynHashIndex::new(), hash_seed: 0, last_data_len: 0, dyn_gen: 0, use_huffman: true, announced_size: max_table_size, pending_min_size: None, pending_final_size: None, enc_cache: None } }
        #[cold] #[inline(never)] fn init_seed(&mut self) -> u64 { let s = ((next_seed32() as u64) << 32) | (next_seed32() as u64) | 1; self.hash_seed = s; s }
        #[inline(always)] fn seed(&mut self) -> u64 { if self.hash_seed != 0 { self.hash_seed } else { self.init_seed() } }
        /// Enables or disables automatic Huffman encoding of string literals.
        #[inline] pub fn set_use_huffman(&mut self, use_huffman: bool) { self.use_huffman = use_huffman; }
        /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
        pub fn set_max_table_size(&mut self, new_max: usize) { if new_max != self.dynamic.max_size() || new_max < self.announced_size || self.pending_min_size.is_some() { self.queue_size_update(new_max); } }
        #[inline] pub(crate) fn queue_size_update(&mut self, new_max: usize) { self.dynamic.set_max_size(new_max); self.dyn_gen = self.dyn_gen.wrapping_add(1); if self.dynamic.is_empty() { self.exact_slots.clear(); self.name_slots.clear(); self.last_data_len = 0; } (self.pending_min_size, self.pending_final_size) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max)); }
        #[inline] pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) { if let Some(m) = self.pending_min_size { encode_int(m, 5, 0x20, out); if let Some(f) = self.pending_final_size && f != m { encode_int(f, 5, 0x20, out); } } }
        #[inline] pub(crate) fn commit_pending_size_updates(&mut self) { if let Some(m) = self.pending_min_size.take() { self.announced_size = self.pending_final_size.take().unwrap_or(m); } }
        #[cold] #[inline(never)] fn alloc_enc_cache(slot: &mut Option<Box<EncCache>>) -> &mut EncCache { slot.insert(Box::new(EncCache { sections: [EMPTY_ENC_SEC; ENC_SEC_SLOTS], stage: [0u8; 512] })) }
        #[inline(always)] fn enc_sec_matches(sec: &EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64) -> bool { if (sec.hdr_len as usize) != headers.len() || sec.flags != flags || ((flags & 2) != 0 && sec.dyn_gen != dyn_gen) { return false; } let mut rem = &sec.kv[..sec.kv_len as usize]; for (&(n, v), &packed) in headers.iter().zip(&sec.lens) { let (nl, vl) = (n.len(), v.len()); if ((nl ^ (packed & 0xFF) as usize) | (vl ^ (packed >> 8) as usize)) != 0 { return false; } let (pair, rest) = rem.split_at(nl + vl); if !eq_flat(&pair[..nl], n) || !eq_flat(&pair[nl..], v) { return false; } rem = rest; } true }
        #[cold] #[inline(never)] fn store_enc_sec(sec: &mut EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64, wire: &[u8]) { if wire.len() > ENC_SEC_WIRE_MAX || headers.len() > ENC_SEC_HDR_MAX { return; } let mut off = 0usize; for (i, &(n, v)) in headers.iter().enumerate() { if n.len() > u8::MAX as usize || v.len() > u8::MAX as usize || off + n.len() + v.len() > ENC_SEC_KV_MAX { return; } sec.lens[i] = (n.len() as u16) | ((v.len() as u16) << 8); sec.kv[off..off + n.len()].copy_from_slice(n); off += n.len(); sec.kv[off..off + v.len()].copy_from_slice(v); off += v.len(); } (sec.dyn_gen, sec.wire_len, sec.kv_len, sec.hdr_len, sec.flags) = (dyn_gen, wire.len() as u16, off as u16, headers.len() as u8, flags); sec.wire[..wire.len()].copy_from_slice(wire); }
        #[inline] fn encode_header_stateless(&self, name: &[u8], value: &[u8], mode: IndexingMode, dyn_active: bool, out: &mut Vec<u8>) {
            let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed);
            match mode {
                IndexingMode::Indexed => match find_static(name, value) {
                    Some((idx, true)) => out.push(0x80 | (idx as u8)),
                    Some((idx, false)) => { if dyn_active && let Some(didx) = self.find_dyn_exact(buf, seeded_hash_pair(seed, name, value) as usize, name, value) { encode_int(didx, 7, 0x80, out); return; } encode_int(idx, 4, if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10 } else { 0x00 }, out); encode_string(value, self.use_huffman, out); }
                    None => { if is_sensitive_header(name) { self.encode_literal_no_index(name, value, 0x10, out); return; } let nidx = if dyn_active { if let Some(didx) = self.find_dyn_exact(buf, seeded_hash_pair(seed, name, value) as usize, name, value) { encode_int(didx, 7, 0x80, out); return; } self.find_dyn_name(seeded_hash_slice(seed, name) as usize, name).unwrap_or(0) } else { 0 }; encode_int(nidx, 4, 0x00, out); if nidx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out); }
                },
                IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, if is_sensitive_header(name) { 0x10 } else { 0x00 }, out),
                IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out),
            }
        }
        #[cold] #[inline(never)] pub(crate) fn encode_into_stateless(&self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) { self.peek_pending_size_updates(out); let d = !self.dynamic.is_empty(); for &(n, v) in headers { self.encode_header_stateless(n, v, IndexingMode::Indexed, d, out); } }
        #[cold] #[inline(never)] pub(crate) fn encode_headers_with_modes_stateless(&self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) { self.peek_pending_size_updates(out); let d = !self.dynamic.is_empty(); for &(n, v, m) in headers { self.encode_header_stateless(n, v, m, d, out); } }
        #[cold] #[inline(never)] fn rebuild_indexes(&mut self) {
            let (seed, count, inserted, dropped) = (self.seed(), self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count());
            let need = (count * 2).max(HASH_INIT_CAP).next_power_of_two(); self.exact_slots.slots.clear(); self.exact_slots.init(need); self.name_slots.slots.clear(); self.name_slots.init(need); self.last_data_len = self.dynamic.arena.buffer().len();
            for rel in 0..count { if let Some((name, val)) = self.dynamic.get(rel) && let Some(e) = self.dynamic.arena.get_newest_meta(rel) { let tag = (inserted - rel as u64) as u32;
                if name.len() <= u16::MAX as usize && val.len() <= u16::MAX as usize { let h = seeded_hash_pair(seed, name, val); self.exact_slots.insert(h as usize, ExactSlot { tag, off: e.off, nl_vl: (name.len() as u32) | ((val.len() as u32) << 16), hash: h as u32 }, dropped as u32, count as u32); }
                if e.meta == 0 { self.name_slots.insert(seeded_hash_slice(seed, name) as usize, tag, dropped as u32, count as u32); } } }
        }
        #[inline(always)] fn find_dyn_exact(&self, buf: &[u8], he: usize, name: &[u8], value: &[u8]) -> Option<usize> {
            let (slots, nl, vl) = (self.exact_slots.slots.as_slice(), name.len(), value.len()); if slots.is_empty() || (nl | vl) > u16::MAX as usize { return None; }
            let (mask, dropped, count, inserted) = (slots.len() - 1, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32, self.dynamic.arena.insert_count() as u32);
            let (h32, want_nl_vl, mut i) = (he as u32, (nl as u32) | ((vl as u32) << 16), he & mask);
            for _ in 0..HASH_MAX_PROBE { let s = slots[i]; if s.tag == 0 { return None; } else if ((s.hash ^ h32) | (s.nl_vl ^ want_nl_vl)) == 0 && s.tag.wrapping_sub(1).wrapping_sub(dropped) < count { let e = &buf[s.off as usize..s.off as usize + nl + vl]; if eq_bytes_eq_len(&e[nl..], value) && eq_bytes_eq_len(&e[..nl], name) { return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(s.tag)) as usize); } } i = (i + 1) & mask; } None
        }
        #[inline] fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
            let slots = self.name_slots.slots.as_slice(); if slots.is_empty() { return None; }
            let (buf, (entries, head, count), mask) = (self.dynamic.arena.buffer(), self.dynamic.arena.entry_ring_parts(), slots.len() - 1);
            let (emask, dropped, inserted, mut i) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32, h_name & mask);
            for _ in 0..HASH_MAX_PROBE { let tag = slots[i]; if tag == 0 { return None; } let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize; if rel < count { let e = entries[head.wrapping_add(rel) & emask]; if e.meta == 0 && (e.name_len as usize) == name.len() && &buf[e.off as usize..e.off as usize + name.len()] == name { return Some(STATIC_TABLE.len() + 1 + (inserted.wrapping_sub(tag)) as usize); } } i = (i + 1) & mask; } None
        }
        #[inline] fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
            if self.dynamic.max_size() == 0 { return; } let prev_dl = self.last_data_len;
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else { if self.dynamic.is_empty() { self.exact_slots.clear(); self.name_slots.clear(); self.last_data_len = 0; } return; };
            let (tag, dropped, count, new_off) = ((abs + 1) as u32, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32, self.dynamic.arena.get_newest_meta(0).map_or(0, |e| e.off));
            self.last_data_len = self.dynamic.arena.buffer().len(); if tag == 0 || (new_off as usize) != prev_dl { self.rebuild_indexes(); return; }
            let mut need_rebuild = name.len() <= u16::MAX as usize && value.len() <= u16::MAX as usize && self.exact_slots.insert(h_exact, ExactSlot { tag, off: new_off, nl_vl: (name.len() as u32) | ((value.len() as u32) << 16), hash: h_exact as u32 }, dropped, count);
            if static_idx == 0 { need_rebuild |= self.name_slots.insert(h_name, tag, dropped, count); }
            if need_rebuild { self.rebuild_indexes(); }
        }
        #[inline(never)] fn encode_literal_field(&mut self, name_idx: usize, static_idx: u8, name: &[u8], value: &[u8], hashes: Option<(usize, usize)>, out: &mut Vec<u8>) {
            let (sens, vol, max_sz) = ((static_idx != 0 && ((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0) || (static_idx == 0 && is_sensitive_header(name)), static_idx != 0 && ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0, self.dynamic.max_size());
            let can_index = !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            if sens { encode_int(name_idx, 4, 0x10, out); } else if !can_index { encode_int(name_idx, 4, 0x00, out); } else { encode_int(name_idx, 6, 0x40, out); }
            if name_idx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out);
            if can_index { let seed = self.seed(); let (hn, he) = hashes.unwrap_or_else(|| (if static_idx != 0 { 0 } else { seeded_hash_slice(seed, name) as usize }, seeded_hash_pair(seed, name, value) as usize)); self.insert_dyn(hn, he, static_idx, name, value); }
        }
        #[cold] #[inline(never)] fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) { self.peek_pending_size_updates(out); self.commit_pending_size_updates(); }
        #[inline] fn encode_literal_no_index(&self, name: &[u8], value: &[u8], prefix_mask: u8, out: &mut Vec<u8>) { let nidx = find_static(name, value).map(|(i, _)| i).or_else(|| (!self.dynamic.is_empty()).then(|| self.find_dyn_name(seeded_hash_slice(self.hash_seed, name) as usize, name)).flatten()).unwrap_or(0); encode_int(nidx, 4, prefix_mask, out); if nidx == 0 { encode_string(name, self.use_huffman, out); } encode_string(value, self.use_huffman, out); }
        #[inline(always)] fn encode_indexed_header(&mut self, name: &[u8], value: &[u8], dyn_active: bool, out: &mut Vec<u8>) {
            match find_static(name, value) {
                Some((idx, true)) => out.push(0x80 | (idx as u8)),
                Some((idx, false)) if dyn_active => { let he = seeded_hash_pair(self.hash_seed, name, value) as usize; if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, name, value) { encode_int(didx, 7, 0x80, out); return; } self.encode_literal_field(idx, idx as u8, name, value, Some((0, he)), out); }
                Some((idx, false)) => self.encode_literal_field(idx, idx as u8, name, value, None, out),
                None if dyn_active => { let he = seeded_hash_pair(self.hash_seed, name, value) as usize; if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, name, value) { encode_int(didx, 7, 0x80, out); return; } let hn = seeded_hash_slice(self.hash_seed, name) as usize; self.encode_literal_field(self.find_dyn_name(hn, name).unwrap_or(0), 0, name, value, Some((hn, he)), out); }
                None => self.encode_literal_field(0, 0, name, value, None, out),
            }
        }
        #[inline(never)] fn encode_no_dyn<const HUFF: bool>(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            let (flags, cache) = (u8::from(HUFF), match self.enc_cache.as_deref_mut() { Some(c) => c, None => Self::alloc_enc_cache(&mut self.enc_cache) });
            let sec_idx = if (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) { let idx = enc_sec_idx(headers, flags); let sec = &cache.sections[idx]; if Self::enc_sec_matches(sec, headers, flags, 0) { out.extend_from_slice(&sec.wire[..sec.wire_len as usize]); return; } Some(idx) } else { None };
            let (stage, mut pos, mut flushed) = (&mut cache.stage, 0usize, false);
            for &(name, value) in headers { if pos + 2 > stage.len() { out.extend_from_slice(&stage[..pos]); pos = 0; flushed = true; }
                match find_static(name, value) { Some((idx, true)) => { stage[pos] = 0x80 | (idx as u8); pos += 1; } Some((idx, false)) => { let p = if ((SENSITIVE_STATIC_MASK >> idx) & 1) != 0 { 0x10u8 } else { 0x00 }; if idx < 15 { stage[pos] = p | (idx as u8); pos += 1; } else { (stage[pos], stage[pos + 1], pos) = (p | 0x0F, (idx - 15) as u8, pos + 2); } flushed |= push_str_staged(stage, &mut pos, out, value, HUFF); } None => { stage[pos] = if is_sensitive_header(name) { 0x10 } else { 0x00 }; pos += 1; flushed |= push_str_staged(stage, &mut pos, out, name, HUFF); flushed |= push_str_staged(stage, &mut pos, out, value, HUFF); } } }
            if pos > 0 { out.extend_from_slice(&stage[..pos]); }
            if let Some(idx) = sec_idx && !flushed && pos <= ENC_SEC_WIRE_MAX { Self::store_enc_sec(&mut cache.sections[idx], headers, flags, 0, &stage[..pos]); } }
        #[cold] #[inline(never)] fn encode_warm_dyn_tail(&mut self, mut rest: &[(&[u8], &[u8])], miss_he: Option<usize>, out: &mut Vec<u8>) { if let Some(he) = miss_he && let Some((&(n, v), tail)) = rest.split_first() { match find_static(n, v) { Some((idx, true)) => out.push(0x80 | (idx as u8)), Some((idx, false)) => self.encode_literal_field(idx, idx as u8, n, v, Some((0, he)), out), None => { let hn = seeded_hash_slice(self.hash_seed, n) as usize; self.encode_literal_field(self.find_dyn_name(hn, n).unwrap_or(0), 0, n, v, Some((hn, he)), out); } } rest = tail; } for &(n, v) in rest { self.encode_indexed_header(n, v, true, out); } }
        #[inline(always)] fn encode_warm_dyn(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) { let sec_idx = if (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) { let idx = enc_sec_idx(headers, 2); if let Some(cache) = self.enc_cache.as_deref() { let sec = &cache.sections[idx]; if Self::enc_sec_matches(sec, headers, 2, self.dyn_gen) { out.extend_from_slice(&sec.wire[..sec.wire_len as usize]); return; } } Some(idx) } else { None }; self.encode_warm_dyn_miss(headers, sec_idx, out); }
        #[cold] #[inline(never)] fn encode_warm_dyn_miss(&mut self, headers: &[(&[u8], &[u8])], sec_idx: Option<usize>, out: &mut Vec<u8>) {
            if self.exact_slots.slots.is_empty() { self.encode_warm_dyn_tail(headers, None, out); return; }
            let (buf, seed, mut fast, mut flen, mut miss_he) = (self.dynamic.arena.buffer(), self.hash_seed, [0u8; 32], 0usize, None);
            for &(n, v) in headers { if flen == fast.len() { break; } let byte = if let Some(b) = find_static_exact_warm(n, v) { b } else { let he = seeded_hash_pair(seed, n, v) as usize; match self.find_dyn_exact(buf, he, n, v) { Some(didx) if didx < 127 => 0x80 | (didx as u8), Some(_) => break, None => { miss_he = Some(he); break; } } }; fast[flen] = byte; flen += 1; }
            if flen > 0 { out.extend_from_slice(&fast[..flen]); }
            if flen == headers.len() { if let Some(idx) = sec_idx { let cache = match self.enc_cache.as_deref_mut() { Some(c) => c, None => Self::alloc_enc_cache(&mut self.enc_cache) }; Self::store_enc_sec(&mut cache.sections[idx], headers, 2, self.dyn_gen, &fast[..flen]); } return; }
            self.encode_warm_dyn_tail(&headers[flen..], miss_he, out); }
        #[inline] pub(crate) fn try_encode_warm_indexed(&self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> { if self.pending_min_size.is_some() || self.dynamic.is_empty() || headers.len() > dst.len() { return None; } let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed); for (i, &(n, v)) in headers.iter().enumerate() { dst[i] = if let Some(b) = find_static_exact_warm(n, v) { b } else { match self.find_dyn_exact(buf, seeded_hash_pair(seed, n, v) as usize, n, v) { Some(didx) if didx < 127 => 0x80 | (didx as u8), _ => return None } }; } Some(headers.len()) }
        #[cold] #[inline(never)] fn encode_cold_dyn(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) { out.reserve(headers.len() * 2); let mut dyn_active = false; for &(n, v) in headers { self.encode_indexed_header(n, v, dyn_active, out); if !dyn_active { dyn_active = !self.dynamic.is_empty(); } } }
        /// Encodes a slice of `(name, value)` header pairs into `out`.
        #[inline] pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
            if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); }
            if self.dynamic.max_size() == 0 { if self.use_huffman { self.encode_no_dyn::<true>(headers, out); } else { self.encode_no_dyn::<false>(headers, out); } } else if !self.dynamic.is_empty() { self.encode_warm_dyn(headers, out); } else { self.encode_cold_dyn(headers, out); } }
        /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
        #[inline] pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) { self.encode_headers_with_modes(&[(name, value, mode)], out); }
        /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
        pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) { if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); } out.reserve(headers.len()); let mut dyn_active = !self.dynamic.is_empty(); for &(name, value, mode) in headers { match mode { IndexingMode::Indexed => { self.encode_indexed_header(name, value, dyn_active, out); dyn_active = !self.dynamic.is_empty(); } IndexingMode::WithoutIndexing => self.encode_literal_no_index(name, value, if is_sensitive_header(name) { 0x10 } else { 0x00 }, out), IndexingMode::NeverIndexed => self.encode_literal_no_index(name, value, 0x10, out) } } }
        /// Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first.
        #[inline] pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) { if self.pending_min_size.is_some() { self.flush_pending_size_updates(out); } self.encode_literal_no_index(name, value, 0x10, out); }
    }
}
