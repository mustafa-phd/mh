//! RFC 9204 QPACK header compression codec (static/dynamic tables, blocked-stream wakeup, instructions, and [`QpackScratch`]).

compact_items! {
    use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
    pub use marbhttp_header_secure::binary_http::IndexingMode;
    use marbhttp_header_secure::{binary_http::{copy_short_padded, decode_string_prefixed as shared_decode_string, encode_string_prefixed, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, DynamicArena, FieldBlock, IntMap, IntrusiveLink, IntrusiveList, StringCodecError, TwoWayIndex, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE}, host_valid, huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME as HF_NAME, HUFF_FLAG_CLEAN_PCHAR as HF_PCHAR, HUFF_FLAG_CLEAN_VALUE as HF_VAL, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR}, prefixed_int::{self, PrefixedIntError}, parse_content_length, ByteSink, Header as SpanHeader, Span};
    use crate::{error::H3Error, huffman::huffman_decode};
    pub use crate::qpack_enc::QpackEncoder;
    pub_consts! { "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)." => QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD; "Default QPACK dynamic table capacity (`4096` bytes)." => DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096; }
    const SAFE_STATIC_NAME_BIT: u32 = 1u32 << 31; const SAFE_VAL_BIT: u32 = 1u32 << 30; const SAFE_NON_FORBIDDEN_BIT: u32 = 1u32 << 29; const SAFE_PCHAR_BIT: u32 = 1u32 << 28;
    const SAFE_META_MASK: u32 = SAFE_STATIC_NAME_BIT | SAFE_VAL_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_PCHAR_BIT; const REF_COUNT_MASK: u32 = (1u32 << 28) - 1;
    #[inline(always)] fn copy_32_padded(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) { dst[doff..doff + 32].copy_from_slice(&src[soff..soff + 32]); if len > 32 { if len <= 64 { dst[doff + 32..doff + 64].copy_from_slice(&src[soff + 32..soff + 64]); } else { copy_short_padded(dst, doff + 32, src, soff + 32, len - 32); } } }
    #[inline(always)] fn split_qpack_str(buf: &[u8], prefix_bits: u8, h_bit: u8) -> Result<(usize, usize, bool), H3Error> {
        let &first = buf.first().ok_or(H3Error::QpackDecompressionFailed)?; let (mask, low) = ((1u8 << prefix_bits) - 1, first & ((1u8 << prefix_bits) - 1));
        let (len, int_len) = if low < mask { (low as usize, 1) } else if buf.len() >= 2 && buf[1] < 0x80 { ((mask as usize) + (buf[1] as usize), 2) } else { let (v, n) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e })?; (usize::try_from(v).map_err(|_| H3Error::FieldSectionTooLarge)?, n) };
        let end = int_len.checked_add(len).ok_or(H3Error::FieldSectionTooLarge)?; bail_if!(buf.len() < end, H3Error::QpackDecompressionFailed); Ok((int_len, len, (first & h_bit) != 0))
    }
    #[inline(always)] fn map_str_err(e: StringCodecError, incomplete: H3Error) -> H3Error { match e { StringCodecError::Incomplete => incomplete, StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow, StringCodecError::TooLarge => H3Error::FieldSectionTooLarge, StringCodecError::InvalidHuffman => H3Error::InvalidHuffman, _ => H3Error::QpackDecompressionFailed } }
}

macro_rules! static_entries { ($($n:literal => $v:literal);* $(;)?) => { [$(($n.as_bytes(), $v.as_bytes()),)*] }; }

/// Complete 99-entry RFC 9204 Appendix A static table (`0..=98`).
pub const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = static_entries! {
    ":authority" => ""; ":path" => "/"; "age" => "0"; "content-disposition" => ""; "content-length" => "0"; "cookie" => ""; "date" => ""; "etag" => ""; "if-modified-since" => ""; "if-none-match" => ""; "last-modified" => ""; "link" => ""; "location" => ""; "referer" => ""; "set-cookie" => "";
    ":method" => "CONNECT"; ":method" => "DELETE"; ":method" => "GET"; ":method" => "HEAD"; ":method" => "OPTIONS"; ":method" => "POST"; ":method" => "PUT"; ":scheme" => "http"; ":scheme" => "https"; ":status" => "103"; ":status" => "200"; ":status" => "304"; ":status" => "404"; ":status" => "503";
    "accept" => "*/*"; "accept" => "application/dns-message"; "accept-encoding" => "gzip, deflate, br"; "accept-ranges" => "bytes"; "access-control-allow-headers" => "cache-control"; "access-control-allow-headers" => "content-type"; "access-control-allow-origin" => "*";
    "cache-control" => "max-age=0"; "cache-control" => "max-age=2592000"; "cache-control" => "max-age=604800"; "cache-control" => "no-cache"; "cache-control" => "no-store"; "cache-control" => "public, max-age=31536000"; "content-encoding" => "br"; "content-encoding" => "gzip";
    "content-type" => "application/dns-message"; "content-type" => "application/javascript"; "content-type" => "application/json"; "content-type" => "application/x-www-form-urlencoded"; "content-type" => "image/gif"; "content-type" => "image/jpeg"; "content-type" => "image/png";
    "content-type" => "text/css"; "content-type" => "text/html; charset=utf-8"; "content-type" => "text/plain"; "content-type" => "text/plain;charset=utf-8"; "range" => "bytes=0-"; "strict-transport-security" => "max-age=31536000";
    "strict-transport-security" => "max-age=31536000; includesubdomains"; "strict-transport-security" => "max-age=31536000; includesubdomains; preload"; "vary" => "accept-encoding"; "vary" => "origin"; "x-content-type-options" => "nosniff"; "x-xss-protection" => "1; mode=block";
    ":status" => "100"; ":status" => "204"; ":status" => "206"; ":status" => "302"; ":status" => "400"; ":status" => "403"; ":status" => "421"; ":status" => "425"; ":status" => "500"; "accept-language" => ""; "access-control-allow-credentials" => "FALSE";
    "access-control-allow-credentials" => "TRUE"; "access-control-allow-headers" => "*"; "access-control-allow-methods" => "get"; "access-control-allow-methods" => "get, post, options"; "access-control-allow-methods" => "options"; "access-control-expose-headers" => "content-length";
    "access-control-request-headers" => "content-type"; "access-control-request-method" => "get"; "access-control-request-method" => "post"; "alt-svc" => "clear"; "authorization" => ""; "content-security-policy" => "script-src 'none'; object-src 'none'; base-uri 'none'";
    "early-data" => "1"; "expect-ct" => ""; "forwarded" => ""; "if-range" => ""; "origin" => ""; "purpose" => "prefetch"; "server" => ""; "timing-allow-origin" => "*"; "upgrade-insecure-requests" => "1"; "user-agent" => ""; "x-forwarded-for" => ""; "x-frame-options" => "deny"; "x-frame-options" => "sameorigin";
};

compact_items! {
    const STATIC_BLOB_LEN: usize = { let (mut t, mut i) = (0usize, 0usize); while i < QPACK_STATIC_TABLE.len() { t += QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len(); i += 1; } t };
    const MAX_STATIC_FAST_ENTRY_SIZE: usize = { let (mut m, mut i) = (0usize, 0usize); while i < 63 { let s = QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len() + QPACK_ENTRY_OVERHEAD; if s > m { m = s; } i += 1; } m };
    const MAX_STATIC_ENTRY_SIZE: usize = { let (mut m, mut i) = (0usize, 0usize); while i < QPACK_STATIC_TABLE.len() { let s = QPACK_STATIC_TABLE[i].0.len() + QPACK_STATIC_TABLE[i].1.len() + QPACK_ENTRY_OVERHEAD; if s > m { m = s; } i += 1; } m };
    const MAX_STATIC_VAL_LEN: usize = { let (mut m, mut i) = (0usize, 0usize); while i < QPACK_STATIC_TABLE.len() { if QPACK_STATIC_TABLE[i].1.len() > m { m = QPACK_STATIC_TABLE[i].1.len(); } i += 1; } m };
    const FAST_BUF_CAP: usize = STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_BUF;
    const SM_REG: u8 = 1 << 7; const SM_PCHAR: u8 = 1 << 6; const SM_KIND_MASK: u8 = 0x07;
    const SM_KIND_REG: u8 = 0; const SM_KIND_METHOD: u8 = 1; const SM_KIND_SCHEME: u8 = 2; const SM_KIND_AUTHORITY: u8 = 3; const SM_KIND_PATH: u8 = 4; const SM_KIND_CL: u8 = 5; const SM_KIND_OTHER_PSEUDO: u8 = 6;
    struct StaticData { blob: [u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], meta: [(u16, u8, u8, u8); 99], flags: [u8; 99], spans: [SpanHeader; 99], regular_mask_lo: u64, exact_ht: [u8; 256], name_ht: [u8; 256] }
    #[inline(always)] const fn const_eq(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } let mut i = 0; while i < a.len() { if a[i] != b[i] { return false; } i += 1; } true }
    const STATIC: StaticData = {
        let z = SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } };
        let (mut blob, mut meta, mut sflags, mut spans, mut regular_mask_lo, mut exact_ht, mut name_ht, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], [(0u16, 0u8, 0u8, 0u8); 99], [0u8; 99], [z; 99], 0u64, [0u8; 256], [0u8; 256], 0usize, 0usize);
        while i < QPACK_STATIC_TABLE.len() {
            let (n, v) = QPACK_STATIC_TABLE[i];
            assert!(!const_eq(n, b"connection") && !const_eq(n, b"upgrade") && !const_eq(n, b"keep-alive") && !const_eq(n, b"proxy-connection") && !const_eq(n, b"transfer-encoding") && !const_eq(n, b"te"));
            assert!(v.is_empty() || (!matches!(v[0], b' ' | b'\t') && !matches!(v[v.len() - 1], b' ' | b'\t')));
            let (start, mut j) = (off, 0); while j < n.len() { blob[off] = n[j]; off += 1; j += 1; } j = 0; while j < v.len() { blob[off] = v[j]; off += 1; j += 1; }
            let is_reg = n[0] != b':'; if is_reg && i < 64 { regular_mask_lo |= 1u64 << i; }
            let flags = if is_reg { SM_REG | if const_eq(n, b"content-length") { SM_KIND_CL } else { SM_KIND_REG } } else if const_eq(n, b":authority") { SM_KIND_AUTHORITY } else if const_eq(n, b":path") { SM_KIND_PATH | SM_PCHAR } else if const_eq(n, b":scheme") { SM_KIND_SCHEME } else if const_eq(n, b":method") && !const_eq(v, b"CONNECT") { SM_KIND_METHOD } else { SM_KIND_OTHER_PSEUDO };
            meta[i] = (start as u16, n.len() as u8, v.len() as u8, flags); sflags[i] = flags; spans[i] = SpanHeader { name: Span { off: start as u32, len: n.len() as u32 }, value: Span { off: (start + n.len()) as u32, len: v.len() as u32 } };
            let mut h_ex = (fast_hash_pair(n, v) >> 56) as usize; while exact_ht[h_ex] != 0 { h_ex = (h_ex + 1) & 255; } exact_ht[h_ex] = (i + 1) as u8;
            let mut h_nm = (fast_hash_slice(n) >> 56) as usize; while name_ht[h_nm] != 0 { if const_eq(QPACK_STATIC_TABLE[((name_ht[h_nm] & 0x7f) - 1) as usize].0, n) { name_ht[h_nm] |= 0x80; break; } h_nm = (h_nm + 1) & 255; }
            if name_ht[h_nm] == 0 { name_ht[h_nm] = (i + 1) as u8; } i += 1;
        }
        StaticData { blob, meta, flags: sflags, spans, regular_mask_lo, exact_ht, name_ht }
    };
    #[inline(always)] pub(crate) fn eq_bytes_fast(a: &[u8], b: &[u8]) -> bool {
        let n = a.len(); if n != b.len() { return false; }
        if n >= 64 { if a.first_chunk::<64>().unwrap() != b.first_chunk::<64>().unwrap() || a.last_chunk::<64>().unwrap() != b.last_chunk::<64>().unwrap() { return false; } else if n <= 128 { return true; } else if n <= 192 { return a[64..].first_chunk::<64>().unwrap() == b[64..].first_chunk::<64>().unwrap(); } let ((ca, _), (cb, _)) = (a[64..].as_chunks::<64>(), b[64..].as_chunks::<64>()); return ca.iter().zip(cb).all(|(x, y)| x == y); }
        if n >= 32 { return a.first_chunk::<32>().unwrap() == b.first_chunk::<32>().unwrap() && a.last_chunk::<32>().unwrap() == b.last_chunk::<32>().unwrap(); }
        if n >= 8 { let mut d = (read_u64_ne(a, 0) ^ read_u64_ne(b, 0)) | (read_u64_ne(a, n - 8) ^ read_u64_ne(b, n - 8)); if n > 16 { d |= (read_u64_ne(a, 8) ^ read_u64_ne(b, 8)) | (read_u64_ne(a, n - 16) ^ read_u64_ne(b, n - 16)); } return d == 0; }
        if n >= 4 { return ((read_u32_ne(a, 0) ^ read_u32_ne(b, 0)) | (read_u32_ne(a, n - 4) ^ read_u32_ne(b, n - 4))) == 0; }
        let mut d = if n >= 2 { (a[0] ^ b[0]) | (a[1] ^ b[1]) } else { 0u8 }; if (n & 1) != 0 { d |= a[n - 1] ^ b[n - 1]; } d == 0
    }
    #[inline(always)] pub(crate) fn static_exact_lookup_hashed(pair_hash: u64, name: &[u8], value: &[u8]) -> Option<usize> { let mut h_ex = (pair_hash >> 56) as usize; loop { let slot = STATIC.exact_ht[h_ex]; if slot == 0 { return None; } let idx = (slot - 1) as usize; let (sn, sv) = QPACK_STATIC_TABLE[idx]; if eq_bytes_fast(sn, name) && eq_bytes_fast(sv, value) { return Some(idx); } h_ex = (h_ex + 1) & 255; } }
    #[doc = "O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`)."] #[inline(always)] pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> { (idx < QPACK_STATIC_TABLE.len() as u64).then(|| QPACK_STATIC_TABLE[idx as usize]) }
    #[doc = "Searches the QPACK static table for `(name, value)`, returning `(index, exact_value_match)`."] #[inline] pub fn static_lookup(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        if name.len() < 3 { return None; }
        if name[0] == b':' { return match name.len() { 5 if name == b":path" => Some((1, value == b"/")), 7 => match name[1] { b'm' if name == b":method" => Some(match value { b"GET" => (17, true), b"POST" => (20, true), b"HEAD" => (18, true), b"PUT" => (21, true), b"DELETE" => (16, true), b"OPTIONS" => (19, true), b"CONNECT" => (15, true), _ => (15, false) }), b's' if name == b":scheme" => Some(match value { b"https" => (23, true), b"http" => (22, true), _ => (22, false) }), b's' if name == b":status" => Some(match value { b"200" => (25, true), b"304" => (26, true), b"404" => (27, true), b"503" => (28, true), b"103" => (24, true), b"100" => (63, true), b"204" => (64, true), b"206" => (65, true), b"302" => (66, true), b"400" => (67, true), b"403" => (68, true), b"421" => (69, true), b"425" => (70, true), b"500" => (71, true), _ => (24, false) }), _ => None }, 10 if name == b":authority" => Some((0, value.is_empty())), _ => None }; }
        let mut h_nm = (fast_hash_slice(name) >> 56) as usize;
        let (first_idx, multi) = loop { let slot = STATIC.name_ht[h_nm]; if slot == 0 { return None; } let idx = ((slot & 0x7f) - 1) as usize; let (sn, sv) = QPACK_STATIC_TABLE[idx]; if sn == name { if sv == value { return Some((idx, true)); } break (idx, (slot & 0x80) != 0); } h_nm = (h_nm + 1) & 255; };
        if !multi { return Some((first_idx, false)); } let mut h_ex = (fast_hash_pair(name, value) >> 56) as usize;
        loop { let slot = STATIC.exact_ht[h_ex]; if slot == 0 { return Some((first_idx, false)); } let idx = (slot - 1) as usize; if QPACK_STATIC_TABLE[idx] == (name, value) { return Some((idx, true)); } h_ex = (h_ex + 1) & 255; }
    }

    #[derive(Clone, Copy, Debug)] struct FastReqCache { method: Span, scheme: Span, authority: Span, path: Span, cl_val: u64, max_name_len: u16, max_val_bound: u16, regular_start: u8, has_cl: bool, is_head: bool }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct FastScratch { req: FastReqCache, buf_len: usize, last_wire_len: u16, hdr_len: u8, req_valid: bool, last_is_dyn: bool, _pad: [u8; 3], last_wire: [u8; 512], last_dyn_sig: u128, last_dyn_ic: u64, last_dyn_max_cap: usize, last_dyn_ric: u64, last_section_size: usize, prov: u64, headers: [SpanHeader; 16], buf: [u8; FAST_BUF_CAP + FIELD_BLOCK_INLINE_PAD] }
    impl FastScratch { #[cold] #[inline(never)] fn new() -> Self { let (mut buf, z) = ([0u8; FAST_BUF_CAP + FIELD_BLOCK_INLINE_PAD], Span { off: 0, len: 0 }); buf[..STATIC_BLOB_LEN].copy_from_slice(&STATIC.blob[..STATIC_BLOB_LEN]); Self { req: FastReqCache { method: z, scheme: z, authority: z, path: z, cl_val: 0, max_name_len: 0, max_val_bound: MAX_STATIC_VAL_LEN as u16, regular_start: 0, has_cl: false, is_head: false }, buf_len: STATIC_BLOB_LEN, last_wire_len: 0, hdr_len: 0, req_valid: false, last_is_dyn: false, _pad: [0; 3], last_wire: [0; 512], last_dyn_sig: 0, last_dyn_ic: 0, last_dyn_max_cap: 0, last_dyn_ric: 0, last_section_size: 0, prov: 0, headers: [SpanHeader { name: z, value: z }; 16], buf } } }
    #[doc = "Reusable inline-first scratch buffer for QPACK-decoded field sections with fused validation provenance."]
    #[repr(C)] #[derive(Clone, Debug)] pub struct QpackScratch { fast: Option<Box<FastScratch>>, fast_prov: u64, static_block8: u64, static_wire: [u8; 8], fast_static_wire_len: u16, fast_dyn_wire_len: u8, fast_hdr_len: u8, static_len: u8, static_mask: u8, block_used: bool, fast_req_valid: bool, static_hdrs: [SpanHeader; 8], block: FieldBlock }
    impl_default!(QpackScratch => Self::new(););
    impl QpackScratch {
        #[doc = "Creates an empty [`QpackScratch`] backed purely by inline storage."] #[inline] pub const fn new() -> Self { let z = Span { off: 0, len: 0 }; Self { block: FieldBlock::new(), fast: None, static_hdrs: [SpanHeader { name: z, value: z }; 8], static_wire: [0; 8], static_block8: 0, fast_static_wire_len: 0, fast_dyn_wire_len: 0, static_len: 0, static_mask: 0, fast_hdr_len: 0, block_used: false, fast_req_valid: false, fast_prov: 0 } }
        #[cold] #[inline(never)] fn clear_block_cold(&mut self) { self.block.clear(); self.block_used = false; }
        #[doc = "Clears stored bytes, headers, and provenance masks while retaining heap capacity."] #[inline(always)] pub fn clear(&mut self) { (self.static_len, self.static_mask, self.static_block8, self.fast_static_wire_len, self.fast_dyn_wire_len, self.fast_hdr_len, self.fast_prov, self.fast_req_valid) = (0, 0, 0, 0, 0, 0, 0, false); if self.block_used { self.clear_block_cold(); } }
        #[cold] #[inline(never)] fn alloc_fast(&mut self) -> &mut FastScratch { self.fast.insert(Box::new(FastScratch::new())) }
        #[inline(always)] fn fast_mut(&mut self) -> &mut FastScratch { if self.fast.is_none() { let _ = self.alloc_fast(); } self.fast.as_deref_mut().unwrap() }
        #[inline(always)] fn push_hdr_flags(&mut self, hdr: SpanHeader, flags: u8) { self.block_used = true; self.block.push_span_header_provenance(hdr, (flags & PROV_VALID_NAME) != 0, (flags & PROV_VALID_VALUE) != 0, (flags & PROV_NON_FORBIDDEN) != 0, (flags & PROV_VALID_PCHAR) != 0, (flags & PROV_NEVER_INDEXED) != 0); }
        #[inline(always)] fn decode_str_general<const PREFIX_BITS: u8, const H_BIT: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H3Error> { self.block_used = true; self.block.decode_string_with_flags::<PREFIX_BITS, H_BIT>(buf, max_add).map_err(|e| map_str_err(e, H3Error::QpackDecompressionFailed)) }
        #[cold] #[inline(never)] fn materialize_static(&mut self) { let len = self.static_len as usize; if len == 0 { return; } let (mask, saved) = (self.static_mask as u64, self.static_hdrs); self.clear(); self.block_used = true; for (i, &h) in saved[..len].iter().enumerate() { self.block.push_packed_pair_padded(&STATIC.blob, h.name.off as usize, (h.name.len + h.value.len) as usize, h.name.len as usize, if ((mask >> i) & 1) != 0 { PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN } else { PROV_VALID_VALUE }); } }
        #[cold] #[inline(never)] fn materialize_fast(&mut self) { let (len, prov) = (self.fast_hdr_len as usize, self.fast_prov); if len == 0 { return; } let Some(fast) = self.fast.take() else { return }; self.clear(); self.block_used = true; for (i, &h) in fast.headers[..len].iter().enumerate() { let (ns, vs) = (self.block.append_bytes(h.name.as_slice(&fast.buf[..fast.buf_len])), self.block.append_bytes(h.value.as_slice(&fast.buf[..fast.buf_len]))); self.block.push_span_header_provenance(SpanHeader { name: ns, value: vs }, ((prov >> i) & 1) != 0, ((prov >> (16 + i)) & 1) != 0, ((prov >> (32 + i)) & 1) != 0, ((prov >> (48 + i)) & 1) != 0, false); } self.fast = Some(fast); }
        #[doc = "Returns the contiguous backing byte buffer."] #[inline(always)] pub fn buffer(&self) -> &[u8] { if self.fast_hdr_len != 0 { let f = self.fast.as_deref().unwrap(); &f.buf[..f.buf_len] } else if self.static_len != 0 { &STATIC.blob[..STATIC_BLOB_LEN] } else { self.block.buffer() } }
        #[doc = "Returns the decoded [`SpanHeader`] span slice."] #[inline(always)] pub fn headers(&self) -> &[SpanHeader] { if self.fast_hdr_len != 0 { &self.fast.as_deref().unwrap().headers[..self.fast_hdr_len as usize] } else if self.static_len != 0 { &self.static_hdrs[..self.static_len as usize] } else { self.block.headers() } }
        #[doc = "Returns the number of decoded headers."] #[inline(always)] pub fn len(&self) -> usize { if self.fast_hdr_len != 0 { self.fast_hdr_len as usize } else if self.static_len != 0 { self.static_len as usize } else { self.block.len() } }
        #[doc = "Returns `true` if no headers are stored."] #[inline(always)] pub fn is_empty(&self) -> bool { self.len() == 0 }
        #[doc = "Returns validation provenance bitmasks `(valid_name_mask, valid_val_mask)`."] #[inline(always)] pub const fn static_masks(&self) -> (u64, u64) { if self.fast_hdr_len != 0 { (self.fast_prov & 0xFFFF, (self.fast_prov >> 16) & 0xFFFF) } else if self.static_len != 0 { let m = self.static_mask as u64; (m, m) } else { self.block.static_masks() } }
        #[doc = "Returns full per-header validation provenance bitmasks for zero-rescan validation."] #[inline(always)] pub const fn validation_provenance(&self) -> ValidationProvenance { if self.fast_hdr_len != 0 { let p = self.fast_prov; ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 } } else if self.static_len != 0 { let m = self.static_mask as u64; ValidationProvenance { valid_name: m, valid_value: m, non_forbidden: m, valid_pchar: 0 } } else { self.block.validation_provenance() } }
        #[inline(always)] pub(crate) fn try_fast_request(&self, cfg: &marbhttp_header_secure::SecureConfig) -> Option<(marbhttp_header_secure::binary_http::BinaryRequestHead, bool)> { let fast = if self.fast_req_valid { self.fast.as_deref()? } else { return None }; let (f, hdr_len) = (fast.req, self.fast_hdr_len as usize); if (hdr_len > cfg.max_headers) | ((f.max_name_len as usize) > cfg.max_name) | ((f.max_val_bound as usize) > cfg.max_value) | ((f.path.len as usize) > cfg.max_target) | (f.cl_val > cfg.max_content_length) { return None; } Some((marbhttp_header_secure::binary_http::BinaryRequestHead { method: f.method, scheme: Some(f.scheme), authority: Some(f.authority), path: Some(f.path), protocol: None, host: None, priority: None, content_length: f.has_cl.then_some(f.cl_val), regular_start: f.regular_start as usize, header_count: hdr_len }, f.is_head)) }
        #[doc = "Returns `true` if the decoded header at `index` had the never-indexed flag set."] #[inline] pub fn is_never_indexed(&self, index: usize) -> bool { self.fast_hdr_len == 0 && self.static_len == 0 && self.block.is_never_indexed(index) }
        #[doc = "Returns `(name, value)` byte slices for header `index`."] #[inline] pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> { let (h, buf) = (self.headers().get(index)?, self.buffer()); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        #[doc = "Iterates over decoded `(name, value)` byte slices."] #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        #[doc = "Iterates over decoded `(name, value, never_indexed)` tuples."] #[inline] pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> { let buf = self.buffer(); self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i))) }
        #[doc = "Appends a `(name, value)` header pair directly into the scratch buffer."] #[inline] pub fn push(&mut self, name: &[u8], value: &[u8]) { self.push_with_flags(name, value, false, false, false); }
        #[doc = "Appends a `(name, value)` pair with explicit static and never-indexed provenance flags."] #[inline] pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) { if self.fast_hdr_len != 0 { self.materialize_fast(); } else if self.static_len != 0 { self.materialize_static(); } (self.fast_static_wire_len, self.fast_dyn_wire_len, self.fast_req_valid, self.block_used) = (0, 0, false, true); self.block.push_with_flags(name, value, static_name, static_val, never_indexed); }
    }
    #[doc = "Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`)."] #[inline(always)] pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> { prefixed_int::decode(buf, prefix_bits).map_err(|e| match e { PrefixedIntError::Incomplete => H3Error::Incomplete, PrefixedIntError::Overflow => H3Error::QpackIntegerOverflow, _ => H3Error::QpackDecompressionFailed }) }
    #[doc = "Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`."] #[inline(always)] pub fn encode_prefixed_int_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), H3Error> { prefixed_int::encode_into(value, prefix_bits, first_byte_prefix, out).map_err(H3Error::from) }
    #[doc = "Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`."] #[inline(always)] pub fn encode_prefixed_int(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { prefixed_int::encode(value, prefix_bits, first_byte_prefix, out); }
    #[inline] fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> { shared_decode_string(buf, prefix_bits, h_bit_mask, out, max_out_len).map_err(|e| map_str_err(e, H3Error::Incomplete)) }
    const DYN_INDEX_SETS: usize = 64; const DYN_SIG_SEED: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    #[doc = "Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by [`DynamicArena`] and O(1) [`TwoWayIndex`] tables."]
    #[derive(Clone, Debug)] pub struct QpackDynamicTable { arena: DynamicArena<u32>, exact_index: TwoWayIndex, name_index: TwoWayIndex, max_capacity: usize, indexed: bool, sig: u128 }
}

impl QpackDynamicTable {
    compact_items! {
        #[doc = "Returns the current byte size of entries in the dynamic table."] #[inline] pub const fn size(&self) -> usize { self.arena.size() } #[doc = "Returns the active table capacity in bytes."] #[inline] pub const fn capacity(&self) -> usize { self.arena.capacity() } #[doc = "Returns the configured maximum table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`)."] #[inline] pub const fn max_capacity(&self) -> usize { self.max_capacity }
        #[doc = "Returns the total number of entries ever inserted (`Insert Count`)."] #[inline] pub const fn insert_count(&self) -> u64 { self.arena.insert_count() } #[doc = "Returns the total number of evicted entries (`Dropped Count`)."] #[inline] pub const fn dropped_count(&self) -> u64 { self.arena.dropped_count() } #[doc = "Returns the number of currently resident entries."] #[inline] pub const fn len(&self) -> usize { self.arena.len() } #[doc = "Returns `true` if the dynamic table has no entries."] #[inline] pub const fn is_empty(&self) -> bool { self.arena.is_empty() }
        #[doc = "Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`)."] #[inline] pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { self.arena.get_absolute(abs_idx) } #[doc = "Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`)."] #[inline] pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(self.insert_count().checked_sub(rel_idx.checked_add(1)?)?) }
        #[doc = "Retrieves an entry by field-section relative index (`abs = base - rel - 1`)."] #[inline] pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> { self.get_absolute(base.checked_sub(rel_idx.checked_add(1)?)?) } #[doc = "Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`)."] #[inline] pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> { base.checked_add(post_idx).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a)) }
        #[doc = "Creates a new [`QpackDynamicTable`] with `max_capacity` (zero heap allocations until first insert)."] #[inline] pub const fn new(max_capacity: usize) -> Self { Self { arena: DynamicArena::new(max_capacity), exact_index: TwoWayIndex::new(DYN_INDEX_SETS), name_index: TwoWayIndex::new(DYN_INDEX_SETS), max_capacity, indexed: true, sig: DYN_SIG_SEED } }
        #[inline] fn new_decoder(max_capacity: usize) -> Self { let mut arena = DynamicArena::new(max_capacity); arena.set_capacity(0); let mut s = Self { arena, exact_index: TwoWayIndex::new(0), name_index: TwoWayIndex::new(0), max_capacity, indexed: false, sig: DYN_SIG_SEED }; s.mix_sig(0, max_capacity as u64); s }
        #[inline(always)] pub(crate) const fn sig(&self) -> u128 { self.sig }
        #[inline(always)] fn mix_sig(&mut self, abs: u64, h: u64) { let lo = (self.sig as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ h ^ abs; let hi = ((self.sig >> 64) as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ h.rotate_left(31) ^ abs.wrapping_mul(0x94d0_49bb_1331_11eb); self.sig = (lo as u128) | ((hi as u128) << 64); }
        #[inline(always)] fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool { self.arena.get_absolute_meta(abs_idx).is_some_and(|e| { let (s, buf) = (e.off as usize, self.arena.buffer()); (e.name_len as usize) == name.len() && (e.val_len as usize) == value.len() && &buf[s..s + name.len()] == name && &buf[s + name.len()..s + name.len() + value.len()] == value }) }
        #[inline(always)] fn matches_name(&self, abs_idx: u64, name: &[u8]) -> bool { self.arena.get_absolute_meta(abs_idx).is_some_and(|e| (e.name_len as usize) == name.len() && &self.arena.buffer()[e.off as usize..e.off as usize + name.len()] == name) }
        #[inline(always)] fn get_padded_abs(&self, abs: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> { if abs >= ric { return None; } let e = self.arena.get_absolute_meta(abs)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta)) }
        #[inline(always)] pub(crate) fn add_ref(&mut self, abs_idx: u64) { if let Some(m) = self.arena.meta_mut_absolute(abs_idx) { *m = (*m & SAFE_META_MASK) | ((*m & REF_COUNT_MASK).saturating_add(1).min(REF_COUNT_MASK)); } }
        #[inline(always)] pub(crate) fn release_ref(&mut self, abs_idx: u64) { if let Some(m) = self.arena.meta_mut_absolute(abs_idx) { *m = (*m & SAFE_META_MASK) | (*m & REF_COUNT_MASK).saturating_sub(1); } }
        #[inline] pub(crate) fn try_set_max_capacity(&mut self, max_capacity: usize) -> bool { let prev = self.max_capacity; self.max_capacity = max_capacity; if self.set_capacity(max_capacity).is_err() { self.max_capacity = prev; return false; } true }
        #[doc = "Updates the active table capacity, evicting oldest entries as needed (RFC 9204 §3.2.2 forbids evicting referenced entries)."] pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> { bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded); if new_capacity < self.size() { let mut rem = self.size(); for e in self.arena.iter_oldest_to_newest() { if rem <= new_capacity { break; } bail_if!((e.meta & REF_COUNT_MASK) > 0, H3Error::QpackEncoderStreamError); rem -= e.size(); } } let prev_drop = self.arena.dropped_count(); self.arena.set_capacity(new_capacity); if self.arena.dropped_count() != prev_drop { self.mix_sig(self.arena.dropped_count(), new_capacity as u64); }; if self.indexed && self.arena.is_empty() { self.exact_index.clear(); self.name_index.clear(); } Ok(()) }
        #[inline] fn index_entry(&mut self, abs_idx: u64) { if let Some((h, nh)) = self.arena.get_absolute(abs_idx).map(|(n, v)| (fast_hash_pair(n, v), fast_hash_slice(n))) { self.mix_sig(abs_idx, h); if self.indexed { let tag = abs_idx + 1; self.exact_index.insert(h as usize, tag); self.name_index.insert(nh as usize, tag); } } }
        #[inline] fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u32) -> Result<u64, H3Error> { let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?; self.index_entry(abs); Ok(abs) }
        #[inline] fn val_meta(is_path: bool, value: &[u8]) -> u32 { (if is_valid_strict_header_value(value) { SAFE_VAL_BIT } else { 0 }) | (if is_path && is_valid_strict_pchar(value) { SAFE_PCHAR_BIT } else { 0 }) }
        #[doc = "Inserts `(name, value)` into the dynamic table, returning its absolute index."] pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> { self.insert_with_meta(name, value, if is_valid_strict_header_name(name) { SAFE_STATIC_NAME_BIT | if !is_forbidden_header_name(name) && name != b"te" { SAFE_NON_FORBIDDEN_BIT } else { 0 } } else { 0 } | Self::val_meta(name == b":path", value)) }
        #[inline] pub(crate) fn insert_unvalidated_hashed(&mut self, name: &[u8], value: &[u8], pair_hash: u64) -> Result<u64, H3Error> { let abs = self.arena.insert(name, value, 0, false).ok_or(H3Error::QpackEncoderStreamError)?; self.mix_sig(abs, pair_hash); if self.indexed { let tag = abs + 1; self.exact_index.insert(pair_hash as usize, tag); self.name_index.insert(fast_hash_slice(name) as usize, tag); } Ok(abs) }
        fn insert_static_name(&mut self, name: &[u8], value: &[u8], is_safe_regular: bool, is_path: bool) -> Result<u64, H3Error> { self.insert_with_meta(name, value, if is_safe_regular { SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT } else { 0 } | Self::val_meta(is_path, value)) }
        pub(crate) fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> { let src_entry = self.insert_count().checked_sub(rel_idx.checked_add(1).ok_or(H3Error::QpackEncoderStreamError)?).and_then(|a| self.arena.get_absolute_meta(a)); let src_meta = src_entry.map_or(0, |e| e.meta & SAFE_META_MASK); let meta = match override_val { Some(v) => (src_meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT)) | Self::val_meta(src_entry.is_some_and(|e| &self.arena.buffer()[e.off as usize..e.off as usize + e.name_len as usize] == b":path"), v), None => src_meta }; let abs = self.arena.insert_from_self(rel_idx, override_val, meta).ok_or(H3Error::QpackEncoderStreamError)?; self.index_entry(abs); Ok(abs) }
        #[inline] pub(crate) fn sim_evict(&self, entry_size: usize, sim_size: &mut usize, sim_dropped: &mut u64, min_abs: u64) -> bool { if entry_size > self.capacity() { return false; } else if sim_size.saturating_add(entry_size) <= self.capacity() { *sim_size += entry_size; return true; } let (target, mut rem, mut drop, ic) = (self.capacity() - entry_size, *sim_size, *sim_dropped, self.insert_count()); while rem > target { if drop >= min_abs || drop >= ic { return false; } let Some(e) = self.arena.get_absolute_meta(drop) else { return false }; if (e.meta & REF_COUNT_MASK) > 0 { return false; } rem -= e.size(); drop += 1; } (*sim_size, *sim_dropped) = (rem + entry_size, drop); true }
        #[inline] pub(crate) fn would_evict(&self, entry_size: usize, min_abs: u64) -> bool { let (mut s, mut d) = (self.size(), self.dropped_count()); !self.sim_evict(entry_size, &mut s, &mut d, min_abs) }
        #[inline(always)] pub(crate) fn plan_warm_headers(&self, headers: &[(&[u8], &[u8])], plans: &mut [u64], max_abs: u64, drain_before: u64, sens_mask: u128) -> Option<u64> {
            let (dropped, (entries, buf, head, _)) = (self.dropped_count(), self.arena.ring_parts()); let (mask, mut ric) = (entries.len().wrapping_sub(1), 0u64);
            for (slot, &(name, value)) in plans[..headers.len()].iter_mut().zip(headers) {
                if name.first() == Some(&b':') && let Some((s, true)) = static_lookup(name, value) { *slot = (1u64 << 63) | (s as u64); continue; }
                let h = fast_hash_pair(name, value); if let Some(s) = static_exact_lookup_hashed(h, name, value) { if ((sens_mask >> s) & 1) != 0 { return None; } *slot = (1u64 << 63) | (s as u64); continue; }
                if max_abs <= dropped { return None; } let mut found = None;
                for tag in self.exact_index.get(h as usize) { if tag == 0 { break; } let abs = tag - 1; if abs >= dropped && abs < max_abs { let e = entries[head.wrapping_add((abs - dropped) as usize) & mask]; let s = e.off as usize; if (e.name_len as usize) == name.len() && (e.val_len as usize) == value.len() && eq_bytes_fast(&buf[s..s + name.len()], name) && eq_bytes_fast(&buf[s + name.len()..s + name.len() + value.len()], value) { found = (abs >= drain_before).then_some(abs); break; } } }
                let abs = found?; (ric, *slot) = (ric.max(abs + 1), abs);
            } Some(ric)
        }
        #[inline(always)] pub(crate) fn find_exact_fast_hashed(&self, pair_hash: u64, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> { let dropped = self.dropped_count(); if max_abs_exclusive <= dropped { return None; } for tag in self.exact_index.get(pair_hash as usize) { if tag == 0 { break; } let abs = tag - 1; if abs >= dropped && abs < max_abs_exclusive && self.matches_exact(abs, name, value) { return Some(abs); } } None }
        #[inline(always)] pub(crate) fn find_exact_fast(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> { self.find_exact_fast_hashed(fast_hash_pair(name, value), name, value, max_abs_exclusive) }
        #[inline(always)] pub(crate) fn find_name_fast(&self, name: &[u8], max_abs_exclusive: u64) -> Option<u64> { let dropped = self.dropped_count(); if max_abs_exclusive <= dropped { return None; } for tag in self.name_index.get(fast_hash_slice(name) as usize) { if tag == 0 { break; } let abs = tag - 1; if abs >= dropped && abs < max_abs_exclusive && self.matches_name(abs, name) { return Some(abs); } } None }
        #[inline(always)] pub(crate) fn is_draining(&self, abs: u64) -> bool { let len = self.len() as u64; len >= 4 && self.size().saturating_mul(4) >= self.capacity().saturating_mul(3) && abs.saturating_sub(self.dropped_count()) < (len >> 2) }
        #[doc = "Searches resident dynamic entries for `(name, value)`, returning `(abs_idx, exact_value_match)` in O(1) on indexed encoder tables or via an O(n) linear scan on unindexed decoder tables."] #[inline] pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
            if self.is_empty() { return None; }
            if !self.indexed { let mut name_hit = None; for rel in 0..self.len() { let abs = self.insert_count() - 1 - rel as u64; if self.matches_exact(abs, name, value) { return Some((abs, true)); } else if name_hit.is_none() && self.matches_name(abs, name) { name_hit = Some(abs); } } return name_hit.map(|a| (a, false)); }
            self.find_exact_fast(name, value, u64::MAX).map(|a| (a, true)).or_else(|| self.find_name_fast(name, u64::MAX).map(|a| (a, self.matches_exact(a, name, value))))
        }
    }
}

compact_items! {
    doc_enum! { /// RFC 9204 §4.3 QPACK encoder stream instructions.
        #[derive(Clone, Debug, PartialEq, Eq)] pub enum QpackEncoderInstruction { "`001xxxxx`: Set Dynamic Table Capacity." => SetDynamicTableCapacity(u64); "`1Txxxxxx`: Insert With Name Reference (static if `is_static`, else dynamic relative)." => InsertWithNameRef { "Whether `name_index` references the static table." => is_static: bool, "Static or encoder-relative dynamic index." => name_index: u64, "Header value bytes." => value: Vec<u8> }; "`01Hxxxxx`: Insert With Literal Name." => InsertWithLiteralName { "Header name bytes." => name: Vec<u8>, "Header value bytes." => value: Vec<u8> }; "`000xxxxx`: Duplicate existing dynamic table entry at encoder-relative index." => Duplicate(u64); }
    }
    doc_enum! { /// RFC 9204 §4.4 QPACK decoder stream instructions.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum QpackDecoderInstruction { "`1xxxxxxx`: Section Acknowledgment for `stream_id`." => SectionAck(u64); "`01xxxxxx`: Stream Cancellation for `stream_id`." => StreamCancellation(u64); "`00xxxxxx`: Insert Count Increment (`increment > 0`)." => InsertCountIncrement(u64); }
    }
    doc_enum! { /// Result of stream-aware QPACK decoding when RFC 9204 blocked-stream buffering is enabled.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum QpackDecodeStatus { "Field section was decoded immediately with the given `Required Insert Count`." => Decoded(u64); "Field section requires dynamic table entries not yet received and was buffered." => Blocked { "`Required Insert Count` needed before this stream can unblock." => required_insert_count: u64 }; }
    }
    #[doc = "Encodes a [`QpackEncoderInstruction`] into any [`ByteSink`], returning bytes written."] pub fn encode_encoder_instruction_into<S: ByteSink + ?Sized>(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut S) -> Result<usize, H3Error> { crate::write_atomic(out, |out| match inst { QpackEncoderInstruction::SetDynamicTableCapacity(cap) => encode_prefixed_int_into(*cap, 5, 0x20, out), QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => { encode_prefixed_int_into(*name_index, 6, if *is_static { 0xc0 } else { 0x80 }, out)?; encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from) } QpackEncoderInstruction::InsertWithLiteralName { name, value } => { encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out)?; encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from) } QpackEncoderInstruction::Duplicate(rel_idx) => encode_prefixed_int_into(*rel_idx, 5, 0x00, out) }) }
    #[doc = "Encodes a [`QpackEncoderInstruction`] into `out`."] #[inline] pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) { let _ = encode_encoder_instruction_into(inst, use_huffman, out); }
    #[doc = "Decodes a single [`QpackEncoderInstruction`] from `buf`, enforcing `max_string_len`."] pub fn decode_encoder_instruction(buf: &[u8], max_string_len: usize) -> Result<(QpackEncoderInstruction, usize), H3Error> { let &first = buf.first().ok_or(H3Error::Incomplete)?; if (first & 0x80) != 0 { let ((name_index, n1), mut value) = (decode_prefixed_int(buf, 6)?, Vec::new()); let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?; Ok((QpackEncoderInstruction::InsertWithNameRef { is_static: (first & 0x40) != 0, name_index, value }, n1 + n2)) } else if (first & 0x40) != 0 { let (mut name, mut value) = (Vec::new(), Vec::new()); let n1 = decode_string_prefixed(buf, 5, 0x20, &mut name, max_string_len)?; let n2 = decode_string_prefixed(&buf[n1..], 7, 0x80, &mut value, max_string_len)?; Ok((QpackEncoderInstruction::InsertWithLiteralName { name, value }, n1 + n2)) } else if (first & 0x20) != 0 { decode_prefixed_int(buf, 5).map(|(cap, n)| (QpackEncoderInstruction::SetDynamicTableCapacity(cap), n)) } else { decode_prefixed_int(buf, 5).map(|(rel_idx, n)| (QpackEncoderInstruction::Duplicate(rel_idx), n)) } }
    #[doc = "Encodes a [`QpackDecoderInstruction`] into any [`ByteSink`], returning bytes written."] pub fn encode_decoder_instruction_into<S: ByteSink + ?Sized>(inst: QpackDecoderInstruction, out: &mut S) -> Result<usize, H3Error> { crate::write_atomic(out, |out| match inst { QpackDecoderInstruction::SectionAck(id) => encode_prefixed_int_into(id, 7, 0x80, out), QpackDecoderInstruction::StreamCancellation(id) => encode_prefixed_int_into(id, 6, 0x40, out), QpackDecoderInstruction::InsertCountIncrement(inc) => encode_prefixed_int_into(inc, 6, 0x00, out) }) }
    #[doc = "Encodes a [`QpackDecoderInstruction`] into `out`."] #[inline] pub fn encode_decoder_instruction(inst: QpackDecoderInstruction, out: &mut Vec<u8>) { let _ = encode_decoder_instruction_into(inst, out); }
    #[doc = "Decodes a single [`QpackDecoderInstruction`] from `buf`."] pub fn decode_decoder_instruction(buf: &[u8]) -> Result<(QpackDecoderInstruction, usize), H3Error> { let &first = buf.first().ok_or(H3Error::Incomplete)?; if (first & 0x80) != 0 { decode_prefixed_int(buf, 7).map(|(id, n)| (QpackDecoderInstruction::SectionAck(id), n)) } else if (first & 0x40) != 0 { decode_prefixed_int(buf, 6).map(|(id, n)| (QpackDecoderInstruction::StreamCancellation(id), n)) } else { let (inc, n) = decode_prefixed_int(buf, 6)?; bail_if!(inc == 0, H3Error::QpackDecoderStreamError); Ok((QpackDecoderInstruction::InsertCountIncrement(inc), n)) } }
    #[inline] pub(crate) fn drain_decoder_stream<F: FnMut(QpackDecoderInstruction) -> Result<(), H3Error>>(buf: &[u8], mut on_inst: F) -> Result<usize, H3Error> { let mut pos = 0; while pos < buf.len() { match decode_decoder_instruction(&buf[pos..]) { Ok((inst, n)) => { on_inst(inst)?; pos += n; } Err(H3Error::Incomplete) => break, Err(H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackDecoderStreamError), Err(e) => return Err(e) } } Ok(pos) }
    #[inline(always)] fn decode_required_insert_count(encoded_ric: u64, max_table_capacity: usize, total_inserts: u64) -> Result<u64, H3Error> {
        if encoded_ric == 0 { return Ok(0); }
        let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64; let full_range = max_entries.checked_mul(2).filter(|&fr| fr > 0 && encoded_ric <= fr).ok_or(H3Error::QpackDecompressionFailed)?;
        let max_value = total_inserts.saturating_add(max_entries); let max_wrapped = if max_value < full_range { 0 } else if full_range.is_power_of_two() { max_value & !(full_range - 1) } else { (max_value / full_range) * full_range };
        let mut ric = max_wrapped.saturating_add(encoded_ric).saturating_sub(1); if ric > max_value { bail_if!(ric <= full_range, H3Error::QpackDecompressionFailed); ric -= full_range; }
        if ric == 0 { Err(H3Error::QpackDecompressionFailed) } else { Ok(ric) }
    }
    #[inline(always)] pub(crate) fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 { let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64; if ric == 0 || max_entries == 0 { return 0; } let fr = 2 * max_entries; (if ric < fr { ric } else if fr.is_power_of_two() { ric & (fr - 1) } else { ric % fr }) + 1 }
    #[derive(Clone, Copy)] struct RicTracker { ric: u64, max_ref: u64 }
    impl RicTracker { #[inline(always)] const fn new(ric: u64) -> Self { Self { ric, max_ref: 0 } } #[inline(always)] fn record(&mut self, abs: u64) { self.max_ref = self.max_ref.max(abs + 1); } #[inline(always)] fn verify(self) -> Result<u64, H3Error> { bail_if!(self.max_ref != self.ric, H3Error::QpackDecompressionFailed); Ok(self.ric) } }

    const FIELD_SLOTS: usize = 32; const FIELD_WIRE_MAX: usize = 48; const FIELD_DEC_MAX: usize = 64; const SEC_CACHE_SLOTS: usize = 2; const SEC_WIRE_MAX: usize = 256; const SEC_DEC_MAX: usize = 384;
    const HF_HOST: u16 = 1 << 6; const HF_PATH_OK: u16 = 1 << 7; const HF_SAFE_REG_NAME: u16 = 1 << 8; const FL_STATIC_NAME: u16 = 1 << 9; const KIND_SHIFT: u32 = 10; const FL_HOT: u16 = 1 << 15;
    const _: () = { let b: [u16; 10] = [HF_VAL as u16, HF_NAME as u16, HF_PCHAR as u16, HUFF_FLAG_HAS_UNDERSCORE as u16, HUFF_FLAG_HAS_OWS as u16, HUFF_FLAG_LOWER_TCHAR as u16, HF_HOST, HF_PATH_OK, HF_SAFE_REG_NAME, FL_STATIC_NAME]; let (mut m, mut i) = (0u16, 0); while i < b.len() { assert!(b[i].is_power_of_two() && (m & b[i]) == 0); m |= b[i]; i += 1; } assert!(m < (1u16 << KIND_SHIFT)); };
    const FORBIDDEN_FIRST: u32 = (1 << (b'c' - b'a')) | (1 << (b'k' - b'a')) | (1 << (b'p' - b'a')) | (1 << (b't' - b'a')) | (1 << (b'u' - b'a'));
    const PROV_EXPAND: [u64; 16] = { let mut t = [0u64; 16]; let mut m = 0usize; while m < 16 { t[m] = (((m >> 3) & 1) as u64) | ((((m >> 2) & 1) as u64) << 16) | ((((m >> 1) & 1) as u64) << 32) | (((m & 1) as u64) << 48); m += 1; } t };
    type DecodedLit = (SpanHeader, usize, usize, u16, u64);
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct FieldSlot { first8: u64, last8: u64, prov_bits: u64, name_off: u16, flags: u16, wire_len: u8, name_len: u8, val_len: u8, dec_len: u8, dec_lo: [u8; 32], mid: [u64; 4], dec_hi: [u8; 32] }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct SectionSlot { wire_len: u16, dec_len: u16, hdr_len: u8, req_valid: bool, prov: u64, req: FastReqCache, headers: [SpanHeader; 16], wire: [u8; SEC_WIRE_MAX], dec: [u8; SEC_DEC_MAX] }
    #[repr(C, align(64))] #[derive(Clone, Debug)] struct FieldCache { slots: [FieldSlot; FIELD_SLOTS], sections: [SectionSlot; SEC_CACHE_SLOTS] }
    impl FieldCache {
        const EMPTY_SLOT: FieldSlot = FieldSlot { first8: 0, last8: 0, prov_bits: 0, name_off: 0, flags: 0, wire_len: 0, name_len: 0, val_len: 0, dec_len: 0, dec_lo: [0; 32], mid: [0; 4], dec_hi: [0; 32] };
        const EMPTY_SEC: SectionSlot = { let z = Span { off: 0, len: 0 }; SectionSlot { wire_len: 0, dec_len: 0, hdr_len: 0, req_valid: false, prov: 0, req: FastReqCache { method: z, scheme: z, authority: z, path: z, cl_val: 0, max_name_len: 0, max_val_bound: MAX_STATIC_VAL_LEN as u16, regular_start: 0, has_cl: false, is_head: false }, headers: [SpanHeader { name: z, value: z }; 16], wire: [0; SEC_WIRE_MAX], dec: [0; SEC_DEC_MAX] } };
        fn new() -> Self { Self { slots: [Self::EMPTY_SLOT; FIELD_SLOTS], sections: [Self::EMPTY_SEC; SEC_CACHE_SLOTS] } }
    }
    #[inline(always)] fn read_u64_ne(b: &[u8], off: usize) -> u64 { u64::from_ne_bytes(b[off..off + 8].try_into().unwrap()) }
    #[inline(always)] fn read_u32_ne(b: &[u8], off: usize) -> u32 { u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()) }
    #[inline(always)] fn field_slot_idx(f8: u64) -> usize { (f8.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 59) as usize }
    #[inline(always)] fn sec_slot_idx(body: &[u8]) -> usize { let n = body.len(); ((read_u64_ne(body, 0) ^ read_u64_ne(body, n - 8) ^ (n as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 63) as usize }
    #[derive(Clone, Debug)] struct BlockedSection { required_insert_count: u64, wait_ric: u64, base: u64, block: Vec<u8>, max_field_section_size: usize }
    #[derive(Clone, Debug)] struct BlockedStreamState { sections: VecDeque<BlockedSection>, wait_ric: u64, link: IntrusiveLink<u64> }
    const MAX_BLOCKED_SECTIONS_PER_STREAM: usize = 8; const DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM: usize = 65_536; const MAX_DEFAULT_BLOCKED_BYTES: usize = 4 * 1024 * 1024;
    #[doc = "RFC 9204 QPACK decoder with dynamic table (starting at capacity 0), O(1) blocked-stream wakeup, and bomb guards."]
    #[derive(Clone, Debug)] pub struct QpackDecoder {
        dynamic: QpackDynamicTable, max_blocked_streams: u64, max_blocked_bytes: usize, blocked_bytes: usize, total_blocked_sections: usize,
        blocked_by_stream: IntMap<BlockedStreamState>, waiters_by_ric: IntMap<IntrusiveList<u64>>, ready_list: IntrusiveList<u64>, ready_count: usize, acknowledged_insert_count: u64,
        enc_name_buf: Vec<u8>, enc_val_buf: Vec<u8>, field_cache: Option<Box<FieldCache>>,
    }
    impl_default! { QpackDynamicTable => Self::new(DEFAULT_QPACK_TABLE_CAPACITY); QpackDecoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0); QpackEncoder => Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true); }
}

impl QpackDecoder {
    compact_items! {
        #[doc = "Returns a reference to the underlying [`QpackDynamicTable`]."] #[inline] pub const fn dynamic_table(&self) -> &QpackDynamicTable { &self.dynamic } #[doc = "Returns the configured `SETTINGS_QPACK_BLOCKED_STREAMS` limit."] #[inline] pub const fn max_blocked_streams(&self) -> u64 { self.max_blocked_streams } #[doc = "Returns the total number of bytes currently buffered across blocked streams."] #[inline] pub const fn blocked_bytes(&self) -> usize { self.blocked_bytes } #[doc = "Returns the configured total byte cap across blocked streams."] #[inline] pub const fn max_blocked_bytes(&self) -> usize { self.max_blocked_bytes }
        #[doc = "Returns the number of distinct streams currently buffered awaiting dynamic table inserts."] #[inline] pub const fn blocked_stream_count(&self) -> usize { self.blocked_by_stream.len() } #[doc = "Returns `true` if at least one buffered blocked header block can now be decoded."] #[inline] pub const fn has_unblocked(&self) -> bool { self.ready_count > 0 } #[doc = "Returns the highest dynamic table `Insert Count` acknowledged to the peer so far."] #[inline] pub const fn acknowledged_insert_count(&self) -> u64 { self.acknowledged_insert_count } #[doc = "Returns `true` if `stream_id` currently has a buffered blocked field section."] #[inline] pub fn is_stream_blocked(&self, stream_id: u64) -> bool { !self.blocked_by_stream.is_empty() && self.blocked_by_stream.contains_key(stream_id) }
        #[doc = "Creates a new [`QpackDecoder`] with `max_table_capacity` (initial active capacity `0`) and `max_blocked_streams`."] pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self { let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES); Self { dynamic: QpackDynamicTable::new_decoder(max_table_capacity), max_blocked_streams, max_blocked_bytes, blocked_bytes: 0, total_blocked_sections: 0, blocked_by_stream: IntMap::new(), waiters_by_ric: IntMap::new(), ready_list: IntrusiveList::EMPTY, ready_count: 0, acknowledged_insert_count: 0, enc_name_buf: Vec::new(), enc_val_buf: Vec::new(), field_cache: None } }
        #[doc = "Overrides the maximum total buffered bytes permitted across all QPACK-blocked streams."] #[inline] pub const fn with_max_blocked_bytes(mut self, max_blocked_bytes: usize) -> Self { self.max_blocked_bytes = max_blocked_bytes; self }
        #[doc = "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into `out` if unacknowledged inserts exist."] #[inline] pub fn emit_insert_count_increment(&mut self, out: &mut Vec<u8>) -> u64 { let ic = self.dynamic.insert_count(); if ic > self.acknowledged_insert_count { let inc = ic - self.acknowledged_insert_count; encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(inc), out); self.acknowledged_insert_count = ic; inc } else { 0 } }
        #[doc = "Removes any buffered blocked header sections for `stream_id` in O(1), returning `true` if any existed."] #[inline] pub fn cancel_stream(&mut self, stream_id: u64) -> bool { let Some(st) = self.blocked_by_stream.remove(stream_id) else { return false }; self.unlink_waiter(st.wait_ric, st.link); self.blocked_bytes = self.blocked_bytes.saturating_sub(st.sections.iter().map(|b| b.block.len()).sum::<usize>()); self.total_blocked_sections = self.total_blocked_sections.saturating_sub(st.sections.len()); true }
        #[inline] fn unlink_waiter(&mut self, wait_ric: u64, link: IntrusiveLink<u64>) { if wait_ric == 0 { self.ready_count = self.ready_count.saturating_sub(1); self.ready_list.unlink_links(link, &mut self.blocked_by_stream, |m, k| m.get_mut(k).map(|s| &mut s.link)); } else if let Some(list) = self.waiters_by_ric.get_mut(wait_ric) && list.unlink_links(link, &mut self.blocked_by_stream, |m, k| m.get_mut(k).map(|s| &mut s.link)) { self.waiters_by_ric.remove(wait_ric); } }
        #[inline] fn enqueue_front_waiter(&mut self, stream_id: u64, ric: u64) { let (wait_ric, link) = if ric <= self.dynamic.insert_count() { self.ready_count += 1; (0, self.ready_list.link_tail(stream_id, &mut self.blocked_by_stream, |m, k| m.get_mut(k).map(|s| &mut s.link))) } else { (ric, self.waiters_by_ric.get_or_insert_with(ric, IntrusiveList::default).link_tail(stream_id, &mut self.blocked_by_stream, |m, k| m.get_mut(k).map(|s| &mut s.link))) }; let st = self.blocked_by_stream.get_mut(stream_id).unwrap(); (st.wait_ric, st.link) = (wait_ric, link); }
        #[inline] fn wake_for_insert_count(&mut self, ic: u64) { let Some(woken) = self.waiters_by_ric.remove(ic) else { return }; let mut cur = woken.head(); while let Some(sid) = cur { let st = self.blocked_by_stream.get_mut(sid).unwrap(); st.wait_ric = 0; self.ready_count += 1; cur = st.link.next; } self.ready_list.append_list(woken, &mut self.blocked_by_stream, |m, k| m.get_mut(k).map(|s| &mut s.link)); }
        pub(crate) fn pop_unblocked_with_stream(&mut self, scratch: &mut QpackScratch) -> Option<(u64, Result<u64, H3Error>)> {
            let stream_id = self.ready_list.head()?;
            let (wait_ric, link) = { let st = self.blocked_by_stream.get(stream_id)?; (st.wait_ric, st.link) }; self.unlink_waiter(wait_ric, link);
            let (e, next_ric) = { let st = self.blocked_by_stream.get_mut(stream_id)?; (st.sections.pop_front()?, st.sections.front().map(|n| n.wait_ric)) };
            self.blocked_bytes = self.blocked_bytes.saturating_sub(e.block.len()); self.total_blocked_sections = self.total_blocked_sections.saturating_sub(1);
            if let Some(nric) = next_ric { self.enqueue_front_waiter(stream_id, nric); } else { self.blocked_by_stream.remove(stream_id); }
            Some((stream_id, if e.required_insert_count == 0 && e.base == 0 { self.decode_static_literal(&e.block, scratch, e.max_field_section_size) } else { self.decode_body_with_prefix(e.required_insert_count, e.base, &e.block, scratch, e.max_field_section_size) }))
        }
        #[doc = "Pops and decodes the next unblocked buffered header section into `scratch` in O(1)."] #[inline] pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> { let (sid, res) = self.pop_unblocked_with_stream(scratch)?; Some(res.map(|ric| (sid, ric))) }
        #[inline] fn decode_enc_str<'a>(buf: &'a [u8], prefix_bits: u8, h_bit: u8, max_str: usize, scratch: &'a mut Vec<u8>) -> Result<(&'a [u8], usize), H3Error> {
            let &first = buf.first().ok_or(H3Error::Incomplete)?; let (raw_len, int_len) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::Incomplete } else { H3Error::QpackEncoderStreamError })?;
            let (raw_len, is_huff) = (usize::try_from(raw_len).map_err(|_| H3Error::QpackEncoderStreamError)?, (first & h_bit) != 0); bail_if!(raw_len > max_str, H3Error::QpackEncoderStreamError);
            let end = int_len.checked_add(raw_len).ok_or(H3Error::QpackEncoderStreamError)?; bail_if!(buf.len() < end, H3Error::Incomplete);
            if !is_huff { return Ok((&buf[int_len..end], end)); } scratch.clear(); huffman_decode(&buf[int_len..end], scratch, max_str).map_err(|_| H3Error::QpackEncoderStreamError)?; Ok((scratch.as_slice(), end))
        }
        #[doc = "Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed."] pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
            macro_rules! enc_int { ($slice:expr, $bits:literal) => { match decode_prefixed_int($slice, $bits) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(_) => return Err(H3Error::QpackEncoderStreamError) } }; }
            macro_rules! enc_str { ($slice:expr, $bits:literal, $hb:literal, $sc:expr) => { match Self::decode_enc_str($slice, $bits, $hb, self.dynamic.max_capacity(), $sc) { Ok(v) => v, Err(H3Error::Incomplete) => break, Err(e) => return Err(e) } }; }
            let mut pos = 0;
            while pos < buf.len() {
                let (cur, first) = (&buf[pos..], buf[pos]);
                if (first & 0x80) != 0 { let (name_index, n1) = enc_int!(cur, 6); let (val_slice, n2) = enc_str!(&cur[n1..], 7, 0x80, &mut self.enc_val_buf); if (first & 0x40) != 0 { let idx = usize::try_from(name_index).ok().filter(|&i| i < QPACK_STATIC_TABLE.len()).ok_or(H3Error::QpackEncoderStreamError)?; let f = STATIC.meta[idx].3; self.dynamic.insert_static_name(QPACK_STATIC_TABLE[idx].0, val_slice, (f & SM_REG) != 0, (f & SM_KIND_MASK) == SM_KIND_PATH)?; } else { self.dynamic.insert_from_self(name_index, Some(val_slice))?; } self.wake_for_insert_count(self.dynamic.insert_count()); pos += n1 + n2; }
                else if (first & 0x40) != 0 { let (name_slice, n1) = enc_str!(cur, 5, 0x20, &mut self.enc_name_buf); let (val_slice, n2) = enc_str!(&cur[n1..], 7, 0x80, &mut self.enc_val_buf); self.dynamic.insert(name_slice, val_slice)?; self.wake_for_insert_count(self.dynamic.insert_count()); pos += n1 + n2; }
                else if (first & 0x20) != 0 { let (cap, n) = enc_int!(cur, 5); self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?; pos += n; }
                else { let (rel_idx, n) = enc_int!(cur, 5); self.dynamic.insert_from_self(rel_idx, None)?; self.wake_for_insert_count(self.dynamic.insert_count()); pos += n; }
            } Ok(pos)
        }
        #[inline(always)] fn map_int_err(e: H3Error) -> H3Error { if e == H3Error::Incomplete { H3Error::QpackDecompressionFailed } else { e } }
        #[inline(always)] fn note_decoded(&mut self, ric: u64) -> u64 { if ric > self.acknowledged_insert_count { self.acknowledged_insert_count = ric; } ric }
        #[cold] #[inline(never)] fn buffer_blocked_section(&mut self, stream_id: u64, body: &[u8], full_len: usize, (ric, eff_ric, base): (u64, u64, u64), per_stream: usize, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
            bail_if!(full_len > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
            let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
            bail_if!((per_stream == 0 && (self.blocked_by_stream.len() as u64) >= self.max_blocked_streams) || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM || self.total_blocked_sections >= max_entries || self.blocked_bytes.saturating_add(body.len()) > self.max_blocked_bytes, H3Error::QpackBlockedStreamLimit);
            self.blocked_bytes += body.len(); self.total_blocked_sections += 1;
            self.blocked_by_stream.get_or_insert_with(stream_id, || BlockedStreamState { sections: VecDeque::new(), wait_ric: 0, link: IntrusiveLink::EMPTY }).sections.push_back(BlockedSection { required_insert_count: ric, wait_ric: eff_ric, base, block: body.to_vec(), max_field_section_size });
            if per_stream == 0 { self.enqueue_front_waiter(stream_id, eff_ric); } Ok(QpackDecodeStatus::Blocked { required_insert_count: eff_ric })
        }
        #[doc = "Decodes a QPACK field section for `stream_id`, buffering it if blocked and enforcing blocked-stream caps in O(1)."] #[inline] pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
            bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
            let prev_q = self.blocked_by_stream.get(stream_id).map(|st| &st.sections);
            let (prev_ric, per_stream) = (prev_q.and_then(|q| q.back().map(|b| b.wait_ric)), prev_q.map_or(0, VecDeque::len));
            if (block[0] | block[1]) == 0 && prev_ric.is_none() { return self.decode_field_section(block, scratch, max_field_section_size).map(QpackDecodeStatus::Decoded); }
            let (ric, base, body_off) = self.decode_section_prefix_unchecked(block)?; let eff_ric = ric.max(prev_ric.unwrap_or(0));
            if eff_ric > self.dynamic.insert_count() || prev_ric.is_some() { return self.buffer_blocked_section(stream_id, &block[body_off..], block.len(), (ric, eff_ric, base), per_stream, max_field_section_size); }
            if ric == 0 && base == 0 { self.decode_static_literal(&block[body_off..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded) } else { self.decode_body_with_prefix(ric, base, &block[body_off..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded) }
        }
        #[cold] #[inline(never)] fn decode_section_prefix_slow(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
            let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?; let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            let rest = &block[n1..]; let &sign_byte = rest.first().ok_or(H3Error::QpackDecompressionFailed)?; let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
            let base = if (sign_byte & 0x80) == 0 { ric.checked_add(delta_base) } else { delta_base.checked_add(1).and_then(|d| ric.checked_sub(d)) }.ok_or(H3Error::QpackDecompressionFailed)?; Ok((ric, base, n1 + n2))
        }
        #[inline(always)] fn decode_section_prefix_unchecked(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> { if block[0] < 0xff && block[1] < 0x7f { let ric = decode_required_insert_count(block[0] as u64, self.dynamic.max_capacity(), self.dynamic.insert_count())?; return Ok((ric, ric.checked_add(block[1] as u64).ok_or(H3Error::QpackDecompressionFailed)?, 2)); } self.decode_section_prefix_slow(block) }
        #[inline(always)] fn decode_section_prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> { let (ic, b0, b1) = (self.dynamic.insert_count(), block[0] as u64, block[1] as u64); if b0 >= 2 && b0 <= ic.saturating_add(1) && b0 < 0xff && b1 < 0x7f && ic < ((self.dynamic.max_capacity() >> 5) as u64) { let ric = b0 - 1; return Ok((ric, ric + b1, 2)); } let (ric, base, pos) = self.decode_section_prefix_unchecked(block)?; bail_if!(ric > ic, H3Error::QpackBlockedStreamLimit); Ok((ric, base, pos)) }
        #[inline(always)] const fn meta_to_prov_flags(meta: u32) -> u8 { let m = (meta >> 28) as u8; ((m >> 3) & 1) | (((m >> 2) & 1) << 1) | (((m >> 1) & 1) << 2) | ((m & 1) << 3) }
        #[inline(always)] fn push_packed_static(idx: usize, scratch: &mut QpackScratch) -> (usize, usize) { scratch.block_used = true; let (off, nl, vl, sf) = STATIC.meta[idx]; let (nl, vl) = (nl as usize, vl as usize); scratch.block.push_packed_pair_padded(&STATIC.blob, off as usize, nl + vl, nl, PROV_VALID_VALUE | if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (sf & SM_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 }); (nl, vl) }
        #[cold] #[inline(never)] fn decode_post_base_or_dyn_literal(&self, cur: &[u8], base: u64, tracker: &mut RicTracker, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
            let b = cur[0];
            let (is_idx, abs, n1, never_bit) = if (b & 0x40) != 0 { let (idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?; (false, base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?, n, 0x20u8) }
            else if (b & 0x10) != 0 { let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?; (true, base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?, n, 0) }
            else { let (post_idx, n) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?; (false, base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?, n, 0x08u8) };
            let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, tracker.ric).ok_or(H3Error::QpackDecompressionFailed)?; tracker.record(abs);
            if is_idx { Self::account_size(section_size, nl, total - nl, max_size)?; scratch.block_used = true; scratch.block.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta)); Ok(n1) }
            else { Ok(n1 + Self::decode_named_literal_padded(padded, (off, nl), (Self::meta_to_prov_flags(meta) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)) | if (b & never_bit) != 0 { PROV_NEVER_INDEXED } else { 0 }, &cur[n1..], scratch, section_size, max_size)?) }
        }
        #[cold] #[inline(never)] fn decode_static_short_miss(&mut self, body: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            let mut mask = 0u8; for (i, &b) in body.iter().enumerate() { let idx = b.wrapping_sub(0xc0) as usize; if idx >= 63 { return self.decode_static_literal(body, scratch, max_field_section_size); } scratch.static_hdrs[i] = STATIC.spans[idx]; mask |= (((STATIC.regular_mask_lo >> idx) & 1) as u8) << i; }
            scratch.static_wire[..body.len()].copy_from_slice(body); scratch.static_block8 = if body.len() == 6 { u64::from_ne_bytes([0, 0, body[0], body[1], body[2], body[3], body[4], body[5]]) } else { 0 }; (scratch.static_len, scratch.static_mask, scratch.fast_static_wire_len, scratch.fast_dyn_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid) = (body.len() as u8, mask, 0, 0, 0, false); Ok(0)
        }
        #[doc = "Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning `Required Insert Count`."] #[inline(always)] pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> { self.decode_field_section_inline(block, scratch, max_field_section_size) }
        #[cold] #[inline(never)] fn decode_field_section_slow(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
            if (block[0] | block[1]) == 0 { let body = &block[2..]; if body.is_empty() { scratch.clear(); return Ok(0); } else if body.len() <= 8 && max_field_section_size >= 8 * MAX_STATIC_FAST_ENTRY_SIZE { let n = body.len(); if scratch.fast_hdr_len == 0 && (scratch.static_len as usize) == n && if n == 8 { read_u64_ne(&scratch.static_wire, 0) == read_u64_ne(body, 0) } else if n >= 4 { ((read_u32_ne(&scratch.static_wire, 0) ^ read_u32_ne(body, 0)) | (read_u32_ne(&scratch.static_wire, n - 4) ^ read_u32_ne(body, n - 4))) == 0 } else { &scratch.static_wire[..n] == body } { return Ok(0); } return self.decode_static_short_miss(body, scratch, max_field_section_size); } return self.decode_static_literal(body, scratch, max_field_section_size); }
            if block.len() <= 18 && scratch.fast_hdr_len != 0 && !scratch.block_used && let Some(fast) = scratch.fast.as_deref() && fast.last_is_dyn && (fast.last_wire_len as usize) == block.len() && fast.last_dyn_sig == self.dynamic.sig() && max_field_section_size >= fast.last_section_size && eq_bytes_fast(&fast.last_wire[..block.len()], block) { return Ok(self.note_decoded(fast.last_dyn_ric)); }
            self.decode_with_prefix(block, scratch, max_field_section_size)
        }
        #[inline(always)] pub(crate) fn decode_field_section_inline(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            if block.len() == 8 && let Some(&b8) = block.first_chunk::<8>() && scratch.fast_hdr_len == 0 && scratch.static_len == 6 && scratch.static_block8 == u64::from_ne_bytes(b8) && max_field_section_size >= 8 * MAX_STATIC_FAST_ENTRY_SIZE { return Ok(0); }
            let swl = scratch.fast_static_wire_len as usize; if swl == block.len() && swl != 0 && max_field_section_size >= FIELD_BLOCK_INLINE_BUF + 16 * MAX_STATIC_ENTRY_SIZE && let Some(fast) = scratch.fast.as_deref() && eq_bytes_fast(&fast.last_wire[..swl & 0x1ff], block) { return Ok(0); }
            if (scratch.fast_dyn_wire_len as usize) == block.len() && block.len() >= 8 && block.len() <= 18 && let Some(fast) = scratch.fast.as_deref() && fast.last_dyn_sig == self.dynamic.sig() && max_field_section_size >= fast.last_section_size && ((read_u64_ne(&fast.last_wire, 0) ^ read_u64_ne(block, 0)) | (read_u64_ne(&fast.last_wire, block.len() - 8) ^ read_u64_ne(block, block.len() - 8)) | if block.len() > 16 { (read_u32_ne(&fast.last_wire, 8) ^ read_u32_ne(block, 8)) as u64 } else { 0 }) == 0 { return Ok(self.note_decoded(fast.last_dyn_ric)); }
            self.decode_field_section_slow(block, scratch, max_field_section_size)
        }
        #[cold] #[inline(never)] fn alloc_field_cache(&mut self) -> &mut FieldCache { self.field_cache.insert(Box::new(FieldCache::new())) }
        #[inline(always)] fn enrich_val_flags(dec: &[u8], raw_flags: u8, kind: u8) -> u16 { let (dlen, mut flags) = (dec.len(), (raw_flags & 0x07) as u16); if dlen > 0 { if kind == SM_KIND_PATH && (flags & HF_PCHAR as u16) != 0 && dec[0] == b'/' && (dlen == 1 || dec[1] != b'/') { flags |= HF_PATH_OK; } else if kind == SM_KIND_AUTHORITY && host_valid(dec) { flags |= HF_HOST; } } flags }
        #[inline(always)] fn wire_mid_eq(mid: &[u64; 4], raw: &[u8]) -> bool { let n = raw.len(); let mut d = (read_u64_ne(raw, 8) ^ mid[0]) | (read_u64_ne(raw, n - 16) ^ mid[1]); if n > 32 { d |= (read_u64_ne(raw, 16) ^ mid[2]) | (read_u64_ne(raw, n - 24) ^ mid[3]); } d == 0 }
        #[inline(always)] fn decode_str_into(raw: &[u8], is_huff: bool, dst: &mut [u8; FAST_BUF_CAP + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Result<Option<(usize, u8)>, H3Error> {
            if !is_huff { if buf_len + raw.len() > FAST_BUF_CAP { return Ok(None); } dst[buf_len..buf_len + raw.len()].copy_from_slice(raw); return Ok(Some((raw.len(), 0))); }
            if raw.is_empty() { return Ok(Some((0, HF_VAL | HF_PCHAR))); } match huffman_decode_into_slice_checked(raw, &mut dst[buf_len..FAST_BUF_CAP]) { Ok((dlen, rf)) => Ok(Some((dlen, rf & 0x07))), Err(HuffmanError::OutputTooLarge) => Ok(None), Err(_) => Err(H3Error::InvalidHuffman) }
        }
        #[cold] #[inline(never)] fn decode_literal_miss(cache: Option<&mut FieldCache>, cur: &[u8], dst: &mut [u8; FAST_BUF_CAP + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Result<Option<DecodedLit>, H3Error> {
            let b = cur[0];
            let (name_span, vpos, mut flags, kind, dec_start, is_static_name) = if (b & 0x50) == 0x50 {
                if (b & 0x20) != 0 { return Ok(None); }
                let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as usize, 1) } else if 1 < cur.len() && cur[1] < 84 { (15 + cur[1] as usize, 2) } else { return Ok(None); };
                let sf = STATIC.flags[idx]; (STATIC.spans[idx].name, n1, FL_STATIC_NAME | if (sf & SM_REG) != 0 { HF_NAME as u16 | HF_SAFE_REG_NAME } else { 0 }, sf & SM_KIND_MASK, buf_len, true)
            } else if (b & 0xe0) == 0x20 {
                if (b & 0x10) != 0 { return Ok(None); } let (il, rl, is_huff) = split_qpack_str(cur, 3, 0x08)?;
                let Some((nlen, nrf)) = Self::decode_str_into(&cur[il..il + rl], is_huff, dst, buf_len)? else { return Ok(None); };
                let (mut fl, f) = (0u16, dst[buf_len].wrapping_sub(b'a'));
                let k = if nlen > 0 && (nrf & HF_NAME) != 0 { fl |= HF_NAME as u16; if (f >= 26 || (FORBIDDEN_FIRST & (1u32 << f)) == 0) && !(nlen == 4 && dst[buf_len] == b'h') { fl |= HF_SAFE_REG_NAME; SM_KIND_REG } else { SM_KIND_OTHER_PSEUDO } } else { SM_KIND_OTHER_PSEUDO };
                (Span { off: buf_len as u32, len: nlen as u32 }, il + rl, fl, k, buf_len + nlen, false)
            } else { return Err(H3Error::QpackDecompressionFailed); };
            let (il_v, rl_v, v_huff) = split_qpack_str(&cur[vpos..], 7, 0x80)?; let wlen = vpos + il_v + rl_v;
            let Some((vlen, vrf)) = Self::decode_str_into(&cur[vpos + il_v..wlen], v_huff, dst, dec_start)? else { return Ok(None); };
            flags |= Self::enrich_val_flags(&dst[dec_start..dec_start + vlen], vrf, kind) & (HF_VAL as u16 | HF_PCHAR as u16 | HF_HOST | HF_PATH_OK);
            let prov_bits = u64::from((flags & HF_NAME as u16) != 0) | (u64::from((flags & HF_VAL as u16) != 0) << 16) | (u64::from((flags & HF_SAFE_REG_NAME) != 0) << 32) | (u64::from((flags & HF_PCHAR as u16) != 0) << 48);
            let (flags_k, dtotal) = (flags | ((kind as u16) << KIND_SHIFT), (dec_start - buf_len) + vlen);
            if let Some(cache) = cache && (8..=FIELD_WIRE_MAX).contains(&wlen) && dtotal <= FIELD_DEC_MAX && name_span.len <= 255 && vlen <= 255 {
                let wire = &cur[..wlen]; let f8 = read_u64_ne(wire, 0);
                let s = &mut cache.slots[field_slot_idx(f8)];
                if s.wire_len != 0 && (s.flags & FL_HOT) != 0 { s.flags &= !FL_HOT; } else {
                    (s.first8, s.last8, s.prov_bits, s.name_off, s.flags, s.wire_len, s.name_len, s.val_len, s.dec_len) = (f8, read_u64_ne(wire, wlen - 8), prov_bits, if is_static_name { name_span.off as u16 } else { 0 }, flags_k, wlen as u8, name_span.len as u8, vlen as u8, dtotal as u8);
                    if wlen > 16 { (s.mid[0], s.mid[1]) = (read_u64_ne(wire, 8), read_u64_ne(wire, wlen - 16)); if wlen > 32 { (s.mid[2], s.mid[3]) = (read_u64_ne(wire, 16), read_u64_ne(wire, wlen - 24)); } }
                    let lo = dtotal.min(32); s.dec_lo[..lo].copy_from_slice(&dst[buf_len..buf_len + lo]); if dtotal > 32 { s.dec_hi[..dtotal - 32].copy_from_slice(&dst[buf_len + 32..buf_len + dtotal]); }
                }
            }
            Ok(Some((SpanHeader { name: name_span, value: Span { off: dec_start as u32, len: vlen as u32 } }, wlen, dtotal, flags_k, prov_bits)))
        }
        #[inline(never)] fn decode_static_literal_fast(mut cache: Option<&mut FieldCache>, fast: &mut FastScratch, body: &[u8]) -> Result<bool, H3Error> {
            let (mut cur, mut buf_len, mut hdr_len, mut state, mut max_nl, mut prov, mut cl_span) = (body, STATIC_BLOB_LEN, 0usize, 0xff40u32, 0u32, 0u64, Span { off: 0, len: 0 });
            if let &[b0, b1, ref rest @ ..] = cur && (0xd0..=0xd5).contains(&b0) && (0xd6..=0xd7).contains(&b1) { let (s0, s1) = (STATIC.spans[(b0 - 0xc0) as usize], STATIC.spans[(b1 - 0xc0) as usize]); (fast.headers[0], fast.headers[1], fast.req.method, fast.req.scheme, cur, hdr_len, state, prov) = (s0, s1, s0.value, s1.value, rest, 2, 0xff43, 3u64 << 16); }
            while let Some(&b) = cur.first() {
                if hdr_len >= 16 { return Ok(false); }
                if (b & 0xc0) == 0xc0 {
                    let bit = 1u64 << hdr_len; let (idx, rest) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as usize, &cur[1..]) } else if let &[_, b1, ref r @ ..] = cur && b1 < 36 { (63 + b1 as usize, r) } else { return Ok(false); };
                    let (sp, sf) = (STATIC.spans[idx], STATIC.flags[idx]); fast.headers[hdr_len] = sp;
                    if (sf & SM_REG) != 0 { prov |= bit | (bit << 16) | (bit << 32); if (state & 0xff00) == 0xff00 { state = (state & !0xff00) | ((hdr_len as u32) << 8); } max_nl = max_nl.max(sp.name.len); if (sf & SM_KIND_MASK) == SM_KIND_CL { if (state & (1 << 4)) != 0 { state &= !(1 << 6); } else { state |= 1 << 4; cl_span = sp.value; } } }
                    else { prov |= bit << 16; if (state & 0xff00) == 0xff00 { match sf & SM_KIND_MASK { SM_KIND_METHOD if (state & 1) == 0 => { state |= 1; fast.req.method = sp.value; } SM_KIND_SCHEME if (state & 2) == 0 => { state |= 2; fast.req.scheme = sp.value; } SM_KIND_PATH if (state & 8) == 0 => { state |= 8; fast.req.path = sp.value; prov |= bit << 48; } _ => { state &= !(1 << 6); if (sf & SM_PCHAR) != 0 { prov |= bit << 48; } } } } else { state &= !(1 << 6); if (sf & SM_PCHAR) != 0 { prov |= bit << 48; } } }
                    (hdr_len, cur) = (hdr_len + 1, rest); continue;
                }
                let (hdr, next_cur, dlen, fl, pbits) = if let Some(c) = cache.as_deref_mut() && let Some(&c8) = cur.first_chunk::<8>() {
                    let f8 = u64::from_ne_bytes(c8); let s = &mut c.slots[field_slot_idx(f8)]; let wlen = s.wire_len as usize;
                    if wlen >= 8 && let Some((wire, rest)) = cur.split_at_checked(wlen) && ((s.first8 ^ f8) | (s.last8 ^ read_u64_ne(wire, wlen - 8))) == 0 && (wlen <= 16 || Self::wire_mid_eq(&s.mid, wire)) {
                        if (s.flags & FL_HOT) == 0 { s.flags |= FL_HOT; }
                        let (nl, vl, dlen, fl, pbits) = (s.name_len as u32, s.val_len as u32, s.dec_len as usize, s.flags, s.prov_bits); if buf_len > FAST_BUF_CAP - 64 { return Ok(false); }
                        fast.buf[buf_len..buf_len + 32].copy_from_slice(&s.dec_lo); if dlen > 32 { fast.buf[buf_len + 32..buf_len + 64].copy_from_slice(&s.dec_hi); }
                        let bl = buf_len as u32; let (noff, voff) = if (fl & FL_STATIC_NAME) != 0 { (s.name_off as u32, bl) } else { (bl, bl + nl) };
                        let hdr = SpanHeader { name: Span { off: noff, len: nl }, value: Span { off: voff, len: vl } };
                        if ((fl >> KIND_SHIFT) & 0x07) as u8 == SM_KIND_REG { fast.headers[hdr_len] = hdr; buf_len += dlen; prov |= pbits << hdr_len; if (state & 0xff00) == 0xff00 { state = (state & !0xff00) | ((hdr_len as u32) << 8); } max_nl = max_nl.max(nl); state &= (((fl & HF_VAL as u16) as u32) << 6) | !(1u32 << 6); (hdr_len, cur) = (hdr_len + 1, rest); continue; }
                        (hdr, rest, dlen, fl, pbits)
                    } else { let Some((h, w, d, f, p)) = Self::decode_literal_miss(Some(c), cur, &mut fast.buf, buf_len)? else { return Ok(false); }; (h, &cur[w..], d, f, p) }
                } else { let Some((h, w, d, f, p)) = Self::decode_literal_miss(cache.as_deref_mut(), cur, &mut fast.buf, buf_len)? else { return Ok(false); }; (h, &cur[w..], d, f, p) };
                fast.headers[hdr_len] = hdr; buf_len += dlen; prov |= pbits << hdr_len; let kind = ((fl >> KIND_SHIFT) & 0x07) as u8;
                if kind == SM_KIND_REG { if (state & 0xff00) == 0xff00 { state = (state & !0xff00) | ((hdr_len as u32) << 8); } max_nl = max_nl.max(hdr.name.len); state &= (((fl & HF_VAL as u16) as u32) << 6) | !(1u32 << 6); }
                else if kind == SM_KIND_AUTHORITY { if (state & 0xff04) == 0xff00 && (fl & HF_HOST) != 0 { state |= 4; fast.req.authority = hdr.value; } else { state &= !(1 << 6); } }
                else if kind == SM_KIND_PATH { if (state & 0xff08) == 0xff00 && (fl & HF_PATH_OK) != 0 { state |= 8; fast.req.path = hdr.value; } else { state &= !(1 << 6); } }
                else if kind == SM_KIND_CL { if (state & 0xff00) == 0xff00 { state = (state & !0xff00) | ((hdr_len as u32) << 8); } max_nl = max_nl.max(hdr.name.len); if (state & (1 << 4)) != 0 { state &= !(1 << 6); } else { state |= 1 << 4; cl_span = hdr.value; } }
                else { state &= !(1 << 6); }
                (hdr_len, cur) = (hdr_len + 1, next_cur);
            }
            fast.buf_len = buf_len; let mut valid = (state & 0x4f) == 0x4f;
            if valid {
                let has_cl = (state & (1 << 4)) != 0;
                let cl_val = if has_cl { if let Some(v) = parse_content_length(cl_span.as_slice(&fast.buf[..buf_len])) { v } else { valid = false; 0 } } else { 0 };
                let rs = (state >> 8) as u8;
                (fast.req.cl_val, fast.req.max_name_len, fast.req.max_val_bound, fast.req.regular_start, fast.req.has_cl, fast.req.is_head) = (cl_val, max_nl as u16, (buf_len - STATIC_BLOB_LEN).max(MAX_STATIC_VAL_LEN) as u16, if rs == 0xff { hdr_len as u8 } else { rs }, has_cl, fast.req.method == STATIC.spans[18].value);
            }
            (fast.hdr_len, fast.prov, fast.req_valid) = (hdr_len as u8, prov, valid); Ok(true)
        }
        #[cold] #[inline(never)] fn decode_static_literal_slow(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> { scratch.clear(); self.decode_general(body, 0, RicTracker::new(0), 0, scratch, max_size) }
        #[cold] #[inline(never)] fn decode_static_literal_miss(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
            (scratch.fast_static_wire_len, scratch.fast_dyn_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid) = (0, 0, 0, false); let fast = scratch.fast_mut();
            let use_cache = self.field_cache.is_some() || fast.last_wire_len != 0;
            let (cache_opt, sec_idx) = if use_cache {
                let cache = match self.field_cache.as_mut() { Some(c) => c, None => self.alloc_field_cache() };
                if (8..=SEC_WIRE_MAX).contains(&body.len()) {
                    let idx = sec_slot_idx(body); let sec = &cache.sections[idx];
                    if (sec.wire_len as usize) == body.len() && eq_bytes_fast(&sec.wire[..body.len()], body) {
                        let (dl, hl) = (sec.dec_len as usize, sec.hdr_len as usize);
                        fast.buf[STATIC_BLOB_LEN..STATIC_BLOB_LEN + dl].copy_from_slice(&sec.dec[..dl]); fast.headers[..hl].copy_from_slice(&sec.headers[..hl]); (fast.last_wire[0], fast.last_wire[1]) = (0, 0); fast.last_wire[2..2 + body.len()].copy_from_slice(body);
                        (fast.buf_len, fast.req, fast.last_wire_len, fast.last_is_dyn, scratch.fast_static_wire_len, scratch.fast_hdr_len, scratch.fast_prov, scratch.fast_req_valid) = (STATIC_BLOB_LEN + dl, sec.req, body.len() as u16, false, if body.len() > 8 && hl != 0 { (body.len() + 2) as u16 } else { 0 }, sec.hdr_len, sec.prov, sec.req_valid);
                        return Ok(0);
                    } (Some(cache), Some(idx))
                } else { (Some(cache), None) }
            } else { (None, None) };
            let cache_ptr_used = cache_opt.is_some();
            if Self::decode_static_literal_fast(cache_opt, fast, body)? {
                let (hl, pr, rv, dl) = (fast.hdr_len, fast.prov, fast.req_valid, fast.buf_len - STATIC_BLOB_LEN);
                if body.len() <= SEC_WIRE_MAX { (fast.last_wire[0], fast.last_wire[1]) = (0, 0); fast.last_wire[2..2 + body.len()].copy_from_slice(body); (fast.last_wire_len, fast.last_is_dyn) = (body.len() as u16, false); } else { fast.last_wire_len = 0; }
                if cache_ptr_used && let Some(idx) = sec_idx && dl <= SEC_DEC_MAX { let sec = &mut self.field_cache.as_deref_mut().unwrap().sections[idx]; (sec.wire_len, sec.dec_len, sec.hdr_len, sec.req_valid, sec.prov, sec.req) = (body.len() as u16, dl as u16, hl, rv, pr, fast.req); sec.wire[..body.len()].copy_from_slice(body); sec.dec[..dl].copy_from_slice(&fast.buf[STATIC_BLOB_LEN..fast.buf_len]); sec.headers[..hl as usize].copy_from_slice(&fast.headers[..hl as usize]); }
                (scratch.fast_static_wire_len, scratch.fast_hdr_len, scratch.fast_prov, scratch.fast_req_valid) = (if body.len() > 8 && body.len() <= SEC_WIRE_MAX && hl != 0 { (body.len() + 2) as u16 } else { 0 }, hl, pr, rv); Ok(0)
            } else { self.decode_static_literal_slow(body, scratch, max_size) }
        }
        #[inline(always)] fn decode_static_literal(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> { if !scratch.block_used && scratch.fast_hdr_len != 0 && max_size >= FIELD_BLOCK_INLINE_BUF + 16 * MAX_STATIC_ENTRY_SIZE && let Some(fast) = scratch.fast.as_deref() && !fast.last_is_dyn && (fast.last_wire_len as usize) == body.len() && eq_bytes_fast(&fast.last_wire[2..2 + body.len()], body) { return Ok(0); }; if scratch.block_used { scratch.clear_block_cold(); }; scratch.static_len = 0; if max_size < FIELD_BLOCK_INLINE_BUF + 16 * MAX_STATIC_ENTRY_SIZE { return self.decode_static_literal_slow(body, scratch, max_size); } self.decode_static_literal_miss(body, scratch, max_size) }
        #[cold] #[inline(never)] fn decode_with_prefix(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> { let (ric, base, pos) = self.decode_section_prefix(block)?; self.decode_body_with_prefix_inner(ric, base, &block[pos..], (pos == 2 && block.len() <= 18).then_some(block), scratch, max_field_section_size) }
        #[inline] fn decode_body_with_prefix(&mut self, ric: u64, base: u64, tail: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> { self.decode_body_with_prefix_inner(ric, base, tail, None, scratch, max_field_section_size) }
        #[inline] fn decode_body_with_prefix_inner(&mut self, ric: u64, base: u64, tail: &[u8], full_wire: Option<&[u8]>, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
            if !self.dynamic.is_empty() && tail.len() <= 16 {
                if scratch.block_used { scratch.clear_block_cold(); } scratch.static_len = 0;
                let (sig, dropped, ic, max_cap) = (self.dynamic.sig(), self.dynamic.dropped_count(), self.dynamic.insert_count(), self.dynamic.max_capacity());
                (scratch.fast_static_wire_len, scratch.fast_dyn_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid) = (0, 0, 0, false); let fast = scratch.fast_mut();
                if max_field_section_size >= FIELD_BLOCK_INLINE_BUF + tail.len() * QPACK_ENTRY_OVERHEAD {
                    let (entries, dyn_padded, head, _) = self.dynamic.arena.ring_parts(); let (ring_mask, valid_lo, valid_span, ring_base) = (entries.len().wrapping_sub(1), base.saturating_sub(base.min(ric)), base.min(ric).saturating_sub(dropped), head.wrapping_add(base.wrapping_sub(1).wrapping_sub(dropped) as usize));
                    let (mut buf_len, mut sec_bytes, mut hdr_i, mut prov, mut min_idx, mut ok) = (STATIC_BLOB_LEN, 0usize, 0usize, 0u64, u64::MAX, true);
                    for &b in tail {
                        if (b & 0x80) == 0 || (b & 0x3f) == 0x3f { ok = false; break; }
                        let idx = (b & 0x3f) as usize;
                        if (b & 0x40) != 0 {
                            let (sp, sf) = (STATIC.spans[idx], STATIC.flags[idx]); fast.headers[hdr_i] = sp; sec_bytes += (sp.name.len + sp.value.len) as usize;
                            prov |= (if (sf & SM_REG) != 0 { 1 | (1 << 16) | (1 << 32) } else { 1 << 16 } | if (sf & SM_PCHAR) != 0 { 1 << 48 } else { 0 }) << hdr_i;
                        } else {
                            let idx_u64 = idx as u64; bail_if!(idx_u64.wrapping_sub(valid_lo) >= valid_span, H3Error::QpackDecompressionFailed);
                            let e = entries[ring_base.wrapping_sub(idx) & ring_mask]; let (off, nl, vl, total) = (e.off as usize, e.name_len as usize, e.val_len as usize, (e.name_len + e.val_len) as usize);
                            if buf_len + total > FAST_BUF_CAP { ok = false; break; }
                            min_idx = min_idx.min(idx_u64); copy_32_padded(&mut fast.buf, buf_len, dyn_padded, off, total);
                            fast.headers[hdr_i] = SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: Span { off: (buf_len + nl) as u32, len: vl as u32 } };
                            prov |= PROV_EXPAND[(e.meta >> 28) as usize] << hdr_i; buf_len += total; sec_bytes += total;
                        }
                        hdr_i += 1;
                    }
                    if ok {
                        let max_seen = if min_idx == u64::MAX { 0 } else { base - min_idx }; bail_if!(max_seen != ric, H3Error::QpackDecompressionFailed);
                        let section_size = sec_bytes + hdr_i * QPACK_ENTRY_OVERHEAD; bail_if!(section_size > max_field_section_size, H3Error::FieldSectionTooLarge);
                        let cached_len = if let Some(fw) = full_wire { fast.last_wire[..fw.len()].copy_from_slice(fw); fw.len() as u16 } else { 0 };
                        (fast.buf_len, fast.hdr_len, fast.prov, fast.req_valid, fast.last_wire_len, fast.last_is_dyn, fast.last_section_size, fast.last_dyn_sig, fast.last_dyn_ic, fast.last_dyn_max_cap, fast.last_dyn_ric) = (buf_len, hdr_i as u8, prov, false, cached_len, full_wire.is_some(), section_size, sig, ic, max_cap, ric);
                        (scratch.fast_dyn_wire_len, scratch.fast_hdr_len, scratch.fast_prov, scratch.fast_req_valid) = (if hdr_i != 0 { cached_len as u8 } else { 0 }, hdr_i as u8, prov, false); return Ok(self.note_decoded(ric));
                    }
                }
            }
            scratch.clear(); let res = self.decode_general(tail, base, RicTracker::new(ric), 0, scratch, max_field_section_size)?; Ok(self.note_decoded(res))
        }
        #[cold] #[inline(never)] fn decode_general(&mut self, block: &[u8], base: u64, mut tracker: RicTracker, mut section_size: usize, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
            let mut pos = 0usize;
            while pos < block.len() {
                let b = block[pos];
                if (b & 0x80) != 0 {
                    let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 6).map_err(Self::map_int_err)? }; pos += n;
                    if (b & 0x40) != 0 { bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); let (nl, vl) = Self::push_packed_static(idx as usize, scratch); Self::account_size(&mut section_size, nl, vl, max_field_section_size)?; }
                    else { let abs = base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?; let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, tracker.ric).ok_or(H3Error::QpackDecompressionFailed)?; tracker.record(abs); Self::account_size(&mut section_size, nl, total - nl, max_field_section_size)?; scratch.block_used = true; scratch.block.push_packed_pair_padded(padded, off, total, nl, Self::meta_to_prov_flags(meta)); }
                } else if (b & 0x50) == 0x50 {
                    let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? }; pos += n1;
                    bail_if!(idx >= QPACK_STATIC_TABLE.len() as u64, H3Error::QpackDecompressionFailed); let (off, nl_u8, _, sf) = STATIC.meta[idx as usize];
                    pos += Self::decode_named_literal_padded(&STATIC.blob, (off as usize, nl_u8 as usize), if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 }, &block[pos..], scratch, &mut section_size, max_field_section_size)?;
                } else if (b & 0x60) == 0x20 {
                    let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                    let (name_span, n1, nflags) = scratch.decode_str_general::<3, 0x08>(&block[pos..], rem_budget)?; pos += n1;
                    let (value_span, n2, vflags) = scratch.decode_str_general::<7, 0x80>(&block[pos..], rem_budget.saturating_sub(name_span.len as usize))?; pos += n2;
                    section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                    scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, if (nflags & HF_NAME) != 0 { PROV_VALID_NAME } else { 0 } | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 } | if (b & 0x10) != 0 { PROV_NEVER_INDEXED } else { 0 });
                } else { pos += self.decode_post_base_or_dyn_literal(&block[pos..], base, &mut tracker, scratch, &mut section_size, max_field_section_size)?; }
            }
            tracker.verify()
        }
        #[inline(always)] fn decode_named_literal_padded(src_padded: &[u8], (src_off, nl): (usize, usize), flags: u8, rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
            let base_cost = section_size.saturating_add(nl).saturating_add(QPACK_ENTRY_OVERHEAD); scratch.block_used = true; let name_span = scratch.block.append_bytes_padded(src_padded, src_off, nl);
            let (value_span, n, vflags) = scratch.decode_str_general::<7, 0x80>(rest, max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?)?; *section_size = base_cost + (value_span.len as usize);
            scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, flags | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 }); Ok(n)
        }
        #[inline(always)] fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> { *section_size = section_size.saturating_add(name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD)); bail_if!(*section_size > max_size, H3Error::FieldSectionTooLarge); Ok(()) }
    }
}
