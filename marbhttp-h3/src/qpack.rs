//! RFC 9204 QPACK header compression codec (static/dynamic tables, blocked-stream wakeup, instructions, and [`QpackScratch`]).
//!
//! ```
//! use marbhttp_h3::qpack::{QpackDecoder, QpackEncoder, QpackScratch};
//! let (mut enc, mut dec, mut sc, mut fs) = (QpackEncoder::with_seed(0, true, 0x42), QpackDecoder::with_seed(0, 0, 0x42), QpackScratch::new(), Vec::new());
//! enc.encode_field_section(&[(b":method", b"GET"), (b":path", b"/ok")], &mut fs, None);
//! assert_eq!(dec.decode_field_section(&fs, &mut sc, 8192).unwrap(), 0);
//! assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":path".as_slice(), b"/ok".as_slice())]);
//! ```

pub use crate::qpack_enc::QpackEncoder;
use crate::{error::H3Error, huffman::huffman_decode};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
pub use marbhttp_header_secure::binary_http::IndexingMode;
use marbhttp_header_secure::{
    _swar::hash_bytes_wy,
    binary_http::{
        copy_short_padded, decode_string_prefixed as shared_decode_string, encode_string_prefixed, eq_bytes_swar as eq_bytes_fast, fast_hash_pair, fast_hash_slice, is_forbidden_header_name, is_sensitive_header,
        is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, read_u64_ne, split_prefixed_string, unpack_prov16, DynamicArena, FastReqAcc, FastReqCache, FieldBlock,
        FieldBlockInlineParts, IntMap, IntrusiveLink, IntrusiveList, Lru4ArenaSlot, Lru4SectionArena, StringCodecError, ValidationProvenance, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS,
        FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE, SM_KIND_AUTHORITY, SM_KIND_CL, SM_KIND_MASK, SM_KIND_METHOD, SM_KIND_OTHER_PSEUDO,
        SM_KIND_PATH, SM_KIND_REG, SM_KIND_SCHEME, SM_PCHAR, SM_REG,
    },
    host_valid,
    huffman::{
        huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME as HF_NAME, HUFF_FLAG_CLEAN_PCHAR as HF_PCHAR, HUFF_FLAG_CLEAN_VALUE as HF_VAL, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE,
        HUFF_FLAG_LOWER_TCHAR,
    },
    parse_content_length,
    prefixed_int::{self, PrefixedIntError},
    ByteSink, Header as SpanHeader, Span,
};
#[doc = "RFC 9204 §3.2.1 per-entry size overhead (`32` bytes)."]
pub const QPACK_ENTRY_OVERHEAD: usize = DYNAMIC_ENTRY_OVERHEAD;
#[doc = "Default QPACK dynamic table capacity (`4096` bytes)."]
pub const DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;
const SAFE_STATIC_NAME_BIT: u32 = 1u32 << 28;
const SAFE_VAL_BIT: u32 = 1u32 << 29;
const SAFE_NON_FORBIDDEN_BIT: u32 = 1u32 << 30;
const SAFE_PCHAR_BIT: u32 = 1u32 << 31;
const DYN_CAPSULE_TRUE_BIT: u32 = 1u32 << 27;
const DYN_CAPSULE_NAME_BIT: u32 = 1u32 << 26;
const DYN_IS_HEAD_BIT: u32 = 1u32 << 25;
const DYN_PATH_OK_BIT: u32 = 1u32 << 24;
const DYN_HOST_VALID_BIT: u32 = 1u32 << 23;
const DYN_KIND_SHIFT: u32 = 20;
const DYN_KIND_MASK: u32 = 0x07u32 << DYN_KIND_SHIFT;
const REF_COUNT_MASK: u32 = (1u32 << 20) - 1;
const SAFE_META_MASK: u32 = !REF_COUNT_MASK;
const DYN_CACHE_WIRE_MAX: usize = 512;
const INLINE_PROV16_MAX_HDRS: usize = 16;
const INLINE_FAST_MAX_HDRS: usize = FIELD_BLOCK_INLINE_HDRS;
#[inline(always)]
pub(crate) fn is_capsule_protocol_true(val: &[u8]) -> bool {
    let trimmed = val.trim_ascii();
    trimmed == b"?1" || trimmed.starts_with(b"?1;")
}
#[inline(always)]
fn map_str_err(e: StringCodecError, incomplete: H3Error) -> H3Error {
    match e {
        StringCodecError::Incomplete => incomplete,
        StringCodecError::IntegerOverflow => H3Error::QpackIntegerOverflow,
        StringCodecError::TooLarge => H3Error::FieldSectionTooLarge,
        StringCodecError::InvalidHuffman => H3Error::InvalidHuffman,
        _ => H3Error::QpackDecompressionFailed,
    }
}

macro_rules! static_entries { ($($n:literal => $v:literal);* $(;)?) => { [$(($n.as_bytes(), $v.as_bytes()),)*] }; }

const STATIC_RAW: [(&[u8], &[u8]); 99] = static_entries! { ":authority" => ""; ":path" => "/"; "age" => "0"; "content-disposition" => ""; "content-length" => "0"; "cookie" => ""; "date" => ""; "etag" => ""; "if-modified-since" => ""; "if-none-match" => ""; "last-modified" => ""; "link" => ""; "location" => ""; "referer" => ""; "set-cookie" => ""; ":method" => "CONNECT"; ":method" => "DELETE"; ":method" => "GET"; ":method" => "HEAD"; ":method" => "OPTIONS"; ":method" => "POST"; ":method" => "PUT"; ":scheme" => "http"; ":scheme" => "https"; ":status" => "103"; ":status" => "200"; ":status" => "304"; ":status" => "404"; ":status" => "503"; "accept" => "*/*"; "accept" => "application/dns-message"; "accept-encoding" => "gzip, deflate, br"; "accept-ranges" => "bytes"; "access-control-allow-headers" => "cache-control"; "access-control-allow-headers" => "content-type"; "access-control-allow-origin" => "*"; "cache-control" => "max-age=0"; "cache-control" => "max-age=2592000"; "cache-control" => "max-age=604800"; "cache-control" => "no-cache"; "cache-control" => "no-store"; "cache-control" => "public, max-age=31536000"; "content-encoding" => "br"; "content-encoding" => "gzip"; "content-type" => "application/dns-message"; "content-type" => "application/javascript"; "content-type" => "application/json"; "content-type" => "application/x-www-form-urlencoded"; "content-type" => "image/gif"; "content-type" => "image/jpeg"; "content-type" => "image/png"; "content-type" => "text/css"; "content-type" => "text/html; charset=utf-8"; "content-type" => "text/plain"; "content-type" => "text/plain;charset=utf-8"; "range" => "bytes=0-"; "strict-transport-security" => "max-age=31536000"; "strict-transport-security" => "max-age=31536000; includesubdomains"; "strict-transport-security" => "max-age=31536000; includesubdomains; preload"; "vary" => "accept-encoding"; "vary" => "origin"; "x-content-type-options" => "nosniff"; "x-xss-protection" => "1; mode=block"; ":status" => "100"; ":status" => "204"; ":status" => "206"; ":status" => "302"; ":status" => "400"; ":status" => "403"; ":status" => "421"; ":status" => "425"; ":status" => "500"; "accept-language" => ""; "access-control-allow-credentials" => "FALSE"; "access-control-allow-credentials" => "TRUE"; "access-control-allow-headers" => "*"; "access-control-allow-methods" => "get"; "access-control-allow-methods" => "get, post, options"; "access-control-allow-methods" => "options"; "access-control-expose-headers" => "content-length"; "access-control-request-headers" => "content-type"; "access-control-request-method" => "get"; "access-control-request-method" => "post"; "alt-svc" => "clear"; "authorization" => ""; "content-security-policy" => "script-src 'none'; object-src 'none'; base-uri 'none'"; "early-data" => "1"; "expect-ct" => ""; "forwarded" => ""; "if-range" => ""; "origin" => ""; "purpose" => "prefetch"; "server" => ""; "timing-allow-origin" => "*"; "upgrade-insecure-requests" => "1"; "user-agent" => ""; "x-forwarded-for" => ""; "x-frame-options" => "deny"; "x-frame-options" => "sameorigin"; };
const STATIC_BLOB_LEN: usize = {
    let (mut t, mut i) = (0usize, 0usize);
    while i < STATIC_RAW.len() {
        t += STATIC_RAW[i].0.len() + STATIC_RAW[i].1.len();
        i += 1;
    }
    t
};
const fn build_static_blob() -> [u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD] {
    let (mut blob, mut off, mut i) = ([0u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD], 0usize, 0usize);
    while i < STATIC_RAW.len() {
        let (n, v) = STATIC_RAW[i];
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
        i += 1;
    }
    blob
}
#[repr(C, align(64))]
struct AlignedStaticBlob([u8; STATIC_BLOB_LEN + FIELD_BLOCK_INLINE_PAD]);
impl core::ops::Deref for AlignedStaticBlob {
    type Target = [u8];
    #[inline(always)]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
const STATIC_BLOB_CONST: &AlignedStaticBlob = &AlignedStaticBlob(build_static_blob());
static STATIC_BLOB: AlignedStaticBlob = AlignedStaticBlob(build_static_blob());
const QPACK_STATIC_LEN: usize = STATIC_RAW.len();
pub(crate) const STATIC_SENSITIVE_MASK: u128 = {
    let (mut m, mut i) = (0u128, 0usize);
    while i < STATIC_RAW.len() {
        if is_sensitive_header(STATIC_RAW[i].0) {
            m |= 1u128 << i;
        }
        i += 1;
    }
    m
};
#[doc = "Complete 99-entry RFC 9204 Appendix A static table (`0..=98`)."]
pub const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = {
    let (mut t, mut off, mut i) = ([(&[] as &[u8], &[] as &[u8]); 99], 0usize, 0usize);
    while i < 99 {
        let (n, v) = STATIC_RAW[i];
        let (nl, vl) = (n.len(), v.len());
        t[i] = (STATIC_BLOB_CONST.0.split_at(off).1.split_at(nl).0, STATIC_BLOB_CONST.0.split_at(off + nl).1.split_at(vl).0);
        off += nl + vl;
        i += 1;
    }
    t
};
const MAX_STATIC_FAST_ENTRY_SIZE: usize = {
    let (mut m, mut i) = (0usize, 0usize);
    while i < 63 {
        let s = STATIC_RAW[i].0.len() + STATIC_RAW[i].1.len() + QPACK_ENTRY_OVERHEAD;
        if s > m {
            m = s;
        }
        i += 1;
    }
    m
};
const MAX_STATIC_VAL_LEN: usize = {
    let (mut m, mut i) = (0usize, 0usize);
    while i < STATIC_RAW.len() {
        if STATIC_RAW[i].1.len() > m {
            m = STATIC_RAW[i].1.len();
        }
        i += 1;
    }
    m
};
pub(crate) const FAST_STATIC_MIN_BUDGET: usize = FIELD_BLOCK_INLINE_BUF + INLINE_FAST_MAX_HDRS * QPACK_ENTRY_OVERHEAD;
const FAST_REQ_EMPTY: FastReqCache = FastReqCache::empty_with_val_bound(MAX_STATIC_VAL_LEN as u16);
#[repr(C, align(64))]
struct StaticData {
    flags: [u8; 99],
    spans: [u32; 99],
    regular_mask_lo: u64,
    exact_ht: [u8; 256],
    name_ht: [u8; 256],
}
#[inline(always)]
const fn unpack_static_span(p: u32) -> (usize, usize, usize) {
    ((p & 0xffff) as usize, ((p >> 16) & 0xff) as usize, (p >> 24) as usize)
}
#[inline(always)]
const fn unpack_static_hdr(p: u32) -> SpanHeader {
    let (off, nl, vl) = (p & 0xffff, (p >> 16) & 0xff, p >> 24);
    SpanHeader { name: Span { off, len: nl }, value: Span { off: off + nl, len: vl } }
}
#[inline(always)]
fn static_pair(idx: usize) -> (&'static [u8], &'static [u8]) {
    let (off, nl, vl) = unpack_static_span(STATIC.spans[idx]);
    (&STATIC_BLOB.0[off..off + nl], &STATIC_BLOB.0[off + nl..off + nl + vl])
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
static STATIC: StaticData = {
    let (mut sflags, mut spans, mut regular_mask_lo, mut exact_ht, mut name_ht, mut off, mut i) = ([0u8; 99], [0u32; 99], 0u64, [0u8; 256], [0u8; 256], 0usize, 0usize);
    while i < STATIC_RAW.len() {
        let (n, v) = STATIC_RAW[i];
        assert!(
            !const_eq(n, b"connection")
                && !const_eq(n, b"upgrade")
                && !const_eq(n, b"keep-alive")
                && !const_eq(n, b"proxy-connection")
                && !const_eq(n, b"transfer-encoding")
                && !const_eq(n, b"te")
                && (v.is_empty() || (!matches!(v[0], b' ' | b'\t') && !matches!(v[v.len() - 1], b' ' | b'\t')))
        );
        let start = off;
        off += n.len() + v.len();
        assert!(start <= u16::MAX as usize && n.len() <= u8::MAX as usize && v.len() <= u8::MAX as usize);
        let is_reg = n[0] != b':';
        if is_reg && i < 64 {
            regular_mask_lo |= 1u64 << i;
        }
        sflags[i] = if is_reg {
            SM_REG | if const_eq(n, b"content-length") { SM_KIND_CL } else { SM_KIND_REG }
        } else if const_eq(n, b":authority") {
            SM_KIND_AUTHORITY
        } else if const_eq(n, b":path") {
            SM_KIND_PATH | SM_PCHAR
        } else if const_eq(n, b":scheme") {
            SM_KIND_SCHEME
        } else if const_eq(n, b":method") && !const_eq(v, b"CONNECT") {
            SM_KIND_METHOD
        } else {
            SM_KIND_OTHER_PSEUDO
        };
        spans[i] = (start as u32) | ((n.len() as u32) << 16) | ((v.len() as u32) << 24);
        let mut h_ex = (fast_hash_pair(n, v) >> 56) as usize;
        while exact_ht[h_ex] != 0 {
            h_ex = (h_ex + 1) & 255;
        }
        exact_ht[h_ex] = (i + 1) as u8;
        let mut h_nm = (fast_hash_slice(n) >> 56) as usize;
        while name_ht[h_nm] != 0 {
            if const_eq(STATIC_RAW[((name_ht[h_nm] & 0x7f) - 1) as usize].0, n) {
                name_ht[h_nm] |= 0x80;
                break;
            }
            h_nm = (h_nm + 1) & 255;
        }
        if name_ht[h_nm] == 0 {
            name_ht[h_nm] = (i + 1) as u8;
        }
        i += 1;
    }
    StaticData { flags: sflags, spans, regular_mask_lo, exact_ht, name_ht }
};
#[inline(always)]
pub(crate) fn static_exact_lookup_hashed(pair_hash: u64, name: &[u8], value: &[u8]) -> Option<usize> {
    let mut h_ex = (pair_hash >> 56) as usize;
    loop {
        let slot = STATIC.exact_ht[h_ex];
        if slot == 0 {
            return None;
        }
        let idx = (slot - 1) as usize;
        let (sn, sv) = static_pair(idx);
        if eq_bytes_fast(sn, name) && eq_bytes_fast(sv, value) {
            return Some(idx);
        }
        h_ex = (h_ex + 1) & 255;
    }
}
#[doc = "O(1) lookup of an RFC 9204 static table entry by 0-based index (`0..=98`)."]
#[inline(always)]
pub fn static_entry(idx: u64) -> Option<(&'static [u8], &'static [u8])> {
    (idx < QPACK_STATIC_LEN as u64).then(|| static_pair(idx as usize))
}
#[doc = "Searches the QPACK static table for `(name, value)`, returning `(index, exact_value_match)`."]
pub fn static_lookup(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    } else if name[0] == b':' {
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
    let mut h_nm = (fast_hash_slice(name) >> 56) as usize;
    let (first_idx, multi) = loop {
        let slot = STATIC.name_ht[h_nm];
        if slot == 0 {
            return None;
        }
        let idx = ((slot & 0x7f) - 1) as usize;
        let (sn, sv) = static_pair(idx);
        if sn == name {
            if sv == value {
                return Some((idx, true));
            }
            break (idx, (slot & 0x80) != 0);
        }
        h_nm = (h_nm + 1) & 255;
    };
    Some(if !multi { (first_idx, false) } else { static_exact_lookup_hashed(fast_hash_pair(name, value), name, value).map_or((first_idx, false), |idx| (idx, true)) })
}

#[derive(Clone, Debug)]
struct DecodeSuffixCache {
    wire_len: u16,
    dec_len: u16,
    hdr_len: u8,
    has_cap: bool,
    req_ok: bool,
    has_cl: bool,
    max_nl: u16,
    max_vl: u16,
    cl_rel_off: u16,
    cl_len: u16,
    prov: u64,
    min_idx: u64,
    headers: [SpanHeader; INLINE_FAST_MAX_HDRS],
    wire: Box<[u8]>,
    dec: Box<[u8]>,
}
impl DecodeSuffixCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        let z = Span { off: 0, len: 0 };
        Box::new(Self {
            wire_len: 0,
            dec_len: 0,
            hdr_len: 0,
            has_cap: false,
            req_ok: false,
            has_cl: false,
            max_nl: 0,
            max_vl: 0,
            cl_rel_off: 0,
            cl_len: 0,
            prov: 0,
            min_idx: u64::MAX,
            headers: [SpanHeader { name: z, value: z }; INLINE_FAST_MAX_HDRS],
            wire: alloc::vec![0u8; SEC_WIRE_MAX].into_boxed_slice(),
            dec: alloc::vec![0u8; SEC_DEC_MAX].into_boxed_slice(),
        })
    }
}
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct DecodePrefixCache {
    wire: [u8; SEC_WIRE_MAX],
    valid: bool,
    is_dyn: bool,
    has_cap: bool,
    req_fin_valid: bool,
    hdr_len: u8,
    pfx_len: u8,
    pfx_b0: u8,
    pfx_b1: u8,
    wire_len: u16,
    buf_len: u16,
    prev_len: u16,
    prov: u64,
    dyn_sig: u128,
    dyn_base: u64,
    dyn_ric: u64,
    min_idx: u64,
    acc: FastReqAcc,
    req: FastReqCache,
    req_fin: FastReqCache,
    sfx: Option<Box<DecodeSuffixCache>>,
}
impl DecodePrefixCache {
    #[inline(always)]
    fn matches_static_body(&self, body: &[u8]) -> bool {
        if !self.valid || self.is_dyn {
            return false;
        }
        let (pwl, swl) = (self.wire_len as usize, self.sfx_wire_len());
        body.len() >= pwl + swl
            && FastCacheMeta::eq_wire_eqlen(&body[..pwl], &self.wire[..pwl])
            && (swl == 0 || self.sfx.as_deref().is_some_and(|s| FastCacheMeta::eq_wire_eqlen(&body[body.len() - swl..], &s.wire[..swl])))
    }
    #[inline(always)]
    fn sfx_wire_len(&self) -> usize {
        self.sfx.as_deref().map_or(0, |s| s.wire_len as usize)
    }
    #[inline]
    fn save_tail(&mut self, wire: &[u8], (is_dyn, has_cap, hdr_len, buf_len, prov): (bool, bool, usize, usize, u64), (dyn_sig, dyn_base, dyn_ric, min_idx): (u128, u64, u64, u64), acc: FastReqAcc, req: FastReqCache) {
        if let Some(s) = self.sfx.as_deref_mut() {
            s.wire_len = 0;
            s.hdr_len = 0;
        }
        if hdr_len >= 2 && !wire.is_empty() && wire.len() <= SEC_WIRE_MAX {
            let mut rfin = req;
            let fin_ready = (acc.state & 0x4f) == 0x4f && ((acc.state & (1 << 4)) == 0 || (acc.state & (1 << 5)) != 0) && ((acc.state >> 8) as u8) != 0xff;
            let req_fin_valid = fin_ready && acc.finish(&mut rfin, &[], hdr_len);
            (self.valid, self.is_dyn, self.has_cap, self.req_fin_valid, self.hdr_len, self.wire_len, self.buf_len, self.prov, self.dyn_sig, self.dyn_base, self.dyn_ric, self.min_idx, self.acc, self.req, self.req_fin) =
                (true, is_dyn, has_cap, req_fin_valid, hdr_len as u8, wire.len() as u16, buf_len as u16, prov, dyn_sig, dyn_base, dyn_ric, min_idx, acc, req, rfin);
            self.wire[..wire.len()].copy_from_slice(wire);
        }
    }
    #[inline]
    fn set_wire_prefix(&mut self, full_wire: Option<&[u8]>, tail_len: usize) {
        if let Some(fw) = full_wire
            && fw.len() == tail_len + 2
        {
            (self.pfx_len, self.pfx_b0, self.pfx_b1) = (2, fw[0], fw[1]);
        } else {
            self.pfx_len = 0;
        }
    }
    #[inline]
    fn preparse_cl(pacc: &mut FastReqAcc, preq: &mut FastReqCache, buf: &[u8]) {
        if (pacc.state & (1 << 4)) != 0
            && let Some(v) = parse_content_length(pacc.cl_span.as_slice(buf))
        {
            pacc.state |= 1 << 5;
            preq.cl_val = v;
        }
    }
    #[cold]
    #[inline(never)]
    fn save_template(
        &mut self, (body, full_wire): (&[u8], Option<&[u8]>), parts: &FieldBlockInlineParts<'_>, (is_dyn, total_hdrs, total_buf, total_prov, req_valid, total_req): (bool, usize, usize, u64, bool, FastReqCache),
        (dyn_sig, dyn_base, dyn_ric): (u128, u64, u64), bounds: &[DecodeBound], hdr_dyn_idx: &[u64; INLINE_FAST_MAX_HDRS],
    ) {
        if !(2..=INLINE_FAST_MAX_HDRS).contains(&total_hdrs) || body.len() > SEC_WIRE_MAX || total_buf > SEC_DEC_MAX {
            self.prev_len = 0;
            return;
        }
        let plen = self.prev_len as usize;
        if plen > 0 && plen <= SEC_WIRE_MAX {
            let prev = &self.wire[..plen];
            let min_len = plen.min(body.len());
            let mut diff_lo = 0usize;
            while diff_lo < min_len && prev[diff_lo] == body[diff_lo] {
                diff_lo += 1;
            }
            let mut common_sfx = 0usize;
            while common_sfx < min_len - diff_lo && prev[plen - 1 - common_sfx] == body[body.len() - 1 - common_sfx] {
                common_sfx += 1;
            }
            let mut pfx_h = 0usize;
            while pfx_h + 1 < total_hdrs {
                let next_h = if bounds[pfx_h + 1].0 == u16::MAX && pfx_h + 2 < total_hdrs { pfx_h + 2 } else { pfx_h + 1 };
                if bounds[next_h].0 == u16::MAX || (bounds[next_h].0 as usize) > diff_lo {
                    break;
                }
                pfx_h = next_h;
            }
            let mut sfx_start = total_hdrs;
            while sfx_start > pfx_h + 1 && bounds[sfx_start - 1].0 != u16::MAX && body.len() - (bounds[sfx_start - 1].0 as usize) <= common_sfx {
                sfx_start -= 1;
            }
            let sfx_h = total_hdrs - sfx_start;
            if sfx_h > 0 && (pfx_h > 0 || sfx_h >= 2) {
                let (pwl, pbl, pprov, pcap, pmin, mut pacc, mut preq) = bounds[pfx_h];
                Self::preparse_cl(&mut pacc, &mut preq, parts.buf);
                let (s_woff, s_boff, _, s_prev_cap, _, s_prev_acc, _) = bounds[sfx_start];
                let (swl, sdl) = (body.len() - (s_woff as usize), total_buf - (s_boff as usize));
                if (pwl as usize) <= SEC_WIRE_MAX && swl <= SEC_WIRE_MAX && sdl <= SEC_DEC_MAX {
                    let sfx = self.sfx.get_or_insert_with(DecodeSuffixCache::alloc_boxed);
                    let mut s_max_nl = 0u16;
                    let mut s_max_vl = 0u16;
                    let s_boff_u32 = s_boff as u32;
                    for j in 0..sfx_h {
                        let h = parts.headers[sfx_start + j];
                        s_max_nl = s_max_nl.max(h.name.len as u16);
                        s_max_vl = s_max_vl.max(h.value.len as u16);
                        sfx.headers[j] = SpanHeader { name: Span { off: h.name.off - s_boff_u32, len: h.name.len }, value: Span { off: h.value.off - s_boff_u32, len: h.value.len } };
                    }
                    let prov_hdrs = INLINE_PROV16_MAX_HDRS.saturating_sub(sfx_start).min(sfx_h);
                    let s_prov_clean = if prov_hdrs == 0 {
                        0
                    } else {
                        let lane_mask = (1u64 << prov_hdrs) - 1;
                        (total_prov >> sfx_start) & (lane_mask * 0x0001_0001_0001_0001u64)
                    };
                    let s_req_ok = req_valid && (total_req.regular_start as usize) <= sfx_start;
                    let s_has_cl = s_req_ok && total_req.has_cl && (s_prev_acc.state & (1 << 4)) == 0;
                    let (cl_rel_off, cl_len) = if s_has_cl {
                        let cl_sp = bounds[total_hdrs].5.cl_span;
                        if cl_sp.off >= s_boff_u32 {
                            ((cl_sp.off - s_boff_u32) as u16, cl_sp.len as u16)
                        } else {
                            (0, 0)
                        }
                    } else {
                        (0, 0)
                    };
                    let mut s_min = u64::MAX;
                    if is_dyn {
                        for &didx in &hdr_dyn_idx[sfx_start..total_hdrs] {
                            s_min = s_min.min(didx);
                        }
                    }
                    let s_has_cap = bounds[total_hdrs].3 && !s_prev_cap;
                    (sfx.wire_len, sfx.dec_len, sfx.hdr_len, sfx.has_cap, sfx.req_ok, sfx.has_cl, sfx.max_nl, sfx.max_vl, sfx.cl_rel_off, sfx.cl_len, sfx.prov, sfx.min_idx) =
                        (swl as u16, sdl as u16, sfx_h as u8, s_has_cap, s_req_ok, s_has_cl && cl_len > 0, s_max_nl, s_max_vl, cl_rel_off, cl_len, s_prov_clean, s_min);
                    sfx.wire[..swl].copy_from_slice(&body[s_woff as usize..]);
                    sfx.dec[..sdl].copy_from_slice(&parts.buf[s_boff as usize..total_buf]);
                    (self.valid, self.is_dyn, self.has_cap, self.hdr_len, self.wire_len, self.buf_len, self.prov, self.dyn_sig, self.dyn_base, self.dyn_ric, self.min_idx, self.acc, self.req) =
                        (true, is_dyn, pcap, pfx_h as u8, pwl, pbl, pprov, dyn_sig, dyn_base, dyn_ric, pmin, pacc, preq);
                    self.set_wire_prefix(full_wire, body.len());
                    self.wire[..pwl as usize].copy_from_slice(&body[..pwl as usize]);
                    self.prev_len = 0;
                    return;
                }
            }
        }
        let (pwl, pbl, pprov, pcap, pmin, mut pacc, mut preq) = bounds[total_hdrs - 1];
        if pwl != u16::MAX && (pwl as usize) <= body.len() {
            Self::preparse_cl(&mut pacc, &mut preq, parts.buf);
            self.save_tail(&body[..pwl as usize], (is_dyn, pcap, total_hdrs - 1, pbl as usize, pprov), (dyn_sig, dyn_base, dyn_ric, pmin), pacc, preq);
            self.set_wire_prefix(full_wire, body.len());
            self.prev_len = body.len() as u16;
            if pwl as usize != body.len() {
                self.wire[pwl as usize..body.len()].copy_from_slice(&body[pwl as usize..]);
            }
        } else {
            self.prev_len = body.len() as u16;
            self.wire[..body.len()].copy_from_slice(body);
        }
    }
}
type StaticLitFastResult = (Option<(usize, FastReqAcc)>, bool, bool, u64, u64);
type DecodeBound = (u16, u16, u64, bool, u64, FastReqAcc, FastReqCache);
const LAST_WIRE_INLINE: usize = 512;
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct AlignedWire([u8; LAST_WIRE_INLINE]);
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct FastCacheMeta {
    req: FastReqCache,
    last_section_size: usize,
    last_wire_len: u16,
    last_wire_inline: AlignedWire,
    last_dyn_sig: u128,
    last_dyn_ric: u64,
    last_wire_overflow: Option<Box<[u8]>>,
    pfx: Box<DecodePrefixCache>,
    bounds: Option<Box<[DecodeBound]>>,
}
const INVALID_WIRE_LEN: u16 = u16::MAX;
impl FastCacheMeta {
    #[cold]
    #[inline(never)]
    fn alloc_pfx() -> Box<DecodePrefixCache> {
        Box::new(DecodePrefixCache {
            valid: false,
            is_dyn: false,
            has_cap: false,
            req_fin_valid: false,
            hdr_len: 0,
            pfx_len: 0,
            pfx_b0: 0,
            pfx_b1: 0,
            wire_len: 0,
            buf_len: 0,
            prev_len: 0,
            prov: 0,
            dyn_sig: 0,
            dyn_base: 0,
            dyn_ric: 0,
            min_idx: u64::MAX,
            acc: FastReqAcc::new(),
            req: FAST_REQ_EMPTY,
            req_fin: FAST_REQ_EMPTY,
            wire: [0u8; SEC_WIRE_MAX],
            sfx: None,
        })
    }
    #[cold]
    #[inline(never)]
    fn alloc_bounds() -> Box<[DecodeBound]> {
        alloc::vec![(u16::MAX, 0u16, 0u64, false, u64::MAX, FastReqAcc::new(), FAST_REQ_EMPTY); INLINE_FAST_MAX_HDRS + 1].into_boxed_slice()
    }
    #[inline(always)]
    fn reset_bounds(bounds: &mut Option<Box<[DecodeBound]>>, acc: FastReqAcc, init_req: FastReqCache) -> &mut [DecodeBound] {
        let b = bounds.get_or_insert_with(Self::alloc_bounds);
        b[0] = (0, 0, 0, false, u64::MAX, acc, init_req);
        for slot in &mut b[1..] {
            slot.0 = u16::MAX;
        }
        b
    }
    #[inline(always)]
    fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        core::array::from_fn(|i| a[i] ^ b[i])
    }
    #[inline(always)]
    fn or32(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
        core::array::from_fn(|i| a[i] | b[i])
    }
    #[inline(always)]
    fn xor32_into(acc: &mut [u8; 32], a: &[u8; 32], b: &[u8; 32]) {
        for i in 0..32 {
            acc[i] |= a[i] ^ b[i];
        }
    }
    #[inline(always)]
    fn eq_wire_65_128(a: &[u8], b: &[u8]) -> bool {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<64>(), b.first_chunk::<64>(), a.last_chunk::<64>(), b.last_chunk::<64>()) else {
            return false;
        };
        let ((fa32, _), (fb32, _)) = (fa.as_chunks::<32>(), fb.as_chunks::<32>());
        let ((la32, _), (lb32, _)) = (la.as_chunks::<32>(), lb.as_chunks::<32>());
        let acc0 = Self::or32(Self::xor32(&fa32[0], &fb32[0]), Self::xor32(&la32[0], &lb32[0]));
        let acc1 = Self::or32(Self::xor32(&fa32[1], &fb32[1]), Self::xor32(&la32[1], &lb32[1]));
        Self::or32(acc0, acc1) == [0u8; 32]
    }
    #[inline(always)]
    fn eq_wire_129_192(a: &[u8], b: &[u8]) -> bool {
        let (Some(fa), Some(fb), Some(ma), Some(mb), Some(la), Some(lb)) =
            (a.first_chunk::<64>(), b.first_chunk::<64>(), a[64..].first_chunk::<64>(), b[64..].first_chunk::<64>(), a.last_chunk::<64>(), b.last_chunk::<64>())
        else {
            return false;
        };
        let ((fa32, _), (fb32, _)) = (fa.as_chunks::<32>(), fb.as_chunks::<32>());
        let ((ma32, _), (mb32, _)) = (ma.as_chunks::<32>(), mb.as_chunks::<32>());
        let ((la32, _), (lb32, _)) = (la.as_chunks::<32>(), lb.as_chunks::<32>());
        let acc0 = Self::or32(Self::or32(Self::xor32(&fa32[0], &fb32[0]), Self::xor32(&ma32[0], &mb32[0])), Self::xor32(&la32[0], &lb32[0]));
        let acc1 = Self::or32(Self::or32(Self::xor32(&fa32[1], &fb32[1]), Self::xor32(&ma32[1], &mb32[1])), Self::xor32(&la32[1], &lb32[1]));
        Self::or32(acc0, acc1) == [0u8; 32]
    }
    #[inline(never)]
    fn eq_wire_gt32(a: &[u8], b: &[u8]) -> bool {
        let n = a.len();
        if n != b.len() {
            return false;
        }
        if n <= 128 {
            if n <= 64 {
                let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<32>(), b.first_chunk::<32>(), a.last_chunk::<32>(), b.last_chunk::<32>()) else {
                    return false;
                };
                return Self::or32(Self::xor32(fa, fb), Self::xor32(la, lb)) == [0u8; 32];
            }
            return Self::eq_wire_65_128(a, b);
        }
        if n <= 192 {
            return Self::eq_wire_129_192(a, b);
        }
        let (Some(la), Some(lb)) = (a.last_chunk::<64>(), b.last_chunk::<64>()) else {
            return false;
        };
        let ((la32, _), (lb32, _)) = (la.as_chunks::<32>(), lb.as_chunks::<32>());
        let mut acc0 = Self::xor32(&la32[0], &lb32[0]);
        let mut acc1 = Self::xor32(&la32[1], &lb32[1]);
        for (x, y) in a.as_chunks::<64>().0.iter().zip(b.as_chunks::<64>().0) {
            let ((x32, _), (y32, _)) = (x.as_chunks::<32>(), y.as_chunks::<32>());
            Self::xor32_into(&mut acc0, &x32[0], &y32[0]);
            Self::xor32_into(&mut acc1, &x32[1], &y32[1]);
        }
        Self::or32(acc0, acc1) == [0u8; 32]
    }
    #[inline(always)]
    fn last_wire_eq_conn(&self, block: &[u8]) -> bool {
        let len = block.len();
        if len > 64 && len <= 128 {
            return Self::eq_wire_65_128(&self.last_wire_inline.0[..len], block);
        }
        self.last_wire_eq(block)
    }
    #[inline(always)]
    fn eq_wire_eqlen(a: &[u8], b: &[u8]) -> bool {
        if a.len() == b.len() {
            if a.len() > 32 {
                return Self::eq_wire_gt32(a, b);
            }
            return eq_bytes_fast(a, b);
        }
        false
    }
    #[cold]
    #[inline(never)]
    fn last_wire_eq_overflow(&self, block: &[u8]) -> bool {
        let len = block.len();
        self.last_wire_overflow.as_deref().is_some_and(|w| w.len() >= len && Self::eq_wire_eqlen(&w[..len], block))
    }
    #[inline(always)]
    fn last_wire_eq(&self, block: &[u8]) -> bool {
        let len = block.len();
        if len <= LAST_WIRE_INLINE {
            Self::eq_wire_eqlen(&self.last_wire_inline.0[..len], block)
        } else {
            self.last_wire_eq_overflow(block)
        }
    }
    #[inline(always)]
    fn last_wire_dst_mut(&mut self, len: usize) -> &mut [u8] {
        if len <= LAST_WIRE_INLINE {
            &mut self.last_wire_inline.0[..len]
        } else {
            &mut self.last_wire_overflow.get_or_insert_with(|| alloc::vec![0u8; DEC_SEC_WIRE_MAX + 2].into_boxed_slice())[..len]
        }
    }
    #[inline(always)]
    fn set_last_static_wire(&mut self, body: &[u8], section_size: usize) {
        let dst = self.last_wire_dst_mut(2 + body.len());
        (dst[0], dst[1]) = (0, 0);
        dst[2..].copy_from_slice(body);
        (self.last_wire_len, self.last_section_size) = (body.len() as u16, section_size);
    }
    #[inline(always)]
    fn set_last_dyn_wire(&mut self, fw: &[u8], section_size: usize, sig: u128, ric: u64) {
        self.last_wire_dst_mut(fw.len()).copy_from_slice(fw);
        (self.last_wire_len, self.last_section_size, self.last_dyn_sig, self.last_dyn_ric) = (fw.len() as u16, section_size, sig, ric);
    }
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self {
            req: FAST_REQ_EMPTY,
            last_wire_len: INVALID_WIRE_LEN,
            last_dyn_sig: 0,
            last_dyn_ric: 0,
            last_section_size: 0,
            last_wire_inline: AlignedWire([0u8; LAST_WIRE_INLINE]),
            last_wire_overflow: None,
            pfx: Self::alloc_pfx(),
            bounds: None,
        })
    }
}
#[doc = "Reusable inline-first scratch buffer for QPACK-decoded field sections with fused validation provenance."]
#[repr(C)]
#[derive(Clone, Debug)]
pub struct QpackScratch {
    fast: Option<Box<FastCacheMeta>>,
    static_block8: u64,
    static_wire: [u8; 8],
    fast_static_wire_len: u16,
    fast_dyn_wire_len: u16,
    fast_hdr_len: u8,
    static_len: u8,
    static_mask: u8,
    block_used: bool,
    fast_req_valid: bool,
    has_capsule_protocol: bool,
    conn_req_ok: bool,
    static_hdrs: [SpanHeader; 8],
    block: Option<Box<FieldBlock>>,
    block_prov: ValidationProvenance,
    inline_ni_mask: u64,
}
impl Default for QpackScratch {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl QpackScratch {
    const EMPTY_PROV: ValidationProvenance = ValidationProvenance { valid_name: 0, valid_value: 0, non_forbidden: 0, valid_pchar: 0 };
    #[doc = "Creates an empty [`QpackScratch`] backed purely by inline storage."]
    #[inline]
    pub const fn new() -> Self {
        let z = Span { off: 0, len: 0 };
        Self {
            block: None,
            fast: None,
            static_hdrs: [SpanHeader { name: z, value: z }; 8],
            static_wire: [0; 8],
            static_block8: 0,
            fast_static_wire_len: 0,
            fast_dyn_wire_len: 0,
            static_len: 0,
            static_mask: 0,
            fast_hdr_len: 0,
            block_used: false,
            fast_req_valid: false,
            has_capsule_protocol: false,
            conn_req_ok: false,
            block_prov: Self::EMPTY_PROV,
            inline_ni_mask: 0,
        }
    }
    #[cold]
    #[inline(never)]
    fn new_block_box() -> Box<FieldBlock> {
        Box::new(FieldBlock::new())
    }
    #[inline(always)]
    fn block_mut(&mut self) -> &mut FieldBlock {
        self.block_used = true;
        self.block.get_or_insert_with(Self::new_block_box)
    }
    #[inline(always)]
    fn sync_block_prov(&mut self) {
        if let Some(b) = self.block.as_deref() {
            self.block_prov = b.validation_provenance();
        }
    }
    #[cold]
    #[inline(never)]
    fn clear_block_cold(&mut self) {
        if let Some(b) = self.block.as_deref_mut() {
            b.clear();
        }
        (self.block_prov, self.block_used) = (Self::EMPTY_PROV, false);
    }
    #[inline(always)]
    fn invalidate_pfx(&mut self) {
        if let Some(f) = self.fast.as_deref_mut() {
            f.pfx.valid = false;
        }
    }
    #[inline(always)]
    fn set_fast_meta(&mut self, swl: u16, dwl: u16, hdr_len: u8, req_valid: bool, has_cap: bool) {
        (self.fast_static_wire_len, self.fast_dyn_wire_len, self.fast_hdr_len, self.fast_req_valid, self.has_capsule_protocol, self.conn_req_ok) = (swl, dwl, hdr_len, req_valid, has_cap, false);
    }
    #[inline(always)]
    fn reset_fast_meta(&mut self, has_cap: bool) {
        self.set_fast_meta(0, 0, 0, false, has_cap);
        self.inline_ni_mask = 0;
    }
    #[doc = "Clears stored bytes, headers, and provenance masks while retaining heap capacity."]
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.static_len, self.static_mask, self.static_block8) = (0, 0, 0);
        self.reset_fast_meta(false);
        self.invalidate_pfx();
        if self.block_used {
            self.clear_block_cold();
        }
    }
    #[cold]
    #[inline(never)]
    fn abort_decode(&mut self) {
        self.clear();
        if let Some(f) = self.fast.as_deref_mut() {
            f.last_wire_len = INVALID_WIRE_LEN;
        }
    }
    #[cold]
    #[inline(never)]
    fn new_fast_box() -> Box<FastCacheMeta> {
        FastCacheMeta::alloc_boxed()
    }
    #[inline(always)]
    fn fast_and_block_inline_opt(&mut self, clear: bool) -> Option<(&mut FastCacheMeta, FieldBlockInlineParts<'_>)> {
        self.static_len = 0;
        self.block_used = true;
        self.has_capsule_protocol = false;
        let fast = self.fast.get_or_insert_with(Self::new_fast_box);
        let block = self.block.get_or_insert_with(Self::new_block_box);
        if clear {
            block.clear();
        }
        Some((fast, block.inline_parts_mut()?))
    }
    #[inline(always)]
    fn fast_and_block_inline(&mut self) -> Option<(&mut FastCacheMeta, FieldBlockInlineParts<'_>)> {
        self.fast_and_block_inline_opt(true)
    }
    #[inline(always)]
    fn fast_and_block_inline_reuse(&mut self) -> Option<(&mut FastCacheMeta, FieldBlockInlineParts<'_>)> {
        self.fast_and_block_inline_opt(false)
    }
    #[inline(always)]
    fn fast_mut(&mut self) -> &mut FastCacheMeta {
        self.fast.get_or_insert_with(Self::new_fast_box)
    }
    #[inline(always)]
    pub(crate) const fn has_capsule_protocol(&self) -> bool {
        self.has_capsule_protocol
    }
    #[inline(always)]
    fn push_hdr_flags(&mut self, hdr: SpanHeader, flags: u8) {
        self.block_mut().push_span_header_provenance(
            hdr,
            (flags & PROV_VALID_NAME) != 0,
            (flags & PROV_VALID_VALUE) != 0,
            (flags & PROV_NON_FORBIDDEN) != 0,
            (flags & PROV_VALID_PCHAR) != 0,
            (flags & PROV_NEVER_INDEXED) != 0,
        );
        self.sync_block_prov();
    }
    #[inline(always)]
    fn push_packed_pair(&mut self, src: &[u8], off: usize, total: usize, nl: usize, flags: u8) {
        self.block_mut().push_packed_pair_padded(src, off, total, nl, flags);
        self.sync_block_prov();
    }
    #[inline(always)]
    fn decode_str_general<const PREFIX_BITS: u8, const H_BIT: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), H3Error> {
        self.block_mut().decode_string_with_flags::<PREFIX_BITS, H_BIT>(buf, max_add).map_err(|e| map_str_err(e, H3Error::QpackDecompressionFailed))
    }
    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        let len = self.static_len as usize;
        if len == 0 {
            return;
        }
        let (mask, saved) = (self.static_mask as u64, self.static_hdrs);
        self.clear();
        let b = self.block_mut();
        for (i, &h) in saved[..len].iter().enumerate() {
            b.push_packed_pair_padded(
                &STATIC_BLOB,
                h.name.off as usize,
                (h.name.len + h.value.len) as usize,
                h.name.len as usize,
                if ((mask >> i) & 1) != 0 { PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN } else { PROV_VALID_VALUE },
            );
        }
        self.sync_block_prov();
    }
    #[doc = "Returns the contiguous backing byte buffer."]
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        if self.static_len != 0 {
            &STATIC_BLOB[..STATIC_BLOB_LEN]
        } else {
            self.block.as_deref().map_or(&[], FieldBlock::buffer)
        }
    }
    #[doc = "Returns the decoded [`SpanHeader`] span slice."]
    #[inline(always)]
    pub fn headers(&self) -> &[SpanHeader] {
        if self.static_len != 0 {
            &self.static_hdrs[..self.static_len as usize]
        } else {
            self.block.as_deref().map_or(&[], FieldBlock::headers)
        }
    }
    #[doc = "Returns the number of decoded headers."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        if self.static_len != 0 {
            self.static_len as usize
        } else {
            self.block.as_deref().map_or(0, FieldBlock::len)
        }
    }
    #[doc = "Returns `true` if no headers are stored."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[doc = "Returns validation provenance bitmasks `(valid_name_mask, valid_val_mask)`."]
    #[inline(always)]
    pub const fn static_masks(&self) -> (u64, u64) {
        if self.static_len != 0 {
            let m = self.static_mask as u64;
            (m, m)
        } else {
            (self.block_prov.valid_name, self.block_prov.valid_value)
        }
    }
    #[doc = "Returns full per-header validation provenance bitmasks for zero-rescan validation."]
    #[inline(always)]
    pub const fn validation_provenance(&self) -> ValidationProvenance {
        if self.static_len != 0 {
            let m = self.static_mask as u64;
            ValidationProvenance { valid_name: m, valid_value: m, non_forbidden: m, valid_pchar: 0 }
        } else {
            self.block_prov
        }
    }
    #[inline(always)]
    pub(crate) fn try_fast_request(&self, cfg: &marbhttp_header_secure::SecureConfig) -> Option<(marbhttp_header_secure::binary_http::BinaryRequestHead, bool)> {
        let fast = if self.fast_req_valid { self.fast.as_deref()? } else { return None };
        let r = fast.req;
        let hdr_len = self.fast_hdr_len as usize;
        if hdr_len > cfg.max_headers || (r.max_name_len as usize) > cfg.max_name || (r.max_val_bound as usize) > cfg.max_value || (r.path.len as usize) > cfg.max_target || r.cl_val > cfg.max_content_length {
            return None;
        }
        Some((
            marbhttp_header_secure::binary_http::BinaryRequestHead {
                method: r.method,
                scheme: Some(r.scheme),
                authority: Some(r.authority),
                path: Some(r.path),
                protocol: None,
                host: None,
                priority: None,
                content_length: r.has_cl.then_some(r.cl_val),
                regular_start: r.regular_start as usize,
                header_count: hdr_len,
            },
            r.is_head,
        ))
    }
    #[inline(always)]
    pub(crate) fn try_cached_conn_request_cl<const INLINE_EQ: bool>(&self, block: &[u8]) -> Option<Option<u64>> {
        let swl = self.fast_static_wire_len as usize;
        if self.conn_req_ok
            && swl != 0
            && swl == block.len()
            && let Some(fast) = self.fast.as_deref()
            && if INLINE_EQ { fast.last_wire_eq_conn(block) } else { fast.last_wire_eq(block) }
        {
            return Some(fast.req.has_cl.then_some(fast.req.cl_val));
        }
        None
    }
    #[inline(always)]
    pub(crate) fn cached_conn_request_head(&self, cl: Option<u64>) -> marbhttp_header_secure::binary_http::BinaryRequestHead {
        let r = self.fast.as_deref().map_or(FAST_REQ_EMPTY, |f| f.req);
        marbhttp_header_secure::binary_http::BinaryRequestHead {
            method: r.method,
            scheme: Some(r.scheme),
            authority: Some(r.authority),
            path: Some(r.path),
            protocol: None,
            host: None,
            priority: None,
            content_length: cl,
            regular_start: r.regular_start as usize,
            header_count: self.fast_hdr_len as usize,
        }
    }
    #[inline(always)]
    pub(crate) fn mark_conn_request_ok(&mut self) {
        if self.fast_static_wire_len != 0 && self.fast.is_some() {
            self.conn_req_ok = true;
        }
    }
    #[doc = "Returns `true` if the decoded header at `index` had the never-indexed flag set."]
    #[inline]
    pub fn is_never_indexed(&self, index: usize) -> bool {
        if self.static_len != 0 {
            return false;
        }
        if index < 64 && (self.inline_ni_mask & (1u64 << index)) != 0 {
            return true;
        }
        self.block.as_deref().is_some_and(|b| b.is_never_indexed(index))
    }
    #[inline]
    fn collect_never_indexed_mask(&self) -> u64 {
        let mut m = self.inline_ni_mask;
        let n = self.len().min(64);
        if let Some(b) = self.block.as_deref() {
            for i in 0..n {
                if b.is_never_indexed(i) {
                    m |= 1u64 << i;
                }
            }
        }
        m
    }
    #[doc = "Returns `(name, value)` byte slices for header `index`."]
    #[inline]
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let (h, buf) = (self.headers().get(index)?, self.buffer());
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
    pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }
    #[doc = "Appends a `(name, value)` header pair directly into the scratch buffer."]
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.push_with_flags(name, value, false, false, false);
    }
    #[doc = "Appends a `(name, value)` pair with explicit static and never-indexed provenance flags."]
    #[inline]
    pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
        if self.static_len != 0 {
            self.materialize_static();
        }
        (self.fast_static_wire_len, self.fast_dyn_wire_len, self.fast_hdr_len, self.fast_req_valid, self.conn_req_ok) = (0, 0, 0, false, false);
        self.invalidate_pfx();
        if name.len() == 16 && name == b"capsule-protocol" && is_capsule_protocol_true(value) {
            self.has_capsule_protocol = true;
        }
        self.block_mut().push_with_flags(name, value, static_name, static_val, never_indexed);
        self.sync_block_prov();
    }
    #[doc = "Populates a [`marbhttp_header_secure::HeaderMap`] with all non-pseudo regular headers in this scratch buffer, preserving QPACK Never-Indexed (`N = 1`) flags as sensitive entries."]
    #[inline]
    pub fn populate_header_map(&self, map: &mut marbhttp_header_secure::HeaderMap) -> Result<(), H3Error> {
        let prov = self.validation_provenance();
        map._populate_from_decoded_spans(self.buffer(), self.headers(), prov.valid_name & prov.valid_value, |idx| self.is_never_indexed(idx))?;
        Ok(())
    }
    #[doc = "Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`]."]
    pub fn to_header_map(&self) -> Result<marbhttp_header_secure::HeaderMap, H3Error> {
        self.to_header_map_with_seed(crate::default_hash_seed())
    }
    #[doc = "Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`] seeded with `seed`."]
    pub fn to_header_map_with_seed(&self, seed: u64) -> Result<marbhttp_header_secure::HeaderMap, H3Error> {
        let mut map = marbhttp_header_secure::HeaderMap::with_seed(seed);
        self.populate_header_map(&mut map)?;
        Ok(map)
    }
}
#[doc = "Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer (`prefix_bits` in `1..=8`)."]
#[inline(always)]
pub fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        PrefixedIntError::Incomplete => H3Error::Incomplete,
        PrefixedIntError::Overflow => H3Error::QpackIntegerOverflow,
        _ => H3Error::QpackDecompressionFailed,
    })
}
#[doc = "Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`."]
#[inline(always)]
pub fn encode_prefixed_int_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), H3Error> {
    prefixed_int::encode_into(value, prefix_bits, first_byte_prefix, out).map_err(H3Error::from)
}
#[doc = "Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefix integer with `first_byte_prefix`."]
#[inline(always)]
pub fn encode_prefixed_int(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) {
    prefixed_int::encode(value, prefix_bits, first_byte_prefix, out);
}
#[inline]
fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, H3Error> {
    shared_decode_string(buf, prefix_bits, h_bit_mask, out, max_out_len).map_err(|e| map_str_err(e, H3Error::Incomplete))
}
const DYN_INDEX_MIN_SETS: usize = 8;
const DYN_INDEX_INIT_MAX_SETS: usize = 128;
const DYN_INDEX_ABS_MAX_SETS: usize = 1 << 20;
const DYN_SIG_SEED: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
#[derive(Clone, Debug)]
struct DynIndexPair {
    buckets: Box<[[u64; 4]]>,
    sets: usize,
    mask: usize,
}
impl DynIndexPair {
    #[cold]
    #[inline(never)]
    fn alloc_sets(sets: usize) -> Box<Self> {
        let sets = sets.next_power_of_two().clamp(DYN_INDEX_MIN_SETS, DYN_INDEX_ABS_MAX_SETS);
        Box::new(Self { buckets: alloc::vec![[0u64; 4]; sets * 2].into_boxed_slice(), sets, mask: sets - 1 })
    }
    #[cold]
    #[inline(never)]
    fn alloc_boxed(max_capacity: usize) -> Box<Self> {
        let est = (max_capacity / QPACK_ENTRY_OVERHEAD).max(DYN_INDEX_MIN_SETS);
        let sets = est.next_power_of_two().clamp(DYN_INDEX_MIN_SETS, DYN_INDEX_INIT_MAX_SETS);
        Self::alloc_sets(sets)
    }
    #[inline(always)]
    fn clear(&mut self) {
        self.buckets.fill([0u64; 4]);
    }
    #[inline(always)]
    fn insert_slot(slot: &mut [u64; 4], tag: u64) {
        if slot[0] != tag {
            *slot = [tag, slot[0], slot[1], slot[2]];
        }
    }
    #[inline(always)]
    fn insert_exact(&mut self, hash: usize, tag: u64) {
        Self::insert_slot(&mut self.buckets[hash & self.mask], tag);
    }
    #[inline(always)]
    fn insert_name(&mut self, hash: usize, tag: u64) {
        Self::insert_slot(&mut self.buckets[self.sets + (hash & self.mask)], tag);
    }
    #[inline(always)]
    fn get_exact(&self, hash: usize) -> [u64; 4] {
        self.buckets[hash & self.mask]
    }
    #[inline(always)]
    fn get_name(&self, hash: usize) -> [u64; 4] {
        self.buckets[self.sets + (hash & self.mask)]
    }
}
#[inline(always)]
pub(crate) fn seeded_hash_pair_and_name(seed: u64, name: &[u8], value: &[u8]) -> (u64, u64) {
    let hn = hash_bytes_wy::<false>(name, seed);
    let hp = hash_bytes_wy::<false>(value, hn.rotate_left(17) ^ seed.wrapping_mul(0x94d0_49bb_1331_11eb));
    (hp, hn)
}
#[inline(always)]
pub(crate) fn seeded_hash_pair(seed: u64, name: &[u8], value: &[u8]) -> u64 {
    seeded_hash_pair_and_name(seed, name, value).0
}
#[doc = "Flat-arena RFC 9204 §3.2 QPACK FIFO dynamic table backed by [`DynamicArena`] and O(1) 4-way set-associative index tables."]
#[derive(Clone, Debug)]
pub struct QpackDynamicTable {
    arena: DynamicArena<u32>,
    indices: Option<Box<DynIndexPair>>,
    max_capacity: usize,
    total_refs: u64,
    hash_seed: u64,
    sig: u128,
}

impl QpackDynamicTable {
    #[doc = "Returns the current byte size of entries in the dynamic table."]
    #[inline]
    pub const fn size(&self) -> usize {
        self.arena.size()
    }
    #[doc = "Returns the active table capacity in bytes."]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.arena.capacity()
    }
    #[doc = "Returns the configured maximum table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`)."]
    #[inline]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }
    #[doc = "Returns the total number of entries ever inserted (`Insert Count`)."]
    #[inline]
    pub const fn insert_count(&self) -> u64 {
        self.arena.insert_count()
    }
    #[doc = "Returns the total number of evicted entries (`Dropped Count`)."]
    #[inline]
    pub const fn dropped_count(&self) -> u64 {
        self.arena.dropped_count()
    }
    #[doc = "Returns the number of currently resident entries."]
    #[inline]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }
    #[doc = "Returns `true` if the dynamic table has no entries."]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }
    #[doc = "Retrieves an entry by absolute index (`dropped_count <= abs_idx < insert_count`)."]
    #[inline]
    pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> {
        self.arena.get_absolute(abs_idx)
    }
    #[doc = "Retrieves an entry by encoder-stream relative index (`abs = insert_count - rel - 1`)."]
    #[inline]
    pub fn get_encoder_relative(&self, rel_idx: u64) -> Option<(&[u8], &[u8])> {
        self.get_absolute(self.insert_count().checked_sub(rel_idx.checked_add(1)?)?)
    }
    #[doc = "Retrieves an entry by field-section relative index (`abs = base - rel - 1`)."]
    #[inline]
    pub fn get_relative(&self, base: u64, rel_idx: u64) -> Option<(&[u8], &[u8])> {
        self.get_absolute(base.checked_sub(rel_idx.checked_add(1)?)?)
    }
    #[doc = "Retrieves an entry by field-section post-base index (`abs = base + post_idx`, `< ric`)."]
    #[inline]
    pub fn get_post_base(&self, base: u64, post_idx: u64, required_insert_count: u64) -> Option<(&[u8], &[u8])> {
        base.checked_add(post_idx).filter(|&a| a < required_insert_count).and_then(|a| self.get_absolute(a))
    }
    #[doc = "Creates a new [`QpackDynamicTable`] with `max_capacity` (zero heap allocations until first insert)."]
    #[inline]
    pub const fn new(max_capacity: usize) -> Self {
        Self { arena: DynamicArena::new(max_capacity), indices: None, max_capacity, total_refs: 0, hash_seed: 0, sig: DYN_SIG_SEED }
    }
    #[doc = "Creates a new [`QpackDynamicTable`] with `max_capacity` and an explicit hash `seed` for HashDoS resistance."]
    #[inline]
    pub const fn with_seed(max_capacity: usize, seed: u64) -> Self {
        let mixed = marbhttp_header_secure::_swar::splitmix64(seed) | 1;
        Self { arena: DynamicArena::new(max_capacity), indices: None, max_capacity, total_refs: 0, hash_seed: mixed, sig: DYN_SIG_SEED ^ (mixed as u128) }
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }
    #[inline]
    fn new_decoder(max_capacity: usize, seed: u64) -> Self {
        let mut arena = DynamicArena::new(max_capacity);
        arena.set_capacity(0);
        let mixed = marbhttp_header_secure::_swar::splitmix64(seed) | 1;
        let mut s = Self { arena, indices: None, max_capacity, total_refs: 0, hash_seed: mixed, sig: DYN_SIG_SEED ^ (mixed as u128) };
        s.mix_sig(0, max_capacity as u64);
        s
    }
    #[inline(always)]
    const fn seed_idx(&self, h: u64) -> usize {
        h as usize
    }
    #[inline(always)]
    pub(crate) const fn sig(&self) -> u128 {
        self.sig
    }
    #[inline(always)]
    fn mix_sig(&mut self, abs: u64, h: u64) {
        let lo = (self.sig as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ h ^ abs;
        let hi = ((self.sig >> 64) as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ h.rotate_left(31) ^ abs.wrapping_mul(0x94d0_49bb_1331_11eb);
        self.sig = (lo as u128) | ((hi as u128) << 64);
    }
    #[inline(always)]
    fn matches_exact(&self, abs_idx: u64, name: &[u8], value: &[u8]) -> bool {
        self.arena.get_absolute_meta(abs_idx).is_some_and(|e| {
            let (s, buf) = (e.off as usize, self.arena.buffer());
            (e.name_len as usize) == name.len() && (e.val_len as usize) == value.len() && eq_bytes_fast(&buf[s..s + name.len()], name) && eq_bytes_fast(&buf[s + name.len()..s + name.len() + value.len()], value)
        })
    }
    #[inline(always)]
    fn matches_name(&self, abs_idx: u64, name: &[u8]) -> bool {
        self.arena.get_absolute_meta(abs_idx).is_some_and(|e| (e.name_len as usize) == name.len() && eq_bytes_fast(&self.arena.buffer()[e.off as usize..e.off as usize + name.len()], name))
    }
    #[inline(always)]
    fn get_padded_abs(&self, abs: u64, ric: u64) -> Option<(&[u8], usize, usize, usize, u32)> {
        if abs >= ric {
            return None;
        }
        let e = self.arena.get_absolute_meta(abs)?;
        let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
        Some((self.arena.padded_buffer(), s, nl + vl, nl, e.meta))
    }
    #[inline(always)]
    pub(crate) fn add_ref(&mut self, abs_idx: u64) {
        if let Some(m) = self.arena.meta_mut_absolute(abs_idx) {
            let rc = *m & REF_COUNT_MASK;
            if rc < REF_COUNT_MASK {
                *m = (*m & SAFE_META_MASK) | (rc + 1);
                self.total_refs += 1;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn release_ref(&mut self, abs_idx: u64) {
        if let Some(m) = self.arena.meta_mut_absolute(abs_idx) {
            let rc = *m & REF_COUNT_MASK;
            if rc > 0 {
                *m = (*m & SAFE_META_MASK) | (rc - 1);
                self.total_refs = self.total_refs.saturating_sub(1);
            }
        }
    }
    #[inline]
    pub(crate) fn try_set_max_capacity(&mut self, max_capacity: usize) -> bool {
        let prev = self.max_capacity;
        self.max_capacity = max_capacity;
        if self.set_capacity(max_capacity).is_err() {
            self.max_capacity = prev;
            return false;
        }
        true
    }
    #[doc = "Updates the active table capacity, evicting oldest entries as needed (RFC 9204 §3.2.2 forbids evicting referenced entries)."]
    pub fn set_capacity(&mut self, new_capacity: usize) -> Result<(), H3Error> {
        bail_if!(new_capacity > self.max_capacity, H3Error::QpackTableCapacityExceeded);
        let prev_drop = self.arena.dropped_count();
        self.arena.try_evict_to(new_capacity, |_, &meta| {
            bail_if!((meta & REF_COUNT_MASK) > 0, H3Error::QpackEncoderStreamError);
            Ok(true)
        })?;
        self.arena.set_capacity(new_capacity);
        if self.arena.dropped_count() != prev_drop {
            self.mix_sig(self.arena.dropped_count(), new_capacity as u64);
        };
        if self.arena.is_empty()
            && let Some(idx) = self.indices.as_mut()
        {
            idx.clear();
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn init_default_seed_cold(&mut self) {
        let seed = marbhttp_header_secure::_swar::splitmix64(crate::default_hash_seed()) | 1;
        self.hash_seed = seed;
        self.sig ^= seed as u128;
    }
    #[inline(always)]
    fn ensure_seed(&mut self) -> u64 {
        if self.hash_seed == 0 {
            self.init_default_seed_cold();
        }
        self.hash_seed
    }
    #[inline(always)]
    fn effective_seed(&self) -> u64 {
        if self.hash_seed != 0 {
            self.hash_seed
        } else {
            marbhttp_header_secure::_swar::splitmix64(crate::default_hash_seed()) | 1
        }
    }
    #[cold]
    #[inline(never)]
    fn grow_index_cold(&mut self) -> bool {
        let cur_sets = self.indices.as_deref().map_or(DYN_INDEX_MIN_SETS, |i| i.sets);
        let target = self.arena.len().saturating_mul(2).next_power_of_two().max(cur_sets.saturating_mul(2)).clamp(DYN_INDEX_MIN_SETS, DYN_INDEX_ABS_MAX_SETS);
        if target <= cur_sets {
            return false;
        }
        let mut next = DynIndexPair::alloc_sets(target);
        let (seed, dropped, ic) = (self.effective_seed(), self.arena.dropped_count(), self.arena.insert_count());
        for abs in dropped..ic {
            if let Some((name, value)) = self.arena.get_absolute(abs) {
                let (ph, nh) = seeded_hash_pair_and_name(seed, name, value);
                let tag = abs + 1;
                next.insert_exact(self.seed_idx(ph), tag);
                next.insert_name(self.seed_idx(nh), tag);
            }
        }
        self.indices = Some(next);
        true
    }
    #[inline(always)]
    fn index_hashed<const INDEXED: bool>(&mut self, abs_idx: u64, pair_hash: u64, name_hash: u64) {
        self.mix_sig(abs_idx, pair_hash);
        if INDEXED {
            let live = self.arena.len();
            if self.indices.as_deref().is_some_and(|i| live > i.sets && i.sets < DYN_INDEX_ABS_MAX_SETS) && self.grow_index_cold() {
                return;
            }
            let (ps, ns, cap) = (self.seed_idx(pair_hash), self.seed_idx(name_hash), self.max_capacity);
            let idx = self.indices.get_or_insert_with(|| DynIndexPair::alloc_boxed(cap));
            let tag = abs_idx + 1;
            idx.insert_exact(ps, tag);
            idx.insert_name(ns, tag);
        }
    }
    #[inline]
    fn insert_with_meta<const INDEXED: bool>(&mut self, name: &[u8], value: &[u8], meta: u32, pair_hash: u64, name_hash: u64) -> Result<u64, H3Error> {
        let abs = self.arena.insert(name, value, meta, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_hashed::<INDEXED>(abs, pair_hash, name_hash);
        Ok(abs)
    }
    #[inline]
    fn val_meta(is_path: bool, value: &[u8]) -> u32 {
        if is_path && is_valid_strict_pchar(value) {
            SAFE_VAL_BIT | SAFE_PCHAR_BIT
        } else if is_valid_strict_header_value(value) {
            SAFE_VAL_BIT
        } else {
            0
        }
    }
    #[inline]
    fn dyn_kind_meta(name: &[u8], value: &[u8], prov_meta: u32) -> u32 {
        let extra = if name.first() == Some(&b':') {
            match name {
                b":method" if matches!(value, b"GET" | b"POST" | b"PUT" | b"DELETE" | b"OPTIONS" | b"HEAD" | b"PATCH") => ((SM_KIND_METHOD as u32) << DYN_KIND_SHIFT) | if value == b"HEAD" { DYN_IS_HEAD_BIT } else { 0 },
                b":scheme" if value == b"https" || value == b"http" => (SM_KIND_SCHEME as u32) << DYN_KIND_SHIFT,
                b":authority" => ((SM_KIND_AUTHORITY as u32) << DYN_KIND_SHIFT) | if host_valid(value) { DYN_HOST_VALID_BIT } else { 0 },
                b":path" => {
                    ((SM_KIND_PATH as u32) << DYN_KIND_SHIFT) | if (prov_meta & SAFE_PCHAR_BIT) != 0 && !value.is_empty() && value[0] == b'/' && (value.len() == 1 || value[1] != b'/') { DYN_PATH_OK_BIT } else { 0 }
                }
                _ => (SM_KIND_OTHER_PSEUDO as u32) << DYN_KIND_SHIFT,
            }
        } else if (prov_meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_VAL_BIT)) == (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT | SAFE_VAL_BIT) {
            if name == b"content-length" {
                (SM_KIND_CL as u32) << DYN_KIND_SHIFT
            } else if name == b"host" || name == b"priority" {
                (SM_KIND_OTHER_PSEUDO as u32) << DYN_KIND_SHIFT
            } else {
                (SM_KIND_REG as u32) << DYN_KIND_SHIFT
            }
        } else {
            (SM_KIND_OTHER_PSEUDO as u32) << DYN_KIND_SHIFT
        };
        let cap_bits = if name.len() == 16 && name == b"capsule-protocol" { DYN_CAPSULE_NAME_BIT | if is_capsule_protocol_true(value) { DYN_CAPSULE_TRUE_BIT } else { 0 } } else { 0 };
        prov_meta | extra | cap_bits
    }
    #[inline]
    fn validate_and_hash(seed: u64, name: &[u8], value: &[u8]) -> (u32, u64, u64) {
        let (pair_hash, name_hash) = seeded_hash_pair_and_name(seed, name, value);
        let name_bits = if is_valid_strict_header_name(name) { SAFE_STATIC_NAME_BIT | if !is_forbidden_header_name(name) && name != b"te" { SAFE_NON_FORBIDDEN_BIT } else { 0 } } else { 0 };
        let meta = Self::dyn_kind_meta(name, value, name_bits | Self::val_meta(name == b":path", value));
        (meta, pair_hash, name_hash)
    }
    #[doc = "Inserts `(name, value)` into the dynamic table, returning its absolute index."]
    pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let seed = self.ensure_seed();
        let (meta, ph, nh) = Self::validate_and_hash(seed, name, value);
        self.insert_with_meta::<true>(name, value, meta, ph, nh)
    }
    #[inline]
    fn insert_decoder(&mut self, name: &[u8], value: &[u8]) -> Result<u64, H3Error> {
        let seed = self.ensure_seed();
        let (meta, ph, nh) = Self::validate_and_hash(seed, name, value);
        self.insert_with_meta::<false>(name, value, meta, ph, nh)
    }
    #[inline]
    pub(crate) fn insert_unvalidated_hashed_pair(&mut self, name: &[u8], value: &[u8], pair_hash: u64, name_hash: u64) -> Result<u64, H3Error> {
        let _ = self.ensure_seed();
        let abs = self.arena.insert(name, value, 0, false).ok_or(H3Error::QpackEncoderStreamError)?;
        self.index_hashed::<true>(abs, pair_hash, name_hash);
        Ok(abs)
    }
    fn insert_static_name(&mut self, name: &[u8], value: &[u8], is_safe_regular: bool, is_path: bool) -> Result<u64, H3Error> {
        let meta = Self::dyn_kind_meta(name, value, (if is_safe_regular { SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT } else { 0 }) | Self::val_meta(is_path, value));
        let seed = self.ensure_seed();
        let (ph, nh) = seeded_hash_pair_and_name(seed, name, value);
        self.insert_with_meta::<false>(name, value, meta, ph, nh)
    }
    fn insert_from_self_inner<const INDEXED: bool>(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
        let src_entry = self.insert_count().checked_sub(rel_idx.checked_add(1).ok_or(H3Error::QpackEncoderStreamError)?).and_then(|a| self.arena.get_absolute_meta(a));
        let src_meta = src_entry.map_or(0, |e| e.meta & SAFE_META_MASK);
        let meta = match override_val {
            Some(v) => {
                if let Some(e) = src_entry {
                    let nm = &self.arena.buffer()[e.off as usize..e.off as usize + e.name_len as usize];
                    Self::dyn_kind_meta(nm, v, (src_meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT)) | Self::val_meta(nm == b":path", v))
                } else {
                    0
                }
            }
            None => src_meta,
        };
        let abs = self.arena.insert_from_self(rel_idx, override_val, meta).ok_or(H3Error::QpackEncoderStreamError)?;
        let seed = self.ensure_seed();
        if let Some((h, nh)) = self.arena.get_absolute(abs).map(|(n, v)| seeded_hash_pair_and_name(seed, n, v)) {
            self.index_hashed::<INDEXED>(abs, h, nh);
        }
        Ok(abs)
    }
    #[inline]
    pub(crate) fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>) -> Result<u64, H3Error> {
        self.insert_from_self_inner::<true>(rel_idx, override_val)
    }
    #[inline(never)]
    pub(crate) fn sim_evict(&self, entry_size: usize, sim_size: &mut usize, sim_dropped: &mut u64, min_abs: u64) -> bool {
        let cap = self.capacity();
        if entry_size > cap {
            return false;
        }
        if sim_size.saturating_add(entry_size) <= cap {
            *sim_size += entry_size;
            return true;
        }
        let (ic, base_drop, mut drop) = (self.insert_count(), self.dropped_count(), *sim_dropped);
        let limit = min_abs.min(ic);
        if drop >= limit {
            return false;
        }
        if self.total_refs == 0 && entry_size == cap && limit == ic && drop == base_drop && *sim_size == self.size() {
            (*sim_size, *sim_dropped) = (entry_size, ic);
            return true;
        }
        let (entries, _, head, _) = self.arena.ring_parts();
        if entries.is_empty() {
            return false;
        }
        let (mask, target, mut rem, check_refs) = (entries.len() - 1, cap - entry_size, *sim_size, self.total_refs > 0);
        while rem > target {
            if drop >= limit {
                return false;
            }
            let e = entries[head.wrapping_add((drop - base_drop) as usize) & mask];
            if check_refs && (e.meta & REF_COUNT_MASK) > 0 {
                return false;
            }
            rem -= e.size();
            drop += 1;
        }
        (*sim_size, *sim_dropped) = (rem + entry_size, drop);
        true
    }
    #[inline]
    pub(crate) fn would_evict(&self, entry_size: usize, min_abs: u64) -> bool {
        let (mut s, mut d) = (self.size(), self.dropped_count());
        !self.sim_evict(entry_size, &mut s, &mut d, min_abs)
    }
    #[inline]
    pub(crate) fn plan_warm_headers(&self, headers: &[(&[u8], &[u8])], plans: &mut [u64], max_abs: u64, drain_before: u64, sens_mask: u128, hdr_sens_mask: u32) -> (usize, u64, u64) {
        let Some(indices) = self.indices.as_ref() else {
            return (0, 0, u64::MAX);
        };
        let (dropped, (entries, buf, head, _)) = (self.dropped_count(), self.arena.ring_parts());
        let (mask, mut matched, mut ric, mut min_ref) = (entries.len().wrapping_sub(1), 0usize, 0u64, u64::MAX);
        for (idx_i, (slot, &(name, value))) in plans[..headers.len()].iter_mut().zip(headers).enumerate() {
            if hdr_sens_mask != 0 && idx_i < 32 && ((hdr_sens_mask >> idx_i) & 1) != 0 {
                *slot = 0;
                continue;
            }
            let is_pseudo = name.first() == Some(&b':');
            if is_pseudo && let Some((s, true)) = static_lookup(name, value) {
                (*slot, matched) = ((1u64 << 60) | (s as u64), matched + 1);
                continue;
            }
            let h_static = fast_hash_pair(name, value);
            if !is_pseudo && let Some(s) = static_exact_lookup_hashed(h_static, name, value) {
                if ((sens_mask >> s) & 1) != 0 {
                    *slot = 0;
                    continue;
                }
                (*slot, matched) = ((1u64 << 60) | (s as u64), matched + 1);
                continue;
            }
            if max_abs <= dropped {
                *slot = 0;
                continue;
            }
            let mut found = None;
            let h_dyn = seeded_hash_pair(self.effective_seed(), name, value);
            for tag in indices.get_exact(self.seed_idx(h_dyn)) {
                if tag == 0 {
                    break;
                }
                let abs = tag - 1;
                if abs >= dropped && abs < max_abs {
                    let e = entries[head.wrapping_add((abs - dropped) as usize) & mask];
                    let s = e.off as usize;
                    if (e.name_len as usize) == name.len()
                        && (e.val_len as usize) == value.len()
                        && eq_bytes_fast(&buf[s..s + name.len()], name)
                        && eq_bytes_fast(&buf[s + name.len()..s + name.len() + value.len()], value)
                    {
                        found = (abs >= drain_before).then_some(abs);
                        break;
                    }
                }
            }
            if let Some(abs) = found {
                (ric, min_ref, *slot, matched) = (ric.max(abs + 1), min_ref.min(abs), (2u64 << 60) | abs, matched + 1);
            } else {
                *slot = 0;
            }
        }
        (matched, ric, min_ref)
    }
    #[inline(always)]
    fn find_in_slot(&self, slot: [u64; 4], dropped: u64, max_abs_exclusive: u64, matches: impl Fn(&Self, u64) -> bool) -> Option<u64> {
        for tag in slot {
            if tag == 0 {
                break;
            }
            let abs = tag - 1;
            if abs >= dropped && abs < max_abs_exclusive && matches(self, abs) {
                return Some(abs);
            }
        }
        None
    }
    #[inline(always)]
    fn find_bucket_abs(&self, hash: u64, max_abs_exclusive: u64, get: impl FnOnce(&DynIndexPair, usize) -> [u64; 4], matches: impl Fn(&Self, u64) -> bool) -> Option<u64> {
        let (dropped, indices) = (self.dropped_count(), self.indices.as_deref()?);
        if max_abs_exclusive <= dropped {
            return None;
        }
        self.find_in_slot(get(indices, self.seed_idx(hash)), dropped, max_abs_exclusive, matches)
    }
    #[inline(always)]
    pub(crate) fn find_exact_fast_hashed(&self, pair_hash: u64, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> {
        self.find_bucket_abs(pair_hash, max_abs_exclusive, DynIndexPair::get_exact, |s, abs| s.matches_exact(abs, name, value))
    }
    #[inline(never)]
    pub(crate) fn find_name_fast_hashed(&self, name_hash: u64, name: &[u8], max_abs_exclusive: u64) -> Option<u64> {
        self.find_bucket_abs(name_hash, max_abs_exclusive, DynIndexPair::get_name, |s, abs| s.matches_name(abs, name))
    }
    #[inline(always)]
    pub(crate) fn find_name_fast(&self, name: &[u8], max_abs_exclusive: u64) -> Option<u64> {
        self.indices.as_ref()?;
        self.find_name_fast_hashed(hash_bytes_wy::<false>(name, self.effective_seed()), name, max_abs_exclusive)
    }
    #[inline(always)]
    pub(crate) fn is_draining(&self, abs: u64) -> bool {
        let len = self.len() as u64;
        len >= 4 && self.size().saturating_mul(4) >= self.capacity().saturating_mul(3) && abs.saturating_sub(self.dropped_count()) < (len >> 2)
    }
    #[cold]
    #[inline(never)]
    fn find_linear(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        let mut name_hit = None;
        for rel in 0..self.len() {
            let abs = self.insert_count() - 1 - rel as u64;
            if self.matches_exact(abs, name, value) {
                return Some((abs, true));
            } else if name_hit.is_none() && self.matches_name(abs, name) {
                name_hit = Some(abs);
            }
        }
        name_hit.map(|a| (a, false))
    }
    #[doc = "Searches resident dynamic entries for `(name, value)`, returning `(abs_idx, exact_value_match)` in O(1) on indexed encoder tables or via an O(n) linear scan on unindexed decoder tables."]
    #[inline]
    pub fn find(&self, name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
        if self.is_empty() {
            return None;
        }
        let Some(indices) = self.indices.as_ref() else {
            return self.find_linear(name, value);
        };
        let (seed, dropped) = (self.effective_seed(), self.dropped_count());
        let (exact_hash, name_hash) = seeded_hash_pair_and_name(seed, name, value);
        let exact_slot = indices.get_exact(self.seed_idx(exact_hash));
        if let Some(a) = self.find_in_slot(exact_slot, dropped, u64::MAX, |s, abs| s.matches_exact(abs, name, value)) {
            return Some((a, true));
        }
        let exact_saturated = exact_slot[3] > dropped;
        let name_slot = indices.get_name(self.seed_idx(name_hash));
        if let Some(a) = self.find_in_slot(name_slot, dropped, u64::MAX, |s, abs| s.matches_name(abs, name)) {
            if self.matches_exact(a, name, value) {
                return Some((a, true));
            }
            if !exact_saturated {
                return Some((a, false));
            }
            return self.find_linear(name, value);
        }
        if exact_saturated || name_slot[3] > dropped {
            return self.find_linear(name, value);
        }
        None
    }
}

/// RFC 9204 §4.3 QPACK encoder stream instructions.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum QpackEncoderInstruction {
    #[doc = "`001xxxxx`: Set Dynamic Table Capacity."]
    SetDynamicTableCapacity(u64),
    #[doc = "`1Txxxxxx`: Insert With Name Reference (static if `is_static`, else dynamic relative)."]
    InsertWithNameRef {
        #[doc = "Whether `name_index` references the static table."]
        is_static: bool,
        #[doc = "Static or encoder-relative dynamic index."]
        name_index: u64,
        #[doc = "Header value bytes."]
        value: Vec<u8>,
    },
    #[doc = "`01Hxxxxx`: Insert With Literal Name."]
    InsertWithLiteralName {
        #[doc = "Header name bytes."]
        name: Vec<u8>,
        #[doc = "Header value bytes."]
        value: Vec<u8>,
    },
    #[doc = "`000xxxxx`: Duplicate existing dynamic table entry at encoder-relative index."]
    Duplicate(u64),
}
/// RFC 9204 §4.4 QPACK decoder stream instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QpackDecoderInstruction {
    #[doc = "`1xxxxxxx`: Section Acknowledgment for `stream_id`."]
    SectionAck(u64),
    #[doc = "`01xxxxxx`: Stream Cancellation for `stream_id`."]
    StreamCancellation(u64),
    #[doc = "`00xxxxxx`: Insert Count Increment (`increment > 0`)."]
    InsertCountIncrement(u64),
}
/// Result of stream-aware QPACK decoding when RFC 9204 blocked-stream buffering is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QpackDecodeStatus {
    #[doc = "Field section was decoded immediately with the given `Required Insert Count`."]
    Decoded(u64),
    #[doc = "Field section requires dynamic table entries not yet received and was buffered."]
    Blocked {
        #[doc = "`Required Insert Count` needed before this stream can unblock."]
        required_insert_count: u64,
    },
}
#[doc = "Encodes a [`QpackEncoderInstruction`] into any [`ByteSink`], returning bytes written."]
pub fn encode_encoder_instruction_into<S: ByteSink + ?Sized>(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut S) -> Result<usize, H3Error> {
    crate::write_atomic(out, |out| match inst {
        QpackEncoderInstruction::SetDynamicTableCapacity(cap) => encode_prefixed_int_into(*cap, 5, 0x20, out),
        QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value } => {
            encode_prefixed_int_into(*name_index, 6, if *is_static { 0xc0 } else { 0x80 }, out)?;
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from)
        }
        QpackEncoderInstruction::InsertWithLiteralName { name, value } => {
            encode_string_prefixed(name, 5, 0x20, 0x40, use_huffman, out)?;
            encode_string_prefixed(value, 7, 0x80, 0x00, use_huffman, out).map_err(H3Error::from)
        }
        QpackEncoderInstruction::Duplicate(rel_idx) => encode_prefixed_int_into(*rel_idx, 5, 0x00, out),
    })
}
#[doc = "Encodes a [`QpackEncoderInstruction`] into `out`."]
#[inline]
pub fn encode_encoder_instruction(inst: &QpackEncoderInstruction, use_huffman: bool, out: &mut Vec<u8>) {
    let _ = encode_encoder_instruction_into(inst, use_huffman, out);
}
#[doc = "Decodes a single [`QpackEncoderInstruction`] from `buf`, enforcing `max_string_len`."]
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
#[doc = "Encodes a [`QpackDecoderInstruction`] into any [`ByteSink`], returning bytes written."]
pub fn encode_decoder_instruction_into<S: ByteSink + ?Sized>(inst: QpackDecoderInstruction, out: &mut S) -> Result<usize, H3Error> {
    crate::write_atomic(out, |out| match inst {
        QpackDecoderInstruction::SectionAck(id) => encode_prefixed_int_into(id, 7, 0x80, out),
        QpackDecoderInstruction::StreamCancellation(id) => encode_prefixed_int_into(id, 6, 0x40, out),
        QpackDecoderInstruction::InsertCountIncrement(inc) => encode_prefixed_int_into(inc, 6, 0x00, out),
    })
}
#[doc = "Encodes a [`QpackDecoderInstruction`] into `out`."]
#[inline]
pub fn encode_decoder_instruction(inst: QpackDecoderInstruction, out: &mut Vec<u8>) {
    let _ = encode_decoder_instruction_into(inst, out);
}
#[doc = "Decodes a single [`QpackDecoderInstruction`] from `buf`."]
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
    };
    bail_if!(ric == 0, H3Error::QpackDecompressionFailed);
    Ok(ric)
}
#[inline(always)]
pub(crate) fn encode_required_insert_count(ric: u64, max_table_capacity: usize) -> u64 {
    let max_entries = (max_table_capacity / QPACK_ENTRY_OVERHEAD) as u64;
    if ric == 0 || max_entries == 0 {
        return 0;
    }
    let fr = 2 * max_entries;
    (if ric < fr {
        ric
    } else if fr.is_power_of_two() {
        ric & (fr - 1)
    } else {
        ric % fr
    }) + 1
}
#[derive(Clone, Copy)]
struct RicTracker {
    ric: u64,
    max_ref: u64,
}
impl RicTracker {
    #[inline(always)]
    const fn new(ric: u64) -> Self {
        Self { ric, max_ref: 0 }
    }
    #[inline(always)]
    fn record(&mut self, abs: u64) {
        self.max_ref = self.max_ref.max(abs + 1);
    }
    #[inline(always)]
    fn verify(self) -> Result<u64, H3Error> {
        bail_if!(self.max_ref != self.ric, H3Error::QpackDecompressionFailed);
        Ok(self.ric)
    }
}

const FIELD_SETS: usize = 64;
const FIELD_WAYS: usize = 4;
const FIELD_WIRE_MAX: usize = 48;
const FIELD_DEC_MAX: usize = 64;
const DEC_SEC_SETS: usize = 4;
const DEC_SEC_WAYS: usize = 4;
const SEC_CACHE_SLOTS: usize = DEC_SEC_SETS * DEC_SEC_WAYS;
const SEC_WIRE_MAX: usize = 512;
const SEC_DEC_MAX: usize = 512;
const DEC_SEC_WIRE_MAX: usize = 2048;
const DEC_SEC_DEC_MAX: usize = 4096;
const DEC_SEC_HDR_MAX: usize = 32;
const DEC_SEC_POOL_MAX: usize = 8_192;
const DEC_SEC_HDR_POOL_MAX: usize = 256;
const DEC_NAME_SLOTS: usize = 8;
const DEC_NAME_WIRE_MAX: usize = 24;
const DEC_NAME_DEC_MAX: usize = 32;
const HF_HOST: u16 = 1 << 6;
const HF_PATH_OK: u16 = 1 << 7;
const HF_SAFE_REG_NAME: u16 = 1 << 8;
const HF_CAPSULE: u16 = 1 << 9;
const KIND_SHIFT: u32 = 10;
const FL_HOT: u16 = 1 << 15;
const _: () = {
    let b: [u16; 10] = [HF_VAL as u16, HF_NAME as u16, HF_PCHAR as u16, HUFF_FLAG_HAS_UNDERSCORE as u16, HUFF_FLAG_HAS_OWS as u16, HUFF_FLAG_LOWER_TCHAR as u16, HF_HOST, HF_PATH_OK, HF_SAFE_REG_NAME, HF_CAPSULE];
    let (mut m, mut i) = (0u16, 0);
    while i < b.len() {
        assert!(b[i].is_power_of_two() && (m & b[i]) == 0);
        m |= b[i];
        i += 1;
    }
    assert!(m < (1u16 << KIND_SHIFT));
};
const FORBIDDEN_FIRST: u32 = (1 << (b'c' - b'a')) | (1 << (b'k' - b'a')) | (1 << (b'p' - b'a')) | (1 << (b't' - b'a')) | (1 << (b'u' - b'a'));
type DecodedLit = (SpanHeader, usize, usize, u16, u8, bool);
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct FieldSlot {
    first8: u64,
    last8: u64,
    mid: [u64; 4],
    flags: u16,
    prov_flags: u8,
    wire_len: u8,
    name_len: u8,
    val_len: u8,
    dec_len: u8,
    _pad: [u8; 9],
    dec: [u8; 64],
}
#[derive(Clone, Copy, Debug)]
struct DecNameSlot {
    wire_len: u8,
    dec_len: u8,
    kind: u8,
    is_cap: bool,
    flags: u16,
    wire: [u8; DEC_NAME_WIRE_MAX],
    dec: [u8; DEC_NAME_DEC_MAX],
}
type DecSecMeta = (usize, bool, bool, bool, u64, ValidationProvenance, u64, FastReqCache);
#[derive(Clone, Copy, Debug)]
struct DecSecSlot {
    sig: u64,
    wire_off: u32,
    dec_off: u32,
    hdr_off: u16,
    wire_len: u16,
    dec_len: u16,
    hdr_len: u8,
    req_valid: bool,
    has_capsule: bool,
    inline_ok: bool,
    section_size: u32,
    prov: u64,
    prov_full: ValidationProvenance,
    never_indexed_mask: u64,
    req: FastReqCache,
    dyn_sig: u128,
    ric: u64,
}
impl DecSecSlot {
    const EMPTY: Self = Self {
        sig: 0,
        wire_off: 0,
        dec_off: 0,
        hdr_off: 0,
        wire_len: INVALID_WIRE_LEN,
        dec_len: 0,
        hdr_len: 0,
        req_valid: false,
        has_capsule: false,
        inline_ok: false,
        section_size: 0,
        prov: 0,
        prov_full: QpackScratch::EMPTY_PROV,
        never_indexed_mask: 0,
        req: FAST_REQ_EMPTY,
        dyn_sig: 0,
        ric: 0,
    };
}
impl Lru4ArenaSlot for DecSecSlot {
    const EMPTY: Self = Self::EMPTY;
    #[inline(always)]
    fn is_live(&self) -> bool {
        self.wire_len != INVALID_WIRE_LEN
    }
    #[inline(always)]
    fn invalidate(&mut self) {
        self.wire_len = INVALID_WIRE_LEN;
    }
    #[inline(always)]
    fn buf_span(&self) -> (usize, usize) {
        (self.wire_off as usize, (self.wire_len as usize) + (self.dec_len as usize))
    }
    #[inline(always)]
    fn aux_span(&self) -> (usize, usize) {
        (self.hdr_off as usize, self.hdr_len as usize)
    }
    #[inline(always)]
    fn set_buf_off(&mut self, new_off: usize) {
        let wl = self.wire_len as u32;
        self.wire_off = new_off as u32;
        self.dec_off = (new_off as u32) + wl;
    }
    #[inline(always)]
    fn set_aux_off(&mut self, new_off: usize) {
        self.hdr_off = new_off as u16;
    }
}
#[derive(Clone, Debug)]
struct DecSecCache {
    arena: Lru4SectionArena<DecSecSlot, SpanHeader, DEC_SEC_SETS, SEC_CACHE_SLOTS>,
}
impl DecSecCache {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self { arena: Lru4SectionArena::new() })
    }
    #[inline(always)]
    fn probe(&mut self, wire_sig: u64, dyn_sig: u128, block: &[u8], max_size: usize) -> Option<usize> {
        let blen = block.len();
        self.arena.probe_set_promote(wire_sig, |_, s, buf, _| {
            if s.wire_len != INVALID_WIRE_LEN && (s.wire_len as usize) == blen && s.sig == wire_sig && s.dyn_sig == dyn_sig && max_size >= (s.section_size as usize) {
                let w0 = s.wire_off as usize;
                eq_bytes_fast(&buf[w0..w0 + blen], block)
            } else {
                false
            }
        })
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, (wire_sig, dyn_sig, ric): (u64, u128, u64), block: &[u8], dec: &[u8], hdrs: &[SpanHeader], meta: DecSecMeta) {
        let (min_w, max_w) = if dyn_sig == 0 { (8, DEC_SEC_WIRE_MAX) } else { (1, DYN_CACHE_WIRE_MAX) };
        if block.len() < min_w || block.len() > max_w || dec.len() > DEC_SEC_DEC_MAX || hdrs.is_empty() || hdrs.len() > DEC_SEC_HDR_MAX {
            return;
        }
        let need_bytes = block.len() + dec.len();
        let set = Lru4SectionArena::<DecSecSlot, SpanHeader, DEC_SEC_SETS, SEC_CACHE_SLOTS>::set_of(wire_sig);
        let victim = self.arena.victim_idx(set);
        if !self.arena.ensure_space(victim, need_bytes, hdrs.len(), DEC_SEC_POOL_MAX, DEC_SEC_HDR_POOL_MAX) {
            return;
        }
        let (section_size, req_valid, has_capsule, inline_ok, prov, prov_full, never_indexed_mask, req) = meta;
        let hdr_off = self.arena.aux.len() as u16;
        self.arena.aux.extend_from_slice(hdrs);
        let wire_off = self.arena.buf.len() as u32;
        self.arena.buf.extend_from_slice(block);
        let dec_off = self.arena.buf.len() as u32;
        self.arena.buf.extend_from_slice(dec);
        self.arena.slots[victim] = DecSecSlot {
            sig: wire_sig,
            wire_off,
            dec_off,
            hdr_off,
            wire_len: block.len() as u16,
            dec_len: dec.len() as u16,
            hdr_len: hdrs.len() as u8,
            req_valid,
            has_capsule,
            inline_ok,
            section_size: section_size.min(u32::MAX as usize) as u32,
            prov,
            prov_full,
            never_indexed_mask,
            req,
            dyn_sig,
            ric,
        };
        self.arena.promote_victim(set);
        self.arena.set_tag(victim, wire_sig);
    }
}
#[derive(Clone, Debug)]
struct FieldCache {
    seed: u64,
    tags: [u64; FIELD_SETS],
    slots: [FieldSlot; FIELD_SETS * FIELD_WAYS],
    name_slots: Option<Box<[DecNameSlot]>>,
    sections: Option<Box<DecSecCache>>,
}
impl FieldCache {
    const EMPTY_SLOT: FieldSlot = FieldSlot { first8: 0, last8: 0, mid: [0; 4], flags: 0, prov_flags: 0, wire_len: 0, name_len: 0, val_len: 0, dec_len: 0, _pad: [0; 9], dec: [0; 64] };
    const EMPTY_NAME: DecNameSlot = DecNameSlot { wire_len: 0, dec_len: 0, kind: 0, is_cap: false, flags: 0, wire: [0; DEC_NAME_WIRE_MAX], dec: [0; DEC_NAME_DEC_MAX] };
    #[inline(always)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self { seed, tags: [0; FIELD_SETS], slots: [Self::EMPTY_SLOT; FIELD_SETS * FIELD_WAYS], name_slots: None, sections: None })
    }
    #[inline(always)]
    fn slots_mut(&mut self) -> &mut [FieldSlot; FIELD_SETS * FIELD_WAYS] {
        &mut self.slots
    }
    #[inline(always)]
    fn sections_mut(&mut self) -> &mut DecSecCache {
        self.sections.get_or_insert_with(DecSecCache::alloc_boxed)
    }
    #[inline(always)]
    fn name_slots_mut(&mut self) -> &mut [DecNameSlot] {
        self.name_slots.get_or_insert_with(|| crate::alloc_boxed_slice_cold(Self::EMPTY_NAME, DEC_NAME_SLOTS))
    }
}
#[inline(always)]
fn field_set_and_tag(seed: u64, f8: u64, l8: u64, wlen: usize) -> (usize, u16) {
    let h = (f8 ^ l8.rotate_left(19) ^ seed ^ (wlen as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((h >> (64 - FIELD_SETS.trailing_zeros())) as usize, ((h >> 16) as u16) | 1)
}
#[inline(always)]
fn literal_wire_len_fast(cur: &[u8]) -> Option<usize> {
    let b = *cur.first()?;
    let vpos = if (b & 0xf0) == 0x50 {
        if (b & 0x0f) < 0x0f {
            1
        } else {
            2
        }
    } else if (b & 0xf0) == 0x20 {
        let n0 = (b & 0x07) as usize;
        if n0 < 7 {
            1 + n0
        } else if cur.len() > 1 && cur[1] < 0x80 {
            9 + (cur[1] as usize)
        } else {
            return None;
        }
    } else {
        return None;
    };
    let vb = *cur.get(vpos)?;
    let vl = (vb & 0x7f) as usize;
    if vl >= 0x7f {
        return None;
    }
    let wlen = vpos + 1 + vl;
    ((8..=FIELD_WIRE_MAX).contains(&wlen) && wlen <= cur.len()).then_some(wlen)
}
#[inline(always)]
fn dec_name_idx(seed: u64, wire: &[u8]) -> usize {
    (hash_bytes_wy::<false>(wire, seed) >> 61) as usize
}
#[inline(always)]
fn merge_prov16(prov: &mut u64, bits: u64, hdr_i: usize) {
    if hdr_i < INLINE_PROV16_MAX_HDRS {
        *prov |= bits << hdr_i;
    }
}
#[derive(Clone, Debug)]
struct BlockedSection {
    required_insert_count: u64,
    wait_ric: u64,
    base: u64,
    block: Vec<u8>,
    max_field_section_size: usize,
}
#[derive(Clone, Debug)]
struct BlockedStreamState {
    sections: VecDeque<BlockedSection>,
    wait_ric: u64,
    link: IntrusiveLink<u64>,
}
#[derive(Clone, Debug)]
struct DecoderBlockedState {
    blocked_by_stream: IntMap<BlockedStreamState>,
    waiters_by_ric: IntMap<IntrusiveList<u64>>,
    ready_list: IntrusiveList<u64>,
    enc_name_buf: Vec<u8>,
    enc_val_buf: Vec<u8>,
}
impl DecoderBlockedState {
    #[cold]
    #[inline(never)]
    fn with_seed(seed: u64) -> Self {
        Self { blocked_by_stream: IntMap::with_seed(seed), waiters_by_ric: IntMap::with_seed(seed), ready_list: IntrusiveList::EMPTY, enc_name_buf: Vec::new(), enc_val_buf: Vec::new() }
    }
}
const MAX_BLOCKED_SECTIONS_PER_STREAM: usize = 8;
const DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM: usize = 65_536;
const MAX_DEFAULT_BLOCKED_BYTES: usize = 4 * 1024 * 1024;
#[doc = "RFC 9204 QPACK decoder with dynamic table (starting at capacity 0), O(1) blocked-stream wakeup, and bomb guards."]
#[derive(Clone, Debug)]
pub struct QpackDecoder {
    dynamic: QpackDynamicTable,
    max_blocked_streams: u64,
    max_blocked_bytes: usize,
    blocked_bytes: usize,
    acknowledged_insert_count: u64,
    cold: Option<Box<DecoderBlockedState>>,
    field_cache: Option<Box<FieldCache>>,
    total_blocked_sections: u32,
    blocked_stream_count: u32,
    ready_count: u32,
    lit_decode_seen: bool,
}
impl Default for QpackDynamicTable {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY)
    }
}
impl Default for QpackDecoder {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY, 0)
    }
}
impl Default for QpackEncoder {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_QPACK_TABLE_CAPACITY, true)
    }
}

impl QpackDecoder {
    #[doc = "Returns a reference to the underlying [`QpackDynamicTable`]."]
    #[inline]
    pub const fn dynamic_table(&self) -> &QpackDynamicTable {
        &self.dynamic
    }
    #[doc = "Returns the configured `SETTINGS_QPACK_BLOCKED_STREAMS` limit."]
    #[inline]
    pub const fn max_blocked_streams(&self) -> u64 {
        self.max_blocked_streams
    }
    #[doc = "Returns the total number of bytes currently buffered across blocked streams."]
    #[inline]
    pub const fn blocked_bytes(&self) -> usize {
        self.blocked_bytes
    }
    #[doc = "Returns the configured total byte cap across blocked streams."]
    #[inline]
    pub const fn max_blocked_bytes(&self) -> usize {
        self.max_blocked_bytes
    }
    #[doc = "Returns the number of distinct streams currently buffered awaiting dynamic table inserts."]
    #[inline]
    pub const fn blocked_stream_count(&self) -> usize {
        self.blocked_stream_count as usize
    }
    #[doc = "Returns `true` if at least one buffered blocked header block can now be decoded."]
    #[inline]
    pub const fn has_unblocked(&self) -> bool {
        self.ready_count > 0
    }
    #[doc = "Returns the highest dynamic table `Insert Count` acknowledged to the peer so far."]
    #[inline]
    pub const fn acknowledged_insert_count(&self) -> u64 {
        self.acknowledged_insert_count
    }
    #[doc = "Returns `true` if `stream_id` currently has a buffered blocked field section."]
    #[inline]
    pub fn is_stream_blocked(&self, stream_id: u64) -> bool {
        self.blocked_stream_count != 0 && self.cold.as_deref().is_some_and(|c| c.blocked_by_stream.contains_key(stream_id))
    }
    #[doc = "Creates a new [`QpackDecoder`] with `max_table_capacity` (initial active capacity `0`) and `max_blocked_streams`."]
    pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
        Self::with_seed(max_table_capacity, max_blocked_streams, crate::default_hash_seed())
    }
    #[doc = "Creates a new [`QpackDecoder`] with an explicit hash `seed` for HashDoS resistance."]
    pub fn with_seed(max_table_capacity: usize, max_blocked_streams: u64, seed: u64) -> Self {
        let max_blocked_bytes = usize::try_from(max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(DEFAULT_MAX_BLOCKED_BYTES_PER_STREAM).min(MAX_DEFAULT_BLOCKED_BYTES);
        Self {
            dynamic: QpackDynamicTable::new_decoder(max_table_capacity, seed),
            max_blocked_streams,
            max_blocked_bytes,
            blocked_bytes: 0,
            total_blocked_sections: 0,
            blocked_stream_count: 0,
            ready_count: 0,
            acknowledged_insert_count: 0,
            lit_decode_seen: false,
            cold: None,
            field_cache: None,
        }
    }
    #[doc = "Overrides the maximum total buffered bytes permitted across all QPACK-blocked streams."]
    #[inline]
    pub const fn with_max_blocked_bytes(mut self, max_blocked_bytes: usize) -> Self {
        self.max_blocked_bytes = max_blocked_bytes;
        self
    }
    #[cold]
    #[inline(never)]
    fn alloc_cold(&mut self) -> &mut DecoderBlockedState {
        let seed = self.dynamic.hash_seed();
        self.cold.insert(Box::new(DecoderBlockedState::with_seed(seed)))
    }
    #[inline(always)]
    fn cold_mut(&mut self) -> &mut DecoderBlockedState {
        match self.cold {
            Some(ref mut c) => c,
            None => self.alloc_cold(),
        }
    }
    #[inline(always)]
    pub(crate) fn note_section_acknowledged(&mut self, ric: u64) {
        if ric > self.acknowledged_insert_count {
            self.acknowledged_insert_count = ric;
        }
    }
    #[doc = "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into any [`ByteSink`] if unacknowledged inserts exist, returning the increment emitted."]
    #[inline]
    pub fn emit_insert_count_increment_into<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<u64, H3Error> {
        let ic = self.dynamic.insert_count();
        if ic > self.acknowledged_insert_count {
            let inc = ic - self.acknowledged_insert_count;
            encode_decoder_instruction_into(QpackDecoderInstruction::InsertCountIncrement(inc), out)?;
            self.acknowledged_insert_count = ic;
            Ok(inc)
        } else {
            Ok(0)
        }
    }
    #[doc = "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into `out` if unacknowledged inserts exist."]
    #[inline]
    pub fn emit_insert_count_increment(&mut self, out: &mut Vec<u8>) -> u64 {
        self.emit_insert_count_increment_into(out).unwrap_or(0)
    }
    #[doc = "Removes any buffered blocked header sections for `stream_id` in O(1), returning `true` if any existed."]
    #[inline]
    pub fn cancel_stream(&mut self, stream_id: u64) -> bool {
        if self.blocked_stream_count == 0 {
            return false;
        }
        let Some(cold) = self.cold.as_deref_mut() else {
            return false;
        };
        let Some(st) = cold.blocked_by_stream.remove(stream_id) else { return false };
        self.blocked_stream_count = cold.blocked_by_stream.len() as u32;
        Self::unlink_waiter_in(cold, &mut self.ready_count, st.wait_ric, st.link);
        self.blocked_bytes = self.blocked_bytes.saturating_sub(st.sections.iter().map(|b| b.block.len()).sum::<usize>());
        self.total_blocked_sections = self.total_blocked_sections.saturating_sub(st.sections.len() as u32);
        true
    }
    #[inline(always)]
    fn link_mut(m: &mut IntMap<BlockedStreamState>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).map(|s| &mut s.link)
    }
    #[inline]
    fn unlink_waiter_in(cold: &mut DecoderBlockedState, ready_count: &mut u32, wait_ric: u64, link: IntrusiveLink<u64>) {
        if wait_ric == 0 {
            *ready_count = ready_count.saturating_sub(1);
            cold.ready_list.unlink_links(link, &mut cold.blocked_by_stream, Self::link_mut);
        } else if let Some(list) = cold.waiters_by_ric.get_mut(wait_ric)
            && list.unlink_links(link, &mut cold.blocked_by_stream, Self::link_mut)
        {
            cold.waiters_by_ric.remove(wait_ric);
        }
    }
    #[inline]
    fn enqueue_front_waiter_in(cold: &mut DecoderBlockedState, ready_count: &mut u32, ic: u64, stream_id: u64, ric: u64) {
        if !cold.blocked_by_stream.contains_key(stream_id) {
            return;
        }
        let (wait_ric, link) = if ric <= ic {
            *ready_count += 1;
            (0, cold.ready_list.link_tail(stream_id, &mut cold.blocked_by_stream, Self::link_mut))
        } else {
            (ric, cold.waiters_by_ric.get_or_insert_with(ric, IntrusiveList::default).link_tail(stream_id, &mut cold.blocked_by_stream, Self::link_mut))
        };
        if let Some(st) = cold.blocked_by_stream.get_mut(stream_id) {
            (st.wait_ric, st.link) = (wait_ric, link);
        }
    }
    #[inline]
    fn wake_for_insert_count(&mut self, ic: u64) {
        if self.blocked_stream_count == 0 {
            return;
        }
        let Some(cold) = self.cold.as_deref_mut() else {
            return;
        };
        let Some(woken) = cold.waiters_by_ric.remove(ic) else { return };
        let mut cur = woken.head();
        while let Some(sid) = cur {
            let Some(st) = cold.blocked_by_stream.get_mut(sid) else {
                break;
            };
            st.wait_ric = 0;
            self.ready_count += 1;
            cur = st.link.next;
        }
        cold.ready_list.append_list(woken, &mut cold.blocked_by_stream, Self::link_mut);
    }
    pub(crate) fn pop_unblocked_with_stream(&mut self, scratch: &mut QpackScratch) -> Option<(u64, Result<u64, H3Error>)> {
        if self.ready_count == 0 {
            return None;
        }
        let ic = self.dynamic.insert_count();
        let (sid, e) = {
            let cold = self.cold.as_deref_mut()?;
            let sid = cold.ready_list.head()?;
            let (wric, link) = {
                let st = cold.blocked_by_stream.get(sid)?;
                (st.wait_ric, st.link)
            };
            Self::unlink_waiter_in(cold, &mut self.ready_count, wric, link);
            let (e, next_ric) = {
                let st = cold.blocked_by_stream.get_mut(sid)?;
                (st.sections.pop_front()?, st.sections.front().map(|n| n.wait_ric))
            };
            (self.blocked_bytes, self.total_blocked_sections) = (self.blocked_bytes.saturating_sub(e.block.len()), self.total_blocked_sections.saturating_sub(1));
            if let Some(nric) = next_ric {
                Self::enqueue_front_waiter_in(cold, &mut self.ready_count, ic, sid, nric);
            } else {
                cold.blocked_by_stream.remove(sid);
                self.blocked_stream_count = cold.blocked_by_stream.len() as u32;
            }
            (sid, e)
        };
        let res = if e.required_insert_count == 0 && e.base == 0 {
            if e.block.is_empty() {
                scratch.clear();
                Ok(0)
            } else if e.max_field_section_size < FAST_STATIC_MIN_BUDGET {
                self.decode_static_literal_slow(&e.block, scratch, e.max_field_section_size)
            } else {
                self.decode_static_literal_miss(&e.block, scratch, e.max_field_section_size)
            }
        } else {
            self.decode_body_with_prefix_inner(e.required_insert_count, e.base, &e.block, None, scratch, e.max_field_section_size)
        };
        if res.is_err() {
            scratch.abort_decode();
        }
        Some((sid, res))
    }
    #[doc = "Pops and decodes the next unblocked buffered header section into `scratch` in O(1)."]
    #[inline]
    pub fn pop_unblocked(&mut self, scratch: &mut QpackScratch) -> Option<Result<(u64, u64), H3Error>> {
        let (sid, res) = self.pop_unblocked_with_stream(scratch)?;
        Some(res.map(|ric| (sid, ric)))
    }
    #[inline]
    fn decode_enc_str<'a>(buf: &'a [u8], prefix_bits: u8, h_bit: u8, max_str: usize, scratch: &'a mut Vec<u8>) -> Result<(&'a [u8], usize), H3Error> {
        let &first = buf.first().ok_or(H3Error::Incomplete)?;
        let (raw_len, int_len) = decode_prefixed_int(buf, prefix_bits).map_err(|e| if e == H3Error::Incomplete { H3Error::Incomplete } else { H3Error::QpackEncoderStreamError })?;
        let raw_len = usize::try_from(raw_len).map_err(|_| H3Error::QpackEncoderStreamError)?;
        bail_if!(raw_len > max_str, H3Error::QpackEncoderStreamError);
        let end = int_len.checked_add(raw_len).ok_or(H3Error::QpackEncoderStreamError)?;
        bail_if!(buf.len() < end, H3Error::Incomplete);
        if (first & h_bit) == 0 {
            return Ok((&buf[int_len..end], end));
        }
        scratch.clear();
        huffman_decode(&buf[int_len..end], scratch, max_str).map_err(|_| H3Error::QpackEncoderStreamError)?;
        Ok((scratch.as_slice(), end))
    }
    #[doc = "Processes all complete QPACK encoder stream instructions in `buf`, returning bytes consumed."]
    pub fn feed_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        macro_rules! enc_int {
            ($slice:expr, $bits:literal) => {
                match decode_prefixed_int($slice, $bits) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(_) => return Err(H3Error::QpackEncoderStreamError),
                }
            };
        }
        macro_rules! enc_str {
            ($slice:expr, $bits:literal, $hb:literal, $sc:expr) => {
                match Self::decode_enc_str($slice, $bits, $hb, self.dynamic.max_capacity(), $sc) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                }
            };
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let _ = self.cold_mut();
        let mut pos = 0;
        while pos < buf.len() {
            let (cur, first) = (&buf[pos..], buf[pos]);
            if (first & 0x80) != 0 {
                let (name_index, n1) = enc_int!(cur, 6);
                let Some(cold) = self.cold.as_deref_mut() else {
                    return Err(H3Error::QpackEncoderStreamError);
                };
                let (val_slice, n2) = enc_str!(&cur[n1..], 7, 0x80, &mut cold.enc_val_buf);
                if (first & 0x40) != 0 {
                    let idx = usize::try_from(name_index).ok().filter(|&i| i < QPACK_STATIC_LEN).ok_or(H3Error::QpackEncoderStreamError)?;
                    let f = STATIC.flags[idx];
                    self.dynamic.insert_static_name(static_pair(idx).0, val_slice, (f & SM_REG) != 0, (f & SM_KIND_MASK) == SM_KIND_PATH)?;
                } else {
                    self.dynamic.insert_from_self_inner::<false>(name_index, Some(val_slice))?;
                }
                self.wake_for_insert_count(self.dynamic.insert_count());
                pos += n1 + n2;
            } else if (first & 0x40) != 0 {
                let Some(cold) = self.cold.as_deref_mut() else {
                    return Err(H3Error::QpackEncoderStreamError);
                };
                let (name_slice, n1) = enc_str!(cur, 5, 0x20, &mut cold.enc_name_buf);
                let (val_slice, n2) = enc_str!(&cur[n1..], 7, 0x80, &mut cold.enc_val_buf);
                self.dynamic.insert_decoder(name_slice, val_slice)?;
                self.wake_for_insert_count(self.dynamic.insert_count());
                pos += n1 + n2;
            } else if (first & 0x20) != 0 {
                let (cap, n) = enc_int!(cur, 5);
                self.dynamic.set_capacity(usize::try_from(cap).map_err(|_| H3Error::QpackTableCapacityExceeded)?)?;
                pos += n;
            } else {
                let (rel_idx, n) = enc_int!(cur, 5);
                self.dynamic.insert_from_self_inner::<false>(rel_idx, None)?;
                self.wake_for_insert_count(self.dynamic.insert_count());
                pos += n;
            }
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
    fn buffer_blocked_section(&mut self, stream_id: u64, body: &[u8], full_len: usize, (ric, eff_ric, base): (u64, u64, u64), per_stream: usize, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(full_len > max_field_section_size.saturating_add(64), H3Error::FieldSectionTooLarge);
        let max_entries = usize::try_from(self.max_blocked_streams).unwrap_or(usize::MAX).saturating_mul(MAX_BLOCKED_SECTIONS_PER_STREAM);
        bail_if!(
            (per_stream == 0 && (self.blocked_stream_count as u64) >= self.max_blocked_streams)
                || per_stream >= MAX_BLOCKED_SECTIONS_PER_STREAM
                || (self.total_blocked_sections as usize) >= max_entries
                || self.blocked_bytes.saturating_add(body.len()) > self.max_blocked_bytes,
            H3Error::QpackBlockedStreamLimit
        );
        (self.blocked_bytes, self.total_blocked_sections) = (self.blocked_bytes + body.len(), self.total_blocked_sections + 1);
        let ic = self.dynamic.insert_count();
        let _ = self.cold_mut();
        if let Some(cold) = self.cold.as_deref_mut() {
            cold.blocked_by_stream.get_or_insert_with(stream_id, || BlockedStreamState { sections: VecDeque::new(), wait_ric: 0, link: IntrusiveLink::EMPTY }).sections.push_back(BlockedSection {
                required_insert_count: ric,
                wait_ric: eff_ric,
                base,
                block: body.to_vec(),
                max_field_section_size,
            });
            self.blocked_stream_count = cold.blocked_by_stream.len() as u32;
            if per_stream == 0 {
                Self::enqueue_front_waiter_in(cold, &mut self.ready_count, ic, stream_id, eff_ric);
            }
        }
        Ok(QpackDecodeStatus::Blocked { required_insert_count: eff_ric })
    }
    #[inline(never)]
    fn decode_field_section_or_block_slow(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        let prev_q = if self.blocked_stream_count != 0 { self.cold.as_deref().and_then(|c| c.blocked_by_stream.get(stream_id)).map(|st| &st.sections) } else { None };
        let (prev_ric, per_stream) = (prev_q.and_then(|q| q.back().map(|b| b.wait_ric)), prev_q.map_or(0, VecDeque::len));
        if prev_ric.is_none() {
            if self.blocked_stream_count != 0
                && let Some(ric) = self.try_decode_field_section_fast_hit(block, scratch, max_field_section_size)
            {
                return Ok(QpackDecodeStatus::Decoded(ric));
            }
            if (block[0] | block[1]) == 0 {
                return self.decode_static_body_inline(&block[2..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded);
            }
            let has_dyn_pfx = scratch.fast.as_deref().is_some_and(|f| f.pfx.valid && f.pfx.is_dyn);
            if !has_dyn_pfx && let Some(ric) = self.try_dyn_dec_cache(block, scratch, max_field_section_size) {
                return Ok(QpackDecodeStatus::Decoded(ric));
            }
            let (ric, base, body_off) = self.decode_section_prefix_unchecked(block)?;
            if ric > self.dynamic.insert_count() {
                return self.buffer_blocked_section(stream_id, &block[body_off..], block.len(), (ric, ric, base), 0, max_field_section_size);
            }
            if ric == 0 && base == 0 {
                return self.decode_static_body_inline(&block[body_off..], scratch, max_field_section_size).map(QpackDecodeStatus::Decoded);
            }
            let res = self.decode_dyn_with_prefix(block, (ric, base, body_off), has_dyn_pfx, scratch, max_field_section_size);
            if res.is_err() {
                scratch.abort_decode();
            }
            return res.map(QpackDecodeStatus::Decoded);
        }
        let (ric, base, body_off) = self.decode_section_prefix_unchecked(block)?;
        let eff_ric = ric.max(prev_ric.unwrap_or(0));
        self.buffer_blocked_section(stream_id, &block[body_off..], block.len(), (ric, eff_ric, base), per_stream, max_field_section_size)
    }
    #[doc = "Decodes a QPACK field section for `stream_id`, buffering it if blocked and enforcing blocked-stream caps in O(1)."]
    #[inline]
    pub fn decode_field_section_or_block(&mut self, stream_id: u64, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<QpackDecodeStatus, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        if self.blocked_stream_count == 0
            && let Some(ric) = self.try_decode_field_section_fast_hit(block, scratch, max_field_section_size)
        {
            return Ok(QpackDecodeStatus::Decoded(ric));
        }
        self.decode_field_section_or_block_slow(stream_id, block, scratch, max_field_section_size)
    }
    #[cold]
    #[inline(never)]
    fn decode_section_prefix_slow(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
        let (encoded_ric, n1) = decode_prefixed_int(block, 8).map_err(|_| H3Error::QpackDecompressionFailed)?;
        let ric = decode_required_insert_count(encoded_ric, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
        let rest = &block[n1..];
        let &sign_byte = rest.first().ok_or(H3Error::QpackDecompressionFailed)?;
        let (delta_base, n2) = decode_prefixed_int(rest, 7).map_err(|_| H3Error::QpackDecompressionFailed)?;
        Ok((ric, if (sign_byte & 0x80) == 0 { ric.checked_add(delta_base) } else { delta_base.checked_add(1).and_then(|d| ric.checked_sub(d)) }.ok_or(H3Error::QpackDecompressionFailed)?, n1 + n2))
    }
    #[inline(always)]
    fn decode_section_prefix_unchecked(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
        if block[0] < 0xff && block[1] < 0x7f {
            let ric = decode_required_insert_count(block[0] as u64, self.dynamic.max_capacity(), self.dynamic.insert_count())?;
            return Ok((ric, ric.checked_add(block[1] as u64).ok_or(H3Error::QpackDecompressionFailed)?, 2));
        }
        self.decode_section_prefix_slow(block)
    }
    #[inline(always)]
    fn decode_section_prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), H3Error> {
        let (ic, b0, b1) = (self.dynamic.insert_count(), block[0] as u64, block[1] as u64);
        if b0 >= 2 && b0 <= ic.saturating_add(1) && b0 < 0xff && b1 < 0x7f && ic < ((self.dynamic.max_capacity() >> 5) as u64) {
            let ric = b0 - 1;
            return Ok((ric, ric + b1, 2));
        }
        let (ric, base, pos) = self.decode_section_prefix_unchecked(block)?;
        bail_if!(ric > ic, H3Error::QpackBlockedStreamLimit);
        Ok((ric, base, pos))
    }
    #[inline(always)]
    const fn meta_to_prov_flags(meta: u32) -> u8 {
        (meta >> 28) as u8
    }
    #[inline(always)]
    fn push_packed_static(idx: usize, scratch: &mut QpackScratch) -> (usize, usize) {
        let ((off, nl, vl), sf) = (unpack_static_span(STATIC.spans[idx]), STATIC.flags[idx]);
        scratch.push_packed_pair(&STATIC_BLOB, off, nl + vl, nl, PROV_VALID_VALUE | if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (sf & SM_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 });
        (nl, vl)
    }
    #[cold]
    #[inline(never)]
    fn decode_post_base_or_dyn_literal(&self, cur: &[u8], base: u64, tracker: &mut RicTracker, scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize) -> Result<usize, H3Error> {
        let b = cur[0];
        let (is_idx, abs, n1, never_bit) = if (b & 0x40) != 0 {
            let (idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            (false, base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?, n, 0x20u8)
        } else if (b & 0x10) != 0 {
            let (post_idx, n) = decode_prefixed_int(cur, 4).map_err(Self::map_int_err)?;
            (true, base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?, n, 0)
        } else {
            let (post_idx, n) = decode_prefixed_int(cur, 3).map_err(Self::map_int_err)?;
            (false, base.checked_add(post_idx).ok_or(H3Error::QpackDecompressionFailed)?, n, 0x08u8)
        };
        let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, tracker.ric).ok_or(H3Error::QpackDecompressionFailed)?;
        tracker.record(abs);
        if is_idx {
            Self::account_size(section_size, nl, total - nl, max_size)?;
            if (meta & DYN_CAPSULE_TRUE_BIT) != 0 {
                scratch.has_capsule_protocol = true;
            }
            scratch.push_packed_pair(padded, off, total, nl, Self::meta_to_prov_flags(meta));
            Ok(n1)
        } else {
            Ok(n1
                + Self::decode_named_literal_padded(
                    padded,
                    (off, nl),
                    ((Self::meta_to_prov_flags(meta) & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)) | if (b & never_bit) != 0 { PROV_NEVER_INDEXED } else { 0 }, (meta & DYN_CAPSULE_NAME_BIT) != 0),
                    &cur[n1..],
                    scratch,
                    section_size,
                    max_size,
                )?)
        }
    }
    #[cold]
    #[inline(never)]
    fn decode_static_short_miss(&mut self, body: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        let (mut hdrs, mut mask) = ([SpanHeader { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; 8], 0u8);
        for (i, &b) in body.iter().enumerate() {
            let idx = b.wrapping_sub(0xc0) as usize;
            if idx >= 63 {
                return if max_field_section_size < FAST_STATIC_MIN_BUDGET {
                    self.decode_static_literal_slow(body, scratch, max_field_section_size)
                } else {
                    self.decode_static_literal_miss(body, scratch, max_field_section_size)
                };
            }
            hdrs[i] = unpack_static_hdr(STATIC.spans[idx]);
            mask |= (((STATIC.regular_mask_lo >> idx) & 1) as u8) << i;
        }
        scratch.static_hdrs[..body.len()].copy_from_slice(&hdrs[..body.len()]);
        scratch.invalidate_pfx();
        scratch.static_wire[..body.len()].copy_from_slice(body);
        scratch.static_block8 = if body.len() == 6 { u64::from_ne_bytes([0, 0, body[0], body[1], body[2], body[3], body[4], body[5]]) } else { 0 };
        (scratch.static_len, scratch.static_mask) = (body.len() as u8, mask);
        scratch.reset_fast_meta(false);
        Ok(0)
    }
    #[doc = "Decodes a QPACK-encoded HTTP/3 field section into `scratch`, returning `Required Insert Count`."]
    #[inline(always)]
    pub fn decode_field_section(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        self.decode_field_section_inline(block, scratch, max_field_section_size)
    }
    #[inline(always)]
    fn try_dyn_dec_cache(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Option<u64> {
        if block.len() > DYN_CACHE_WIRE_MAX {
            return None;
        }
        let secs = self.field_cache.as_deref_mut()?.sections.as_deref_mut()?;
        let (sig, wire_sig) = (self.dynamic.sig() | 1, hash_bytes_wy::<false>(block, self.dynamic.hash_seed()) | 1);
        let idx = secs.probe(wire_sig, sig, block, max_field_section_size)?;
        let sec = &secs.arena.slots[idx];
        let (d0, dl, h0, hl) = (sec.dec_off as usize, sec.dec_len as usize, sec.hdr_off as usize, sec.hdr_len as usize);
        if sec.inline_ok
            && let Some((fast, mut parts)) = scratch.fast_and_block_inline()
        {
            fast.pfx.valid = false;
            fast.last_wire_len = INVALID_WIRE_LEN;
            Self::copy_sec_slot_to_parts(&mut parts, fast, (&secs.arena.buf[d0..d0 + dl], &secs.arena.aux[h0..h0 + hl], sec.prov, sec.req));
            scratch.sync_block_prov();
            scratch.set_fast_meta(0, 0, sec.hdr_len, sec.req_valid, sec.has_capsule);
            scratch.inline_ni_mask = sec.never_indexed_mask;
            return Some(sec.ric);
        }
        Self::restore_general_section(
            &secs.arena.buf[d0..d0 + dl],
            &secs.arena.aux[h0..h0 + hl],
            (sec.prov_full, sec.never_indexed_mask, sec.req, sec.req_valid, sec.has_capsule, sec.section_size as usize),
            None,
            scratch,
        );
        Some(sec.ric)
    }
    #[inline(always)]
    fn copy_sec_slot_to_parts(parts: &mut FieldBlockInlineParts<'_>, fast: &mut FastCacheMeta, (dec, headers, prov, req): (&[u8], &[SpanHeader], u64, FastReqCache)) {
        parts.buf[..dec.len()].copy_from_slice(dec);
        parts.headers[..headers.len()].copy_from_slice(headers);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dec.len(), headers.len(), prov);
        fast.req = req;
    }
    #[cold]
    #[inline(never)]
    fn store_dec_sec_entry(
        &mut self, block: &[u8], (ric, sig, section_size, req_valid, has_cap, inline_ok, prov, prov_full, ni_mask, req): (u64, u128, usize, bool, bool, bool, u64, ValidationProvenance, u64, FastReqCache), buf: &[u8],
        hdrs: &[SpanHeader],
    ) {
        if block.is_empty() || block.len() > DYN_CACHE_WIRE_MAX || hdrs.is_empty() || hdrs.len() > DEC_SEC_HDR_MAX || buf.len() > DEC_SEC_DEC_MAX {
            return;
        }
        let seed = self.dynamic.hash_seed();
        let wire_sig = hash_bytes_wy::<false>(block, seed) | 1;
        let secs = self.field_cache.get_or_insert_with(|| FieldCache::alloc_boxed(seed)).sections_mut();
        secs.store((wire_sig, sig | 1, ric), block, buf, hdrs, (section_size, req_valid, has_cap, inline_ok, prov, prov_full, ni_mask, req));
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_dec_cache(&mut self, block: &[u8], parts: &FieldBlockInlineParts<'_>, (ric, sig, section_size, req_valid, has_cap, ni_mask, req): (u64, u128, usize, bool, bool, u64, FastReqCache)) {
        let prov = *parts.prov_packed;
        self.store_dec_sec_entry(block, (ric, sig, section_size, req_valid, has_cap, true, prov, unpack_prov16(prov), ni_mask, req), &parts.buf[..*parts.buf_len], &parts.headers[..*parts.hdr_len]);
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_dec_cache_general(&mut self, block: &[u8], ric: u64, sig: u128, section_size: usize, scratch: &QpackScratch) {
        let req = scratch.fast.as_deref().map_or(FAST_REQ_EMPTY, |f| f.req);
        self.store_dec_sec_entry(
            block,
            (ric, sig, section_size, scratch.fast_req_valid, scratch.has_capsule_protocol, false, 0, scratch.block_prov, scratch.collect_never_indexed_mask(), req),
            scratch.buffer(),
            scratch.headers(),
        );
    }
    #[inline]
    fn apply_sfx_inline(sfx: &DecodeSuffixCache, parts: &mut FieldBlockInlineParts<'_>, acc: &mut FastReqAcc, (prov, has_cap, hdr_len, buf_len, min_idx): (&mut u64, &mut bool, &mut usize, &mut usize, &mut u64)) -> bool {
        let (shl, sdl) = (sfx.hdr_len as usize, sfx.dec_len as usize);
        if *hdr_len + shl > INLINE_FAST_MAX_HDRS || *buf_len + sdl > FIELD_BLOCK_INLINE_BUF {
            return false;
        }
        let boff = *buf_len;
        parts.buf[boff..boff + sdl].copy_from_slice(&sfx.dec[..sdl]);
        let boff_u32 = boff as u32;
        for j in 0..shl {
            let h = sfx.headers[j];
            parts.headers[*hdr_len + j] = SpanHeader { name: Span { off: h.name.off + boff_u32, len: h.name.len }, value: Span { off: h.value.off + boff_u32, len: h.value.len } };
        }
        if *hdr_len < INLINE_PROV16_MAX_HDRS {
            let rem = (INLINE_PROV16_MAX_HDRS - *hdr_len).min(shl);
            let mask = ((1u64 << rem) - 1) * 0x0001_0001_0001_0001u64;
            *prov |= (sfx.prov & mask) << *hdr_len;
        }
        *has_cap |= sfx.has_cap;
        *min_idx = (*min_idx).min(sfx.min_idx);
        if sfx.req_ok {
            if (acc.state & 0xff00) == 0xff00 {
                acc.state = (acc.state & !0xff00) | (((*hdr_len).min(254) as u32) << 8);
            }
            acc.max_nl = acc.max_nl.max(sfx.max_nl as u32);
            acc.max_vl = acc.max_vl.max(sfx.max_vl as u32);
            if sfx.has_cl {
                if (acc.state & (1 << 4)) != 0 {
                    acc.state &= !(1 << 6);
                } else {
                    acc.state |= 1 << 4;
                    acc.cl_span = Span { off: (sfx.cl_rel_off as u32) + boff_u32, len: sfx.cl_len as u32 };
                }
            }
        } else {
            acc.state &= !(1 << 6);
        }
        *hdr_len += shl;
        *buf_len += sdl;
        true
    }
    #[inline(always)]
    pub(crate) fn try_decode_static_template_inline(&mut self, body: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<bool, H3Error> {
        if max_field_section_size >= FAST_STATIC_MIN_BUDGET && scratch.fast.as_deref().is_some_and(|f| f.pfx.matches_static_body(body)) {
            return match self.decode_template_hit::<false>(body, None, (0, 0, 0), scratch, max_field_section_size) {
                Ok(Some(_)) => Ok(true),
                Ok(None) => Ok(false),
                Err(e) => {
                    scratch.abort_decode();
                    Err(e)
                }
            };
        }
        Ok(false)
    }
    #[inline(always)]
    pub(crate) fn decode_static_body_inline(&mut self, body: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        let res = self.decode_static_body_inner(body, scratch, max_field_section_size);
        if res.is_err() {
            scratch.abort_decode();
        }
        res
    }
    #[inline(always)]
    fn decode_static_body_inner(&mut self, body: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        if max_field_section_size >= FAST_STATIC_MIN_BUDGET && scratch.fast.as_deref().is_some_and(|f| f.pfx.matches_static_body(body)) {
            if let Some(ric) = self.decode_template_hit::<false>(body, None, (0, 0, 0), scratch, max_field_section_size)? {
                return Ok(ric);
            }
            return self.decode_static_literal_slow(body, scratch, max_field_section_size);
        }
        if body.is_empty() {
            scratch.clear();
            return Ok(0);
        }
        if body.len() <= 8 && max_field_section_size >= 8 * MAX_STATIC_FAST_ENTRY_SIZE {
            let n = body.len();
            if (scratch.static_len as usize) == n && eq_bytes_fast(&scratch.static_wire[..n], body) {
                return Ok(0);
            }
            return self.decode_static_short_miss(body, scratch, max_field_section_size);
        }
        if max_field_section_size < FAST_STATIC_MIN_BUDGET {
            self.decode_static_literal_slow(body, scratch, max_field_section_size)
        } else {
            self.decode_static_literal_miss(body, scratch, max_field_section_size)
        }
    }
    #[inline]
    fn decode_dyn_with_prefix(&mut self, block: &[u8], (ric, base, pos): (u64, u64, usize), has_dyn_pfx: bool, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        let tail = &block[pos..];
        let sig = self.dynamic.sig();
        if has_dyn_pfx
            && !self.dynamic.is_empty()
            && !tail.is_empty()
            && max_field_section_size >= FAST_STATIC_MIN_BUDGET
            && let Some(res) = self.try_dyn_template_match(tail, (block.len() <= DYN_CACHE_WIRE_MAX).then_some(block), (sig, base, ric), scratch, max_field_section_size)?
        {
            return Ok(res);
        }
        if has_dyn_pfx && let Some(ric) = self.try_dyn_dec_cache(block, scratch, max_field_section_size) {
            return Ok(ric);
        }
        self.decode_body_with_prefix_inner(ric, base, tail, (block.len() <= DYN_CACHE_WIRE_MAX).then_some(block), scratch, max_field_section_size)
    }
    #[inline(never)]
    fn decode_field_section_slow(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        let res = self.decode_field_section_slow_inner(block, scratch, max_field_section_size);
        if res.is_err() {
            scratch.abort_decode();
        }
        res
    }
    #[inline(always)]
    fn decode_field_section_slow_inner(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        bail_if!(block.len() < 2, H3Error::QpackDecompressionFailed);
        if (block[0] | block[1]) == 0 {
            return self.decode_static_body_inner(&block[2..], scratch, max_field_section_size);
        }
        if max_field_section_size >= FAST_STATIC_MIN_BUDGET
            && let Some(fast) = scratch.fast.as_deref()
            && fast.pfx.valid
            && fast.pfx.is_dyn
            && fast.pfx.pfx_len == 2
            && fast.pfx.dyn_sig == self.dynamic.sig()
            && let pwl = fast.pfx.wire_len as usize
            && let swl = fast.pfx.sfx_wire_len()
            && block.len() >= 2 + pwl + swl
            && block[0] == fast.pfx.pfx_b0
            && block[1] == fast.pfx.pfx_b1
            && eq_bytes_fast(&block[2..2 + pwl], &fast.pfx.wire[..pwl])
            && (swl == 0 || fast.pfx.sfx.as_deref().is_some_and(|s| eq_bytes_fast(&block[block.len() - swl..], &s.wire[..swl])))
        {
            let (sig, base, ric) = (fast.pfx.dyn_sig, fast.pfx.dyn_base, fast.pfx.dyn_ric);
            if let Some(res) = self.decode_template_hit::<true>(&block[2..], (block.len() <= DYN_CACHE_WIRE_MAX).then_some(block), (sig, base, ric), scratch, max_field_section_size)? {
                return Ok(res);
            }
        }
        let has_dyn_pfx = scratch.fast.as_deref().is_some_and(|f| f.pfx.valid && f.pfx.is_dyn);
        if !has_dyn_pfx && let Some(ric) = self.try_dyn_dec_cache(block, scratch, max_field_section_size) {
            return Ok(ric);
        }
        let (ric, base, pos) = self.decode_section_prefix(block)?;
        self.decode_dyn_with_prefix(block, (ric, base, pos), has_dyn_pfx, scratch, max_field_section_size)
    }
    #[cold]
    #[inline(never)]
    fn resume_inline_bailout<const IS_DYN: bool>(
        &mut self, (tail_rem, full_wire): (&[u8], Option<&[u8]>), (sig, base, ric, min_idx): (u128, u64, u64, u64), (buf_len, hdr_i, prov, has_cap, ni_mask): (usize, usize, u64, bool, u64),
        (acc, req): (FastReqAcc, FastReqCache), scratch: &mut QpackScratch, max_field_section_size: usize,
    ) -> Result<(u64, usize, FastReqCache, bool), H3Error> {
        let section_size = buf_len + hdr_i * QPACK_ENTRY_OVERHEAD;
        bail_if!(section_size > max_field_section_size, H3Error::FieldSectionTooLarge);
        if IS_DYN && let Some((_, parts)) = scratch.fast_and_block_inline_reuse() {
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
        }
        scratch.block_prov = unpack_prov16(prov);
        scratch.reset_fast_meta(has_cap);
        scratch.inline_ni_mask = ni_mask;
        let tracker = if IS_DYN { RicTracker { ric, max_ref: if min_idx == u64::MAX { 0 } else { base - min_idx } } } else { RicTracker::new(0) };
        let (res, final_sz, req_out, req_valid) = self.decode_general(tail_rem, (if IS_DYN { base } else { 0 }, tracker, section_size), (acc, req), scratch, max_field_section_size)?;
        if IS_DYN && let Some(fw) = full_wire {
            self.admit_and_store_dyn_general(fw, res, sig, final_sz, scratch);
        }
        Ok((res, final_sz, req_out, req_valid))
    }
    #[inline(always)]
    fn try_decode_field_section_fast_hit(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Option<u64> {
        let len = block.len();
        if len != 0 {
            let is_static = scratch.fast_static_wire_len as usize == len;
            if (is_static || scratch.fast_dyn_wire_len as usize == len)
                && let Some(fast) = scratch.fast.as_deref()
                && max_field_section_size >= fast.last_section_size
                && (is_static || fast.last_dyn_sig == self.dynamic.sig())
                && fast.last_wire_eq(block)
            {
                return Some(if is_static { 0 } else { fast.last_dyn_ric });
            }
            if len == 8
                && scratch.static_len == 6
                && let Some(&b8) = block.first_chunk::<8>()
                && scratch.static_block8 == u64::from_ne_bytes(b8)
                && max_field_section_size >= 8 * MAX_STATIC_FAST_ENTRY_SIZE
            {
                return Some(0);
            }
        }
        None
    }
    #[inline(always)]
    pub(crate) fn decode_field_section_inline(&mut self, block: &[u8], scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        if let Some(ric) = self.try_decode_field_section_fast_hit(block, scratch, max_field_section_size) {
            return Ok(ric);
        }
        self.decode_field_section_slow(block, scratch, max_field_section_size)
    }
    #[inline]
    fn enrich_val_flags(dec: &[u8], raw_flags: u8, kind: u8) -> u16 {
        let (dlen, mut flags) = (dec.len(), (raw_flags & 0x07) as u16);
        if dlen > 0 {
            if kind == SM_KIND_PATH && (flags & HF_PCHAR as u16) != 0 && dec[0] == b'/' && (dlen == 1 || dec[1] != b'/') {
                flags |= HF_PATH_OK;
            } else if kind == SM_KIND_AUTHORITY && host_valid(dec) {
                flags |= HF_HOST;
            }
        }
        flags
    }
    #[inline]
    fn finalize_lit_val(val_slice: &[u8], vrf: u8, kind: u8, mut flags: u16, is_cap_name: bool) -> (u16, u8) {
        flags |= Self::enrich_val_flags(val_slice, vrf, kind) & (HF_VAL as u16 | HF_PCHAR as u16 | HF_HOST | HF_PATH_OK);
        if is_cap_name && is_capsule_protocol_true(val_slice) {
            flags |= HF_CAPSULE;
        }
        let pflags = u8::from((flags & HF_NAME as u16) != 0) | (u8::from((flags & HF_VAL as u16) != 0) << 1) | (u8::from((flags & HF_SAFE_REG_NAME) != 0) << 2) | (u8::from((flags & HF_PCHAR as u16) != 0) << 3);
        (flags, pflags)
    }
    #[inline(always)]
    fn wire_mid_eq(mid: &[u64; 4], raw: &[u8]) -> bool {
        let n = raw.len();
        let mut d = (read_u64_ne(&raw[8..]) ^ mid[0]) | (read_u64_ne(&raw[n - 16..]) ^ mid[1]);
        if n > 32 {
            d |= (read_u64_ne(&raw[16..]) ^ mid[2]) | (read_u64_ne(&raw[n - 24..]) ^ mid[3]);
        }
        d == 0
    }
    #[inline(always)]
    fn classify_raw_str_flags<const IS_NAME: bool>(raw: &[u8]) -> u8 {
        if IS_NAME {
            if is_valid_strict_header_name(raw) {
                HF_NAME
            } else {
                0
            }
        } else if raw.is_empty() || is_valid_strict_pchar(raw) {
            HF_VAL | HF_PCHAR
        } else if is_valid_strict_header_value(raw) {
            HF_VAL
        } else {
            0
        }
    }
    #[inline(always)]
    fn decode_str_into<const IS_NAME: bool>(raw: &[u8], is_huff: bool, dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Result<Option<(usize, u8)>, H3Error> {
        if !is_huff {
            if buf_len + raw.len() > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            dst[buf_len..buf_len + raw.len()].copy_from_slice(raw);
            return Ok(Some((raw.len(), Self::classify_raw_str_flags::<IS_NAME>(raw))));
        }
        if raw.is_empty() {
            return Ok(Some((0, if IS_NAME { 0 } else { HF_VAL | HF_PCHAR })));
        }
        match huffman_decode_into_slice_checked(raw, &mut dst[buf_len..FIELD_BLOCK_INLINE_BUF]) {
            Ok((dlen, rf)) => Ok(Some((dlen, rf & 0x07))),
            Err(HuffmanError::OutputTooLarge) => Ok(None),
            Err(_) => Err(H3Error::InvalidHuffman),
        }
    }
    #[inline(always)]
    fn copy_static_pair(idx: usize, dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Option<(SpanHeader, usize)> {
        let (off, nl, vl) = unpack_static_span(STATIC.spans[idx]);
        let total = nl + vl;
        if buf_len + total > FIELD_BLOCK_INLINE_BUF {
            return None;
        }
        copy_short_padded(dst, buf_len, &STATIC_BLOB, off, total);
        Some((SpanHeader { name: Span { off: buf_len as u32, len: nl as u32 }, value: Span { off: (buf_len + nl) as u32, len: vl as u32 } }, total))
    }
    #[inline(always)]
    fn decode_static_idx_fast(cur: &[u8]) -> Option<(usize, usize)> {
        let b = cur[0];
        if (b & 0x3f) < 0x3f {
            Some(((b & 0x3f) as usize, 1))
        } else if cur.len() > 1 && cur[1] < 36 {
            Some((63 + cur[1] as usize, 2))
        } else {
            None
        }
    }
    #[inline(always)]
    fn classify_lit_name(name: &[u8], nrf: u8) -> (u16, u8, bool) {
        let nlen = name.len();
        let mut fl = 0u16;
        let k = if nlen > 0 && (nrf & HF_NAME) != 0 {
            fl = HF_NAME as u16;
            let f = name[0].wrapping_sub(b'a');
            if (f >= 26 || (FORBIDDEN_FIRST & (1u32 << f)) == 0) && !(nlen == 4 && name[0] == b'h') {
                fl |= HF_SAFE_REG_NAME;
                SM_KIND_REG
            } else {
                SM_KIND_OTHER_PSEUDO
            }
        } else {
            SM_KIND_OTHER_PSEUDO
        };
        (fl, k, nlen == 16 && name == b"capsule-protocol")
    }
    #[inline(always)]
    fn commit_lit_inline(
        parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc, (prov, has_cap, hdr_i, buf_len): (&mut u64, &mut bool, &mut usize, &mut usize),
        (hdr, dlen, fl, pflags): (SpanHeader, usize, u16, u8),
    ) {
        parts.headers[*hdr_i] = hdr;
        *buf_len += dlen;
        merge_prov16(prov, pack_prov(pflags), *hdr_i);
        if (fl & HF_CAPSULE) != 0 {
            *has_cap = true;
        }
        acc.push_field::<false>(req, *hdr_i, ((fl >> KIND_SHIFT) & 0x07) as u8, hdr.name.len, hdr.value, ((fl & HF_VAL as u16) != 0, (fl & HF_HOST) != 0, (fl & HF_PATH_OK) != 0, false));
        *hdr_i += 1;
    }
    #[inline(never)]
    fn decode_literal_miss(mut cache: Option<&mut FieldCache>, cur: &[u8], dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Result<Option<DecodedLit>, H3Error> {
        let b = cur[0];
        let (name_span, vpos, mut flags, kind, dec_start, is_cap_name, never_indexed) = if (b & 0xd0) == 0x50 {
            let never_idx = (b & 0x20) != 0;
            let (idx, n1) = if (b & 0x0f) < 0x0f {
                ((b & 0x0f) as usize, 1)
            } else if 1 < cur.len() && cur[1] < 84 {
                (15 + cur[1] as usize, 2)
            } else {
                return Ok(None);
            };
            let ((off, nl, _), sf) = (unpack_static_span(STATIC.spans[idx]), STATIC.flags[idx]);
            if buf_len + nl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_padded(dst, buf_len, &STATIC_BLOB, off, nl);
            (Span { off: buf_len as u32, len: nl as u32 }, n1, if (sf & SM_REG) != 0 { HF_NAME as u16 | HF_SAFE_REG_NAME } else { 0 }, sf & SM_KIND_MASK, buf_len + nl, false, never_idx)
        } else if (b & 0xe0) == 0x20 {
            let never_idx = (b & 0x10) != 0;
            let (raw_n, n_end, is_huff) = {
                let n0 = (b & 0x07) as usize;
                if n0 < 7 {
                    let end = 1 + n0;
                    bail_if!(end > cur.len(), H3Error::QpackDecompressionFailed);
                    (&cur[1..end], end, (b & 0x08) != 0)
                } else if cur.len() > 1 && cur[1] < 0x80 {
                    let end = 9 + (cur[1] as usize);
                    bail_if!(end > cur.len(), H3Error::QpackDecompressionFailed);
                    (&cur[2..end], end, (b & 0x08) != 0)
                } else {
                    split_prefixed_string(cur, 3, 0x08).map_err(|e| map_str_err(e, H3Error::QpackDecompressionFailed))?
                }
            };
            let nwire = &cur[..n_end];
            if !never_idx
                && let Some(c) = cache.as_deref()
                && n_end <= DEC_NAME_WIRE_MAX
                && let Some(ns_arr) = c.name_slots.as_deref()
                && let ns = &ns_arr[dec_name_idx(c.seed, nwire)]
                && (ns.wire_len as usize) == n_end
                && eq_bytes_fast(&ns.wire[..n_end], nwire)
            {
                let nlen = ns.dec_len as usize;
                if buf_len + nlen > FIELD_BLOCK_INLINE_BUF {
                    return Ok(None);
                }
                dst[buf_len..buf_len + nlen].copy_from_slice(&ns.dec[..nlen]);
                (Span { off: buf_len as u32, len: nlen as u32 }, n_end, ns.flags, ns.kind, buf_len + nlen, ns.is_cap, false)
            } else {
                let Some((nlen, nrf)) = Self::decode_str_into::<true>(raw_n, is_huff, dst, buf_len)? else {
                    return Ok(None);
                };
                let (fl, k, is_cap) = Self::classify_lit_name(&dst[buf_len..buf_len + nlen], nrf);
                if !never_idx
                    && let Some(c) = cache.as_deref_mut()
                    && n_end <= DEC_NAME_WIRE_MAX
                    && nlen <= DEC_NAME_DEC_MAX
                {
                    let nidx = dec_name_idx(c.seed, nwire);
                    let ns = &mut c.name_slots_mut()[nidx];
                    (ns.wire_len, ns.dec_len, ns.kind, ns.is_cap, ns.flags) = (n_end as u8, nlen as u8, k, is_cap, fl);
                    ns.wire[..n_end].copy_from_slice(nwire);
                    ns.dec[..nlen].copy_from_slice(&dst[buf_len..buf_len + nlen]);
                }
                (Span { off: buf_len as u32, len: nlen as u32 }, n_end, fl, k, buf_len + nlen, is_cap, never_idx)
            }
        } else {
            return Err(H3Error::QpackDecompressionFailed);
        };
        let (raw_v, v_end, v_huff) = {
            let vcur = &cur[vpos..];
            let &vb = vcur.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let vl = (vb & 0x7f) as usize;
            if vl < 0x7f {
                let vend = 1 + vl;
                bail_if!(vend > vcur.len(), H3Error::QpackDecompressionFailed);
                (&vcur[1..vend], vend, (vb & 0x80) != 0)
            } else {
                split_prefixed_string(vcur, 7, 0x80).map_err(|e| map_str_err(e, H3Error::QpackDecompressionFailed))?
            }
        };
        let wlen = vpos + v_end;
        let Some((vlen, vrf)) = Self::decode_str_into::<false>(raw_v, v_huff, dst, dec_start)? else {
            return Ok(None);
        };
        let val_slice = &dst[dec_start..dec_start + vlen];
        let (flags_final, pflags) = Self::finalize_lit_val(val_slice, vrf, kind, flags, is_cap_name);
        flags = flags_final;
        let (flags_k, dtotal) = (flags | ((kind as u16) << KIND_SHIFT), (dec_start - buf_len) + vlen);
        if !never_indexed
            && let Some(c) = cache
            && (8..=FIELD_WIRE_MAX).contains(&wlen)
            && dtotal <= FIELD_DEC_MAX
            && name_span.len <= 255
            && vlen <= 255
        {
            let wire = &cur[..wlen];
            let (f8, l8) = (read_u64_ne(wire), read_u64_ne(&wire[wlen - 8..]));
            let (set_idx, tag) = field_set_and_tag(c.seed, f8, l8, wlen);
            let sbase = set_idx * FIELD_WAYS;
            let set = &mut c.slots_mut()[sbase..sbase + FIELD_WAYS];
            let victim = if let Some(i) = set.iter().position(|s| s.wire_len == 0) {
                i
            } else if let Some(i) = set.iter().position(|s| (s.flags & FL_HOT) == 0) {
                i
            } else {
                for s in set.iter_mut() {
                    s.flags &= !FL_HOT;
                }
                0
            };
            let s = &mut set[victim];
            (s.first8, s.last8, s.prov_flags, s.flags, s.wire_len, s.name_len, s.val_len, s.dec_len) = (f8, l8, pflags, flags_k, wlen as u8, name_span.len as u8, vlen as u8, dtotal as u8);
            if wlen > 16 {
                (s.mid[0], s.mid[1]) = (read_u64_ne(&wire[8..]), read_u64_ne(&wire[wlen - 16..]));
                if wlen > 32 {
                    (s.mid[2], s.mid[3]) = (read_u64_ne(&wire[16..]), read_u64_ne(&wire[wlen - 24..]));
                }
            }
            s.dec[..dtotal].copy_from_slice(&dst[buf_len..buf_len + dtotal]);
            crate::swar_set_u16x4(&mut c.tags[set_idx], victim, tag);
        }
        Ok(Some((SpanHeader { name: name_span, value: Span { off: dec_start as u32, len: vlen as u32 } }, wlen, dtotal, flags_k, pflags, never_indexed)))
    }
    #[inline(always)]
    fn probe_field_cache_len(c: &mut FieldCache, cur: &[u8], wlen: usize, dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Option<DecodedLit> {
        let (f8, l8) = (read_u64_ne(cur), read_u64_ne(&cur[wlen - 8..]));
        let (set_idx, tag) = field_set_and_tag(c.seed, f8, l8, wlen);
        let mut m = crate::swar_match_u16x4(c.tags[set_idx], tag);
        if m != 0 {
            let sbase = set_idx * FIELD_WAYS;
            while m != 0 {
                let way = (m.trailing_zeros() >> 4) as usize;
                m &= m - 1;
                let s = &mut c.slots[sbase + way];
                if ((s.first8 ^ f8) | (s.last8 ^ l8) | ((s.wire_len as usize ^ wlen) as u64)) == 0 && (wlen <= 16 || Self::wire_mid_eq(&s.mid, &cur[..wlen])) {
                    if (s.flags & FL_HOT) == 0 {
                        s.flags |= FL_HOT;
                    }
                    let (nl, vl, dlen, fl, pflags) = (s.name_len as u32, s.val_len as u32, s.dec_len as usize, s.flags, s.prov_flags);
                    if buf_len > FIELD_BLOCK_INLINE_BUF - 64 {
                        return None;
                    }
                    dst[buf_len..buf_len + 32].copy_from_slice(&s.dec[..32]);
                    if dlen > 32 {
                        dst[buf_len + 32..buf_len + 64].copy_from_slice(&s.dec[32..64]);
                    }
                    let bl = buf_len as u32;
                    return Some((SpanHeader { name: Span { off: bl, len: nl }, value: Span { off: bl + nl, len: vl } }, wlen, dlen, fl, pflags, false));
                }
            }
        }
        None
    }
    #[inline(always)]
    fn decode_literal_cached(mut cache: Option<&mut FieldCache>, cur: &[u8], dst: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], buf_len: usize) -> Result<Option<DecodedLit>, H3Error> {
        if let Some(c) = cache.as_deref_mut()
            && let Some(wlen) = literal_wire_len_fast(cur)
            && let Some(hit) = Self::probe_field_cache_len(c, cur, wlen, dst, buf_len)
        {
            return Ok(Some(hit));
        }
        Self::decode_literal_miss(cache, cur, dst, buf_len)
    }
    #[inline(always)]
    fn try_init_method_scheme(cur: &[u8], parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc) -> Option<(usize, usize, usize, u64)> {
        if let &[b0, b1, ..] = cur
            && (0xd0..=0xd5).contains(&b0)
            && (0xd6..=0xd7).contains(&b1)
        {
            let (i0, i1) = ((b0 - 0xc0) as usize, (b1 - 0xc0) as usize);
            if let Some((s0, t0)) = Self::copy_static_pair(i0, parts.buf, 0)
                && let Some((s1, t1)) = Self::copy_static_pair(i1, parts.buf, t0)
            {
                (parts.headers[0], parts.headers[1]) = (s0, s1);
                acc.init_method_scheme(req, s0, s1, i0 == 18);
                return Some((2, t0 + t1, 2, 3u64 << 16));
            }
        }
        None
    }
    #[inline]
    fn decode_static_idx_inline(cur: &[u8], parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc, (prov, hdr_len, buf_len): (&mut u64, &mut usize, &mut usize)) -> Option<usize> {
        let (idx, n) = Self::decode_static_idx_fast(cur)?;
        let (sp, total) = Self::copy_static_pair(idx, parts.buf, *buf_len)?;
        parts.headers[*hdr_len] = sp;
        *buf_len += total;
        acc.push_static(req, *hdr_len, idx == 18, sp, STATIC.flags[idx], prov);
        *hdr_len += 1;
        Some(n)
    }
    #[inline]
    fn decode_indexed_entry(&self, cur: &[u8], base: u64, tracker: &mut RicTracker, section_size: &mut usize, max_size: usize, scratch: &mut QpackScratch) -> Result<(usize, Option<usize>, u32, u8), H3Error> {
        let b = cur[0];
        let (idx, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(cur, 6).map_err(Self::map_int_err)? };
        if (b & 0x40) != 0 {
            bail_if!(idx >= QPACK_STATIC_LEN as u64, H3Error::QpackDecompressionFailed);
            let i = idx as usize;
            let (nl, vl) = Self::push_packed_static(i, scratch);
            Self::account_size(section_size, nl, vl, max_size)?;
            Ok((n, Some(i), 0, 0))
        } else {
            let abs = base.checked_sub(idx.checked_add(1).ok_or(H3Error::QpackDecompressionFailed)?).ok_or(H3Error::QpackDecompressionFailed)?;
            let (padded, off, total, nl, meta) = self.dynamic.get_padded_abs(abs, tracker.ric).ok_or(H3Error::QpackDecompressionFailed)?;
            tracker.record(abs);
            Self::account_size(section_size, nl, total - nl, max_size)?;
            let pflags = Self::meta_to_prov_flags(meta);
            scratch.push_packed_pair(padded, off, total, nl, pflags);
            Ok((n, None, meta, pflags))
        }
    }
    #[inline(always)]
    fn init_template_capture<'a>(
        wire: &[u8], parts: &mut FieldBlockInlineParts<'_>, bounds: &'a mut Option<Box<[DecodeBound]>>, req: &mut FastReqCache, pfx_valid: &mut bool,
    ) -> (&'a mut [DecodeBound], usize, usize, usize, u64, FastReqAcc) {
        let mut acc = FastReqAcc::new();
        *req = FAST_REQ_EMPTY;
        *pfx_valid = false;
        let b = FastCacheMeta::reset_bounds(bounds, acc, FAST_REQ_EMPTY);
        let (pos, buf_len, hdr_len, prov) = Self::try_init_method_scheme(wire, parts, req, &mut acc).unwrap_or((0, 0, 0, 0));
        (b, pos, buf_len, hdr_len, prov, acc)
    }
    #[inline(never)]
    fn decode_static_literal_fast(mut cache: Option<&mut FieldCache>, fast: &mut FastCacheMeta, parts: &mut FieldBlockInlineParts<'_>, body: &[u8]) -> Result<StaticLitFastResult, H3Error> {
        let (bounds, pos, mut buf_len, mut hdr_len, mut prov, mut acc) = Self::init_template_capture(body, parts, &mut fast.bounds, &mut fast.req, &mut fast.pfx.valid);
        let (mut cur, mut has_cap, mut ni_mask) = (&body[pos..], false, 0u64);
        macro_rules! bail_resume {
            () => {{
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_len, prov);
                return Ok((Some((body.len() - cur.len(), acc)), false, has_cap, prov, ni_mask));
            }};
        }
        while let Some(&b) = cur.first() {
            if hdr_len >= INLINE_FAST_MAX_HDRS {
                bail_resume!();
            }
            bounds[hdr_len] = ((body.len() - cur.len()) as u16, buf_len as u16, prov, has_cap, u64::MAX, acc, fast.req);
            if (b & 0xc0) == 0xc0 {
                let Some(n) = Self::decode_static_idx_inline(cur, parts, &mut fast.req, &mut acc, (&mut prov, &mut hdr_len, &mut buf_len)) else {
                    bail_resume!();
                };
                cur = &cur[n..];
                continue;
            }
            let Some((hdr, wlen, dlen, fl, pflags, never_idx)) = Self::decode_literal_cached(cache.as_deref_mut(), cur, parts.buf, buf_len)? else {
                bail_resume!();
            };
            if never_idx {
                ni_mask |= 1u64 << hdr_len;
            }
            Self::commit_lit_inline(parts, &mut fast.req, &mut acc, (&mut prov, &mut has_cap, &mut hdr_len, &mut buf_len), (hdr, dlen, fl, pflags));
            cur = &cur[wlen..];
        }
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_len, prov);
        let req_valid = acc.finish(&mut fast.req, &parts.buf[..buf_len], hdr_len);
        if hdr_len <= INLINE_FAST_MAX_HDRS && ni_mask == 0 {
            bounds[hdr_len] = (body.len() as u16, buf_len as u16, prov, has_cap, u64::MAX, acc, fast.req);
            fast.pfx.save_template((body, None), parts, (false, hdr_len, buf_len, prov, req_valid, fast.req), (0, 0, 0), bounds, &[u64::MAX; INLINE_FAST_MAX_HDRS]);
        }
        Ok((None, req_valid, has_cap, prov, ni_mask))
    }
    #[cold]
    #[inline(never)]
    fn restore_general_section(
        dec: &[u8], hdrs: &[SpanHeader], (p, ni, req, req_valid, has_capsule, section_size): (ValidationProvenance, u64, FastReqCache, bool, bool, usize), static_body: Option<&[u8]>, scratch: &mut QpackScratch,
    ) {
        scratch.clear();
        let b = scratch.block_mut();
        let _ = b.append_bytes(dec);
        for (i, &h) in hdrs.iter().enumerate() {
            let bit = 1u64 << i;
            let flags = if (p.valid_name & bit) != 0 { PROV_VALID_NAME } else { 0 }
                | if (p.valid_value & bit) != 0 { PROV_VALID_VALUE } else { 0 }
                | if (p.non_forbidden & bit) != 0 { PROV_NON_FORBIDDEN } else { 0 }
                | if (p.valid_pchar & bit) != 0 { PROV_VALID_PCHAR } else { 0 }
                | if (ni & bit) != 0 { PROV_NEVER_INDEXED } else { 0 };
            b.push_span_header_flags(h, flags);
        }
        scratch.block_prov = p;
        let fast = scratch.fast_mut();
        fast.pfx.valid = false;
        fast.req = req;
        let swl = if let Some(body) = static_body {
            fast.set_last_static_wire(body, section_size);
            if body.len() > 8 && !hdrs.is_empty() {
                (body.len() + 2) as u16
            } else {
                0
            }
        } else {
            fast.last_wire_len = INVALID_WIRE_LEN;
            0
        };
        scratch.set_fast_meta(swl, 0, hdrs.len() as u8, req_valid, has_capsule);
        scratch.inline_ni_mask = ni;
    }
    #[cold]
    #[inline(never)]
    fn restore_dec_sec_general(sec_cache: &DecSecCache, idx: usize, body: &[u8], scratch: &mut QpackScratch) {
        let slot = &sec_cache.arena.slots[idx];
        let (d0, dl) = (slot.dec_off as usize, slot.dec_len as usize);
        let (h0, hl) = (slot.hdr_off as usize, slot.hdr_len as usize);
        Self::restore_general_section(
            &sec_cache.arena.buf[d0..d0 + dl],
            &sec_cache.arena.aux[h0..h0 + hl],
            (slot.prov_full, slot.never_indexed_mask, slot.req, slot.req_valid, slot.has_capsule, slot.section_size as usize),
            Some(body),
            scratch,
        );
    }
    #[cold]
    #[inline(never)]
    fn cache_general_static_section(&mut self, body: &[u8], final_sz: usize, (req, req_valid): (FastReqCache, bool), scratch: &mut QpackScratch) {
        if body.len() < 8 || body.len() > DEC_SEC_WIRE_MAX || scratch.is_empty() || scratch.len() > DEC_SEC_HDR_MAX || scratch.buffer().len() > DEC_SEC_DEC_MAX {
            return;
        }
        let seed = self.dynamic.hash_seed();
        let body_sig = hash_bytes_wy::<false>(body, seed) | 1;
        let ni_mask = scratch.collect_never_indexed_mask();
        let c = self.field_cache.get_or_insert_with(|| FieldCache::alloc_boxed(seed));
        c.sections_mut().store((body_sig, 0, 0), body, scratch.buffer(), scratch.headers(), (final_sz, req_valid, scratch.has_capsule_protocol, false, 0, scratch.block_prov, ni_mask, req));
        let fast = scratch.fast_mut();
        fast.pfx.valid = false;
        fast.req = req;
        fast.set_last_static_wire(body, final_sz);
        scratch.fast_static_wire_len = if body.len() > 8 { (body.len() + 2) as u16 } else { 0 };
        scratch.fast_hdr_len = scratch.len() as u8;
        scratch.fast_req_valid = req_valid;
        scratch.conn_req_ok = false;
    }
    #[cold]
    #[inline(never)]
    fn decode_static_literal_slow(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
        scratch.clear();
        let (ric, final_sz, req, req_valid) = self.decode_general(body, (0, RicTracker::new(0), 0), (FastReqAcc::new(), FAST_REQ_EMPTY), scratch, max_size)?;
        self.cache_general_static_section(body, final_sz, (req, req_valid), scratch);
        Ok(ric)
    }
    #[inline(never)]
    fn decode_static_literal_miss(&mut self, body: &[u8], scratch: &mut QpackScratch, max_size: usize) -> Result<u64, H3Error> {
        scratch.reset_fast_meta(false);
        let first_lit = self.field_cache.is_none() && !self.lit_decode_seen;
        let seed = self.dynamic.hash_seed();
        let body_sig = if (8..=DEC_SEC_WIRE_MAX).contains(&body.len()) { hash_bytes_wy::<false>(body, seed) | 1 } else { 0 };
        if body_sig != 0
            && let Some(c) = self.field_cache.as_deref_mut()
            && let Some(secs) = c.sections.as_deref_mut()
            && let Some(idx) = secs.probe(body_sig, 0, body, max_size)
        {
            let slot = &secs.arena.slots[idx];
            if slot.inline_ok
                && let Some((fast, mut parts)) = scratch.fast_and_block_inline()
            {
                fast.pfx.valid = false;
                let (d0, dl, h0, hl) = (slot.dec_off as usize, slot.dec_len as usize, slot.hdr_off as usize, slot.hdr_len as usize);
                Self::copy_sec_slot_to_parts(&mut parts, fast, (&secs.arena.buf[d0..d0 + dl], &secs.arena.aux[h0..h0 + hl], slot.prov, slot.req));
                fast.set_last_static_wire(body, slot.section_size as usize);
                let (shl, srv, scap) = (slot.hdr_len, slot.req_valid, slot.has_capsule);
                scratch.sync_block_prov();
                (scratch.fast_static_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid, scratch.has_capsule_protocol, scratch.conn_req_ok, scratch.inline_ni_mask) =
                    (if body.len() > 8 && hl != 0 { (body.len() + 2) as u16 } else { 0 }, shl, srv, scap, false, slot.never_indexed_mask);
                return Ok(0);
            }
            Self::restore_dec_sec_general(secs, idx, body, scratch);
            return Ok(0);
        }
        let Some((fast, mut parts)) = scratch.fast_and_block_inline() else {
            return self.decode_static_literal_slow(body, scratch, max_size);
        };
        let mut cache = if first_lit {
            self.lit_decode_seen = true;
            None
        } else {
            Some(&mut **self.field_cache.get_or_insert_with(|| FieldCache::alloc_boxed(seed)))
        };
        let (bail_consumed, req_valid, has_cap, prov, ni_mask) = Self::decode_static_literal_fast(cache.as_deref_mut(), fast, &mut parts, body)?;
        if let Some((consumed, acc)) = bail_consumed {
            let (hl, bl, req_snap) = (*parts.hdr_len, *parts.buf_len, fast.req);
            if hl == 0 {
                return self.decode_static_literal_slow(body, scratch, max_size);
            }
            let (_, final_sz, req, req_valid) = self.resume_inline_bailout::<false>((&body[consumed..], None), (0, 0, 0, u64::MAX), (bl, hl, prov, has_cap, ni_mask), (acc, req_snap), scratch, max_size)?;
            self.cache_general_static_section(body, final_sz, (req, req_valid), scratch);
            Ok(0)
        } else {
            let (hl_usize, pr, dl) = (*parts.hdr_len, *parts.prov_packed, *parts.buf_len);
            let sec_sz = dl + hl_usize * QPACK_ENTRY_OVERHEAD;
            bail_if!(sec_sz > max_size, H3Error::FieldSectionTooLarge);
            let hl = hl_usize as u8;
            let prov_full = unpack_prov16(prov);
            let swl = if body.len() <= DEC_SEC_WIRE_MAX && hl_usize <= INLINE_FAST_MAX_HDRS {
                fast.set_last_static_wire(body, sec_sz);
                if let Some(c) = cache
                    && body_sig != 0
                    && dl <= DEC_SEC_DEC_MAX
                {
                    c.sections_mut().store((body_sig, 0, 0), body, &parts.buf[..dl], &parts.headers[..hl_usize], (sec_sz, req_valid, has_cap, true, pr, prov_full, ni_mask, fast.req));
                }
                if body.len() > 8 && hl != 0 {
                    (body.len() + 2) as u16
                } else {
                    0
                }
            } else {
                fast.last_wire_len = INVALID_WIRE_LEN;
                0
            };
            scratch.block_prov = prov_full;
            (scratch.fast_static_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid, scratch.has_capsule_protocol, scratch.conn_req_ok, scratch.inline_ni_mask) = (swl, hl, req_valid, has_cap, false, ni_mask);
            Ok(0)
        }
    }
    #[inline(always)]
    fn lookup_dyn_entry_inline(&self, (base, ric): (u64, u64), idx_u64: u64) -> Result<(usize, usize, usize, u32, &[u8]), H3Error> {
        let dropped = self.dynamic.dropped_count();
        let (entries, dyn_padded, head, _) = self.dynamic.arena.ring_parts();
        let (ring_mask, valid_lo, valid_span, ring_base) =
            (entries.len().wrapping_sub(1), base.saturating_sub(base.min(ric)), base.min(ric).saturating_sub(dropped), head.wrapping_add(base.wrapping_sub(1).wrapping_sub(dropped) as usize));
        bail_if!(idx_u64.wrapping_sub(valid_lo) >= valid_span, H3Error::QpackDecompressionFailed);
        let e = entries[ring_base.wrapping_sub(idx_u64 as usize) & ring_mask];
        Ok((e.off as usize, e.name_len as usize, e.val_len as usize, e.meta, dyn_padded))
    }
    #[inline(always)]
    fn decode_dyn_idx_inline(
        &self, cur: &[u8], (base, ric): (u64, u64), parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc,
        (prov, has_cap, hdr_i, buf_len, min_idx): (&mut u64, &mut bool, &mut usize, &mut usize, &mut u64),
    ) -> Result<Option<(usize, u64)>, H3Error> {
        let b = cur[0];
        let (idx_u64, n) = if (b & 0x3f) < 0x3f { ((b & 0x3f) as u64, 1) } else { decode_prefixed_int(cur, 6).map_err(Self::map_int_err)? };
        let (off, nl, vl, meta, dyn_padded) = self.lookup_dyn_entry_inline((base, ric), idx_u64)?;
        let total = nl + vl;
        if *buf_len + total > FIELD_BLOCK_INLINE_BUF {
            return Ok(None);
        }
        *min_idx = (*min_idx).min(idx_u64);
        copy_short_padded(parts.buf, *buf_len, dyn_padded, off, total);
        let vspan = Span { off: (*buf_len + nl) as u32, len: vl as u32 };
        parts.headers[*hdr_i] = SpanHeader { name: Span { off: *buf_len as u32, len: nl as u32 }, value: vspan };
        merge_prov16(prov, pack_prov((meta >> 28) as u8), *hdr_i);
        if (meta & DYN_CAPSULE_TRUE_BIT) != 0 {
            *has_cap = true;
        }
        *buf_len += total;
        acc.push_field::<true>(req, *hdr_i, ((meta & DYN_KIND_MASK) >> DYN_KIND_SHIFT) as u8, nl as u32, vspan, (true, (meta & DYN_HOST_VALID_BIT) != 0, (meta & DYN_PATH_OK_BIT) != 0, (meta & DYN_IS_HEAD_BIT) != 0));
        *hdr_i += 1;
        Ok(Some((n, idx_u64)))
    }
    #[inline(never)]
    fn decode_dyn_nameref_inline(
        &self, cur: &[u8], (base, ric): (u64, u64), parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc,
        (prov, has_cap, hdr_i, buf_len, min_idx): (&mut u64, &mut bool, &mut usize, &mut usize, &mut u64),
    ) -> Result<Option<(usize, u64)>, H3Error> {
        let b = cur[0];
        let (idx_u64, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(cur, 4).map_err(Self::map_int_err)? };
        let (off, nl, _, meta, dyn_padded) = self.lookup_dyn_entry_inline((base, ric), idx_u64)?;
        if *buf_len + nl > FIELD_BLOCK_INLINE_BUF {
            return Ok(None);
        }
        let (raw_v, v_end, v_huff) = {
            let vcur = &cur[n1..];
            let &vb = vcur.first().ok_or(H3Error::QpackDecompressionFailed)?;
            let vl = (vb & 0x7f) as usize;
            if vl < 0x7f {
                let vend = 1 + vl;
                bail_if!(vend > vcur.len(), H3Error::QpackDecompressionFailed);
                (&vcur[1..vend], vend, (vb & 0x80) != 0)
            } else {
                split_prefixed_string(vcur, 7, 0x80).map_err(|err| map_str_err(err, H3Error::QpackDecompressionFailed))?
            }
        };
        copy_short_padded(parts.buf, *buf_len, dyn_padded, off, nl);
        let Some((vlen, vrf)) = Self::decode_str_into::<false>(raw_v, v_huff, parts.buf, *buf_len + nl)? else {
            return Ok(None);
        };
        *min_idx = (*min_idx).min(idx_u64);
        let dyn_kind = ((meta & DYN_KIND_MASK) >> DYN_KIND_SHIFT) as u8;
        let val_slice = &parts.buf[*buf_len + nl..*buf_len + nl + vlen];
        if (meta & DYN_CAPSULE_NAME_BIT) != 0 && is_capsule_protocol_true(val_slice) {
            *has_cap = true;
        }
        let vflags = Self::enrich_val_flags(val_slice, vrf, dyn_kind);
        let name_safe = (meta & (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT)) == (SAFE_STATIC_NAME_BIT | SAFE_NON_FORBIDDEN_BIT);
        let pbits =
            u64::from((meta & SAFE_STATIC_NAME_BIT) != 0) | (u64::from((vflags & HF_VAL as u16) != 0) << 16) | (u64::from((meta & SAFE_NON_FORBIDDEN_BIT) != 0) << 32) | (u64::from((vflags & HF_PCHAR as u16) != 0) << 48);
        let vspan = Span { off: (*buf_len + nl) as u32, len: vlen as u32 };
        parts.headers[*hdr_i] = SpanHeader { name: Span { off: *buf_len as u32, len: nl as u32 }, value: vspan };
        merge_prov16(prov, pbits, *hdr_i);
        *buf_len += nl + vlen;
        acc.push_field::<false>(req, *hdr_i, if name_safe && dyn_kind == SM_KIND_REG { SM_KIND_REG } else { SM_KIND_OTHER_PSEUDO }, nl as u32, vspan, ((vflags & HF_VAL as u16) != 0, false, false, false));
        *hdr_i += 1;
        Ok(Some((n1 + v_end, idx_u64)))
    }
    #[inline]
    fn decode_dyn_step_inline(
        &mut self, cur: &[u8], (base, ric): (u64, u64), parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: &mut FastReqAcc,
        (prov, has_cap, hdr_i, buf_len, min_idx, ni_mask): (&mut u64, &mut bool, &mut usize, &mut usize, &mut u64, &mut u64),
    ) -> Result<Option<(usize, Option<u64>)>, H3Error> {
        let b = cur[0];
        if (b & 0x80) != 0 {
            if (b & 0x40) != 0 {
                Ok(Self::decode_static_idx_inline(cur, parts, req, acc, (prov, hdr_i, buf_len)).map(|n| (n, None)))
            } else {
                Ok(self.decode_dyn_idx_inline(cur, (base, ric), parts, req, acc, (prov, has_cap, hdr_i, buf_len, min_idx))?.map(|(n, i)| (n, Some(i))))
            }
        } else if (b & 0x50) == 0x50 || (b & 0xe0) == 0x20 {
            let seed = self.dynamic.hash_seed();
            let cache = self.field_cache.get_or_insert_with(|| FieldCache::alloc_boxed(seed));
            let Some((hdr, wlen, dtotal, fl, pflags, never_idx)) = Self::decode_literal_cached(Some(cache), cur, parts.buf, *buf_len)? else {
                return Ok(None);
            };
            if never_idx {
                *ni_mask |= 1u64 << *hdr_i;
            }
            Self::commit_lit_inline(parts, req, acc, (prov, has_cap, hdr_i, buf_len), (hdr, dtotal, fl, pflags));
            Ok(Some((wlen, None)))
        } else if (b & 0x50) == 0x40 {
            let never_idx = (b & 0x20) != 0;
            let idx_before = *hdr_i;
            let res = self.decode_dyn_nameref_inline(cur, (base, ric), parts, req, acc, (prov, has_cap, hdr_i, buf_len, min_idx))?;
            if let Some((n, i)) = res {
                if never_idx {
                    *ni_mask |= 1u64 << idx_before;
                }
                Ok(Some((n, Some(i))))
            } else {
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }
    #[inline(always)]
    fn finalize_dyn_inline_parts(
        (base, ric, min_idx): (u64, u64, u64), (buf_len, hdr_i, prov): (usize, usize, u64), parts: &mut FieldBlockInlineParts<'_>, req: &mut FastReqCache, acc: FastReqAcc, max_field_section_size: usize,
    ) -> Result<(usize, bool), H3Error> {
        bail_if!(if min_idx == u64::MAX { 0 } else { base - min_idx } != ric, H3Error::QpackDecompressionFailed);
        let section_size = buf_len + hdr_i * QPACK_ENTRY_OVERHEAD;
        bail_if!(section_size > max_field_section_size, H3Error::FieldSectionTooLarge);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
        let valid = acc.finish(req, &parts.buf[..buf_len], hdr_i);
        Ok((section_size, valid))
    }
    #[inline(never)]
    fn decode_template_loop_slow<const IS_DYN: bool>(
        &mut self, tail: &[u8], (mut pos, loop_end): (usize, usize), (base, ric): (u64, u64), (parts, req, acc): (&mut FieldBlockInlineParts<'_>, &mut FastReqCache, &mut FastReqAcc),
        (prov, has_cap, hdr_i, buf_len, min_idx, ni_mask): (&mut u64, &mut bool, &mut usize, &mut usize, &mut u64, &mut u64),
    ) -> Result<usize, H3Error> {
        while pos < loop_end && *hdr_i < INLINE_FAST_MAX_HDRS {
            if IS_DYN {
                let Some((n, _)) = self.decode_dyn_step_inline(&tail[pos..], (base, ric), parts, req, acc, (prov, has_cap, hdr_i, buf_len, min_idx, ni_mask))? else {
                    break;
                };
                pos += n;
            } else {
                let cur = &tail[pos..loop_end];
                if (cur[0] & 0xc0) == 0xc0 {
                    let Some(n) = Self::decode_static_idx_inline(cur, parts, req, acc, (prov, hdr_i, buf_len)) else {
                        break;
                    };
                    pos += n;
                } else {
                    let seed = self.dynamic.hash_seed();
                    let cache = self.field_cache.get_or_insert_with(|| FieldCache::alloc_boxed(seed));
                    let Some((hdr, wlen, dlen, fl, pflags, never_idx)) = Self::decode_literal_cached(Some(cache), cur, parts.buf, *buf_len)? else {
                        break;
                    };
                    if never_idx {
                        *ni_mask |= 1u64 << *hdr_i;
                    }
                    Self::commit_lit_inline(parts, req, acc, (prov, has_cap, hdr_i, buf_len), (hdr, dlen, fl, pflags));
                    pos += wlen;
                }
            }
        }
        Ok(pos)
    }
    #[inline]
    fn decode_template_hit<const IS_DYN: bool>(
        &mut self, tail: &[u8], full_wire: Option<&[u8]>, (sig, base, ric): (u128, u64, u64), scratch: &mut QpackScratch, max_field_section_size: usize,
    ) -> Result<Option<u64>, H3Error> {
        if let Some(cache) = self.field_cache.as_deref_mut()
            && let Some((fast, mut parts)) = scratch.fast_and_block_inline_reuse()
            && fast.pfx.sfx_wire_len() == 0
        {
            let pwl = fast.pfx.wire_len as usize;
            let cur = &tail[pwl..];
            let mut hdr_i = fast.pfx.hdr_len as usize;
            if (8..=FIELD_WIRE_MAX).contains(&cur.len())
                && hdr_i < INLINE_FAST_MAX_HDRS
                && {
                    let b = cur[0];
                    (b & 0xd0) == 0x50 || (b & 0xe0) == 0x20
                }
                && let Some((hdr, _wlen, dtotal, fl, pflags, false)) = Self::probe_field_cache_len(cache, cur, cur.len(), parts.buf, fast.pfx.buf_len as usize)
            {
                let (mut buf_len, mut prov, mut has_cap) = (fast.pfx.buf_len as usize, fast.pfx.prov, fast.pfx.has_cap);
                let fast_reg = fast.pfx.req_fin_valid && ((fl >> KIND_SHIFT) & 0x07) == SM_KIND_REG as u16 && (fl & (HF_VAL as u16 | HF_CAPSULE)) == HF_VAL as u16;
                let valid = if fast_reg {
                    parts.headers[hdr_i] = hdr;
                    buf_len += dtotal;
                    merge_prov16(&mut prov, pack_prov(pflags), hdr_i);
                    hdr_i += 1;
                    if IS_DYN && if fast.pfx.min_idx == u64::MAX { 0 } else { base - fast.pfx.min_idx } != ric {
                        fast.pfx.valid = false;
                        return Err(H3Error::QpackDecompressionFailed);
                    }
                    if buf_len + hdr_i * QPACK_ENTRY_OVERHEAD > max_field_section_size {
                        fast.pfx.valid = false;
                        return Err(H3Error::FieldSectionTooLarge);
                    }
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
                    let mut req = fast.pfx.req_fin;
                    req.max_name_len = req.max_name_len.max(hdr.name.len.min(u16::MAX as u32) as u16);
                    req.max_val_bound = req.max_val_bound.max(hdr.value.len.min(u16::MAX as u32) as u16);
                    fast.req = req;
                    true
                } else {
                    let mut acc = fast.pfx.acc;
                    fast.req = fast.pfx.req;
                    Self::commit_lit_inline(&mut parts, &mut fast.req, &mut acc, (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len), (hdr, dtotal, fl, pflags));
                    if IS_DYN {
                        match Self::finalize_dyn_inline_parts((base, ric, fast.pfx.min_idx), (buf_len, hdr_i, prov), &mut parts, &mut fast.req, acc, max_field_section_size) {
                            Ok((_, v)) => v,
                            Err(e) => {
                                fast.pfx.valid = false;
                                return Err(e);
                            }
                        }
                    } else if buf_len + hdr_i * QPACK_ENTRY_OVERHEAD > max_field_section_size {
                        fast.pfx.valid = false;
                        return Err(H3Error::FieldSectionTooLarge);
                    } else {
                        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
                        acc.finish(&mut fast.req, &parts.buf[..buf_len], hdr_i)
                    }
                };
                fast.last_wire_len = INVALID_WIRE_LEN;
                scratch.block_prov = unpack_prov16(prov);
                scratch.set_fast_meta(0, 0, hdr_i as u8, valid, has_cap);
                scratch.inline_ni_mask = 0;
                return Ok(Some(if IS_DYN { ric } else { 0 }));
            }
        }
        self.decode_template_hit_slow::<IS_DYN>(tail, full_wire, (sig, base, ric), scratch, max_field_section_size)
    }
    #[inline(never)]
    fn decode_template_hit_slow<const IS_DYN: bool>(
        &mut self, tail: &[u8], full_wire: Option<&[u8]>, (sig, base, ric): (u128, u64, u64), scratch: &mut QpackScratch, max_field_section_size: usize,
    ) -> Result<Option<u64>, H3Error> {
        let Some((fast, mut parts)) = scratch.fast_and_block_inline_reuse() else {
            return Ok(None);
        };
        let (pwl, swl) = (fast.pfx.wire_len as usize, fast.pfx.sfx_wire_len());
        let (mut pos, mut buf_len, mut hdr_i, mut prov, mut has_cap, mut min_idx, mut acc) = (pwl, fast.pfx.buf_len as usize, fast.pfx.hdr_len as usize, fast.pfx.prov, fast.pfx.has_cap, fast.pfx.min_idx, fast.pfx.acc);
        let mut ni_mask = 0u64;
        fast.req = fast.pfx.req;
        if !IS_DYN && !self.lit_decode_seen {
            self.lit_decode_seen = true;
        }
        let loop_end = tail.len() - swl;
        if pos < loop_end && hdr_i < INLINE_FAST_MAX_HDRS {
            let cur = &tail[pos..loop_end];
            let b = cur[0];
            if (b & 0xd0) == 0x50 || (b & 0xe0) == 0x20 {
                let cache = match self.field_cache {
                    Some(ref mut c) => c,
                    None => {
                        let seed = self.dynamic.hash_seed();
                        self.field_cache.insert(FieldCache::alloc_boxed(seed))
                    }
                };
                let lit_hit = if (8..=FIELD_WIRE_MAX).contains(&cur.len())
                    && let Some(hit) = Self::probe_field_cache_len(cache, cur, cur.len(), parts.buf, buf_len)
                {
                    Some(hit)
                } else {
                    Self::decode_literal_cached(Some(cache), cur, parts.buf, buf_len)?
                };
                if let Some((hdr, wlen, dtotal, fl, pflags, never_idx)) = lit_hit {
                    if never_idx {
                        ni_mask |= 1u64 << hdr_i;
                    }
                    Self::commit_lit_inline(&mut parts, &mut fast.req, &mut acc, (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len), (hdr, dtotal, fl, pflags));
                    pos += wlen;
                }
            } else if IS_DYN && (b & 0xd0) == 0x40 {
                let never_idx = (b & 0x20) != 0;
                let idx_before = hdr_i;
                if let Some((n, _)) = self.decode_dyn_nameref_inline(cur, (base, ric), &mut parts, &mut fast.req, &mut acc, (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len, &mut min_idx))? {
                    if never_idx {
                        ni_mask |= 1u64 << idx_before;
                    }
                    pos += n;
                }
            }
        }
        if pos < loop_end && hdr_i < INLINE_FAST_MAX_HDRS {
            pos = self.decode_template_loop_slow::<IS_DYN>(tail, (pos, loop_end), (base, ric), (&mut parts, &mut fast.req, &mut acc), (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len, &mut min_idx, &mut ni_mask))?;
        }
        let sfx_ok = if pos == loop_end && swl > 0 {
            if let Some(sfx) = fast.pfx.sfx.as_deref()
                && Self::apply_sfx_inline(sfx, &mut parts, &mut acc, (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len, &mut min_idx))
            {
                pos = tail.len();
                true
            } else {
                false
            }
        } else {
            true
        };
        if pos == tail.len() && sfx_ok {
            let valid = match if IS_DYN {
                Self::finalize_dyn_inline_parts((base, ric, min_idx), (buf_len, hdr_i, prov), &mut parts, &mut fast.req, acc, max_field_section_size).map(|(_, v)| v)
            } else if buf_len + hdr_i * QPACK_ENTRY_OVERHEAD > max_field_section_size {
                Err(H3Error::FieldSectionTooLarge)
            } else {
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
                Ok(acc.finish(&mut fast.req, &parts.buf[..buf_len], hdr_i))
            } {
                Ok(v) => v,
                Err(e) => {
                    fast.pfx.valid = false;
                    return Err(e);
                }
            };
            fast.last_wire_len = INVALID_WIRE_LEN;
            scratch.block_prov = unpack_prov16(prov);
            scratch.set_fast_meta(0, 0, hdr_i as u8, valid, has_cap);
            scratch.inline_ni_mask = ni_mask;
            return Ok(Some(if IS_DYN { ric } else { 0 }));
        }
        fast.pfx.valid = false;
        if hdr_i > 0 {
            let req_snap = fast.req;
            if !IS_DYN {
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (buf_len, hdr_i, prov);
            }
            return self
                .resume_inline_bailout::<IS_DYN>((&tail[pos..], full_wire), (sig, base, ric, min_idx), (buf_len, hdr_i, prov, has_cap, ni_mask), (acc, req_snap), scratch, max_field_section_size)
                .map(|(r, _, _, _)| Some(r));
        }
        Ok(None)
    }
    #[inline(always)]
    fn try_dyn_template_match(&mut self, tail: &[u8], full_wire: Option<&[u8]>, (sig, base, ric): (u128, u64, u64), scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<Option<u64>, H3Error> {
        let Some(fast) = scratch.fast.as_deref() else {
            return Ok(None);
        };
        if !fast.pfx.valid || !fast.pfx.is_dyn || fast.pfx.dyn_sig != sig || fast.pfx.dyn_base != base || fast.pfx.dyn_ric != ric {
            return Ok(None);
        }
        let (pwl, cur_swl) = (fast.pfx.wire_len as usize, fast.pfx.sfx_wire_len());
        if tail.len() < pwl + cur_swl || !FastCacheMeta::eq_wire_eqlen(&tail[..pwl], &fast.pfx.wire[..pwl]) {
            return Ok(None);
        }
        if cur_swl > 0 && !fast.pfx.sfx.as_deref().is_some_and(|s| FastCacheMeta::eq_wire_eqlen(&tail[tail.len() - cur_swl..], &s.wire[..cur_swl])) {
            return Ok(None);
        }
        self.decode_template_hit::<true>(tail, full_wire, (sig, base, ric), scratch, max_field_section_size)
    }
    #[inline(never)]
    fn decode_body_with_prefix_inner(&mut self, ric: u64, base: u64, tail: &[u8], full_wire: Option<&[u8]>, scratch: &mut QpackScratch, max_field_section_size: usize) -> Result<u64, H3Error> {
        bail_if!(ric > self.dynamic.insert_count(), H3Error::QpackBlockedStreamLimit);
        let sig = self.dynamic.sig();
        if !self.dynamic.is_empty() && !tail.is_empty() && max_field_section_size >= FAST_STATIC_MIN_BUDGET {
            if let Some(res) = self.try_dyn_template_match(tail, full_wire, (sig, base, ric), scratch, max_field_section_size)? {
                return Ok(res);
            }
            scratch.reset_fast_meta(false);
            if let Some((fast, mut parts)) = scratch.fast_and_block_inline() {
                let (mut min_idx, mut has_cap, mut ni_mask) = (u64::MAX, false, 0u64);
                let (bounds, mut pos, mut buf_len, mut hdr_i, mut prov, mut acc) = Self::init_template_capture(tail, &mut parts, &mut fast.bounds, &mut fast.req, &mut fast.pfx.valid);
                let mut hdr_dyn_idx = [u64::MAX; INLINE_FAST_MAX_HDRS];
                while pos < tail.len() && hdr_i < INLINE_FAST_MAX_HDRS {
                    let cur_i = hdr_i;
                    bounds[cur_i] = (pos as u16, buf_len as u16, prov, has_cap, min_idx, acc, fast.req);
                    let Some((n, dyn_idx)) =
                        self.decode_dyn_step_inline(&tail[pos..], (base, ric), &mut parts, &mut fast.req, &mut acc, (&mut prov, &mut has_cap, &mut hdr_i, &mut buf_len, &mut min_idx, &mut ni_mask))?
                    else {
                        break;
                    };
                    if let Some(idx_u64) = dyn_idx {
                        hdr_dyn_idx[cur_i] = idx_u64;
                    }
                    pos += n;
                }
                if pos == tail.len() {
                    let (section_size, valid) = Self::finalize_dyn_inline_parts((base, ric, min_idx), (buf_len, hdr_i, prov), &mut parts, &mut fast.req, acc, max_field_section_size)?;
                    let req_copy = fast.req;
                    if hdr_i <= INLINE_FAST_MAX_HDRS && ni_mask == 0 {
                        bounds[hdr_i] = (tail.len() as u16, buf_len as u16, prov, has_cap, min_idx, acc, req_copy);
                        fast.pfx.save_template((tail, full_wire), &parts, (true, hdr_i, buf_len, prov, valid, req_copy), (sig, base, ric), bounds, &hdr_dyn_idx);
                    }
                    let is_dyn_cached = Self::admit_dyn_wire_into_fast(fast, full_wire, section_size, sig, ric);
                    let cached_len = if hdr_i != 0 && is_dyn_cached { fast.last_wire_len } else { 0 };
                    if let Some(fw) = full_wire {
                        self.store_dyn_dec_cache(fw, &parts, (ric, sig, section_size, valid, has_cap, ni_mask, req_copy));
                    }
                    scratch.block_prov = unpack_prov16(prov);
                    (scratch.fast_dyn_wire_len, scratch.fast_hdr_len, scratch.fast_req_valid, scratch.has_capsule_protocol, scratch.inline_ni_mask) = (cached_len, hdr_i as u8, valid, has_cap, ni_mask);
                    return Ok(ric);
                }
                if hdr_i > 0 {
                    let req_snap = fast.req;
                    return self
                        .resume_inline_bailout::<true>((&tail[pos..], full_wire), (sig, base, ric, min_idx), (buf_len, hdr_i, prov, has_cap, ni_mask), (acc, req_snap), scratch, max_field_section_size)
                        .map(|(r, _, _, _)| r);
                }
            }
        }
        scratch.clear();
        let (res, final_sz, _, _) = self.decode_general(tail, (base, RicTracker::new(ric), 0), (FastReqAcc::new(), FAST_REQ_EMPTY), scratch, max_field_section_size)?;
        if let Some(fw) = full_wire
            && !scratch.is_empty()
        {
            self.admit_and_store_dyn_general(fw, res, sig, final_sz, scratch);
        }
        Ok(res)
    }
    #[inline]
    fn admit_and_store_dyn_general(&mut self, fw: &[u8], res: u64, sig: u128, final_sz: usize, scratch: &mut QpackScratch) {
        if Self::admit_dyn_wire_into_fast(scratch.fast_mut(), Some(fw), final_sz, sig, res) {
            scratch.fast_dyn_wire_len = fw.len() as u16;
        }
        self.store_dyn_dec_cache_general(fw, res, sig, final_sz, scratch);
    }
    #[inline(always)]
    fn admit_dyn_wire_into_fast(fast: &mut FastCacheMeta, full_wire: Option<&[u8]>, final_sz: usize, sig: u128, ric: u64) -> bool {
        if let Some(fw) = full_wire
            && fw.len() <= DEC_SEC_WIRE_MAX
        {
            fast.set_last_dyn_wire(fw, final_sz, sig, ric);
            true
        } else {
            (fast.last_wire_len, fast.last_section_size, fast.last_dyn_sig, fast.last_dyn_ric) = (INVALID_WIRE_LEN, final_sz, sig, ric);
            false
        }
    }
    #[inline]
    fn feed_general_fast_req(acc: &mut FastReqAcc, req: &mut FastReqCache, scratch: &QpackScratch) {
        if (acc.state & (1 << 6)) == 0 {
            return;
        }
        let hdrs = scratch.headers();
        let Some(&h) = hdrs.last() else {
            return;
        };
        let i = hdrs.len() - 1;
        if i >= 254 {
            acc.state &= !(1 << 6);
            return;
        }
        let (buf, prov) = (scratch.buffer(), scratch.block_prov);
        let (name, val) = (h.name.as_slice(buf), h.value.as_slice(buf));
        if name.first() == Some(&b':') {
            let (kind, host_ok, path_ok, is_head) = match name {
                b":method" if matches!(val, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH") => (SM_KIND_METHOD, false, false, val == b"HEAD"),
                b":scheme" if val == b"http" || val == b"https" => (SM_KIND_SCHEME, false, false, false),
                b":authority" => (SM_KIND_AUTHORITY, host_valid(val), false, false),
                b":path" => {
                    let pchar_ok = (i < 64 && (prov.valid_pchar & (1u64 << i)) != 0) || is_valid_strict_pchar(val);
                    (SM_KIND_PATH, false, !val.is_empty() && val[0] == b'/' && (val.len() == 1 || val[1] != b'/') && pchar_ok, false)
                }
                _ => {
                    acc.state &= !(1 << 6);
                    return;
                }
            };
            acc.push_field::<true>(req, i, kind, h.name.len, h.value, (true, host_ok, path_ok, is_head));
        } else {
            let name_ok = (i < 64 && (prov.valid_name & (1u64 << i)) != 0) || is_valid_strict_header_name(name);
            let non_forb = (i < 64 && (prov.non_forbidden & (1u64 << i)) != 0) || !is_forbidden_header_name(name);
            if !name_ok || !non_forb || name == b"host" || name == b"priority" || name == b"te" {
                acc.state &= !(1 << 6);
                return;
            }
            let val_ok = (i < 64 && (prov.valid_value & (1u64 << i)) != 0) || is_valid_strict_header_value(val);
            let kind = if name == b"content-length" { SM_KIND_CL } else { SM_KIND_REG };
            acc.push_field::<true>(req, i, kind, h.name.len, h.value, (val_ok, false, false, false));
        }
    }
    #[cold]
    #[inline(never)]
    fn decode_general(
        &mut self, block: &[u8], (base, mut tracker, mut section_size): (u64, RicTracker, usize), (mut acc, mut req): (FastReqAcc, FastReqCache), scratch: &mut QpackScratch, max_field_section_size: usize,
    ) -> Result<(u64, usize, FastReqCache, bool), H3Error> {
        let mut pos = 0usize;
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                let (n, static_idx, meta, _) = self.decode_indexed_entry(&block[pos..], base, &mut tracker, &mut section_size, max_field_section_size, scratch)?;
                if static_idx.is_none() && (meta & DYN_CAPSULE_TRUE_BIT) != 0 {
                    scratch.has_capsule_protocol = true;
                }
                pos += n;
            } else if (b & 0x50) == 0x50 {
                let (idx, n1) = if (b & 0x0f) < 0x0f { ((b & 0x0f) as u64, 1) } else { decode_prefixed_int(&block[pos..], 4).map_err(Self::map_int_err)? };
                pos += n1;
                bail_if!(idx >= QPACK_STATIC_LEN as u64, H3Error::QpackDecompressionFailed);
                let ((off, nl, _), sf) = (unpack_static_span(STATIC.spans[idx as usize]), STATIC.flags[idx as usize]);
                pos += Self::decode_named_literal_padded(
                    &STATIC_BLOB,
                    (off, nl),
                    (if (sf & SM_REG) != 0 { PROV_VALID_NAME | PROV_NON_FORBIDDEN } else { 0 } | if (b & 0x20) != 0 { PROV_NEVER_INDEXED } else { 0 }, false),
                    &block[pos..],
                    scratch,
                    &mut section_size,
                    max_field_section_size,
                )?;
            } else if (b & 0x60) == 0x20 {
                let rem_budget = max_field_section_size.checked_sub(section_size.saturating_add(QPACK_ENTRY_OVERHEAD)).ok_or(H3Error::FieldSectionTooLarge)?;
                let (name_span, n1, nflags) = scratch.decode_str_general::<3, 0x08>(&block[pos..], rem_budget)?;
                pos += n1;
                let (value_span, n2, vflags) = scratch.decode_str_general::<7, 0x80>(&block[pos..], rem_budget.saturating_sub(name_span.len as usize))?;
                pos += n2;
                section_size += (name_span.len as usize) + (value_span.len as usize) + QPACK_ENTRY_OVERHEAD;
                if name_span.len == 16 && name_span.as_slice(scratch.buffer()) == b"capsule-protocol" && is_capsule_protocol_true(value_span.as_slice(scratch.buffer())) {
                    scratch.has_capsule_protocol = true;
                }
                scratch.push_hdr_flags(
                    SpanHeader { name: name_span, value: value_span },
                    if (nflags & HF_NAME) != 0 { PROV_VALID_NAME } else { 0 }
                        | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 }
                        | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 }
                        | if (b & 0x10) != 0 { PROV_NEVER_INDEXED } else { 0 },
                );
            } else {
                pos += self.decode_post_base_or_dyn_literal(&block[pos..], base, &mut tracker, scratch, &mut section_size, max_field_section_size)?;
            }
            Self::feed_general_fast_req(&mut acc, &mut req, scratch);
        }
        let ric = tracker.verify()?;
        let req_valid = !scratch.is_empty() && acc.finish(&mut req, scratch.buffer(), scratch.len());
        if req_valid {
            scratch.fast_mut().req = req;
            scratch.fast_req_valid = true;
            scratch.fast_hdr_len = scratch.len() as u8;
        } else {
            scratch.fast_req_valid = false;
        }
        Ok((ric, section_size, req, req_valid))
    }
    #[inline]
    fn decode_named_literal_padded(
        src_padded: &[u8], (src_off, nl): (usize, usize), (flags, check_cap): (u8, bool), rest: &[u8], scratch: &mut QpackScratch, section_size: &mut usize, max_size: usize,
    ) -> Result<usize, H3Error> {
        let base_cost = section_size.saturating_add(nl).saturating_add(QPACK_ENTRY_OVERHEAD);
        let name_span = scratch.block_mut().append_bytes_padded(src_padded, src_off, nl);
        let (value_span, n, vflags) = scratch.decode_str_general::<7, 0x80>(rest, max_size.checked_sub(base_cost).ok_or(H3Error::FieldSectionTooLarge)?)?;
        *section_size = base_cost + (value_span.len as usize);
        if check_cap && is_capsule_protocol_true(value_span.as_slice(scratch.buffer())) {
            scratch.has_capsule_protocol = true;
        }
        scratch.push_hdr_flags(SpanHeader { name: name_span, value: value_span }, flags | if (vflags & HF_VAL) != 0 { PROV_VALID_VALUE } else { 0 } | if (vflags & HF_PCHAR) != 0 { PROV_VALID_PCHAR } else { 0 });
        Ok(n)
    }
    #[inline(always)]
    fn account_size(section_size: &mut usize, name_len: usize, value_len: usize, max_size: usize) -> Result<(), H3Error> {
        *section_size = section_size.saturating_add(name_len.saturating_add(value_len).saturating_add(QPACK_ENTRY_OVERHEAD));
        bail_if!(*section_size > max_size, H3Error::FieldSectionTooLarge);
        Ok(())
    }
}
