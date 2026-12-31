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

pub use self::decode::HpackDecoder;
pub(crate) use self::decode::HpackStreamState;
pub use self::encode::HpackEncoder;
pub(crate) use self::encode::{OutboundCacheMatch, ENC_SEC_HDR_MAX};
pub use self::table::{DynamicTable, HeaderBlockScratch};
pub use marbhttp_header_secure::binary_http::IndexingMode;

use crate::error::H2Error;
use alloc::vec::Vec;
use marbhttp_header_secure::{
    _swar::{hash_bytes_wy, splitmix64_mix},
    binary_http::{eq_bytes_swar, next_intmap_seed, DYNAMIC_ENTRY_OVERHEAD, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE},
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
        s += STATIC_RAW[i].0.len() + STATIC_RAW[i].1.len();
        i += 1;
    }
    s
};
const fn build_static_packed_buf() -> [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] {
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
}
#[repr(C, align(64))]
pub(super) struct Aligned64<T>(pub(super) T);

impl<T> core::ops::Deref for Aligned64<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        &self.0
    }
}

const STATIC_PACKED_CONST: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = build_static_packed_buf();
pub(super) static STATIC_PACKED_BUF: Aligned64<[u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD]> = Aligned64(STATIC_PACKED_CONST);
pub(super) static STATIC_META_U32: Aligned64<[u32; 64]> = Aligned64({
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
});
/// All 61 RFC 7541 Appendix A static table entries (1-based index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = {
    let (mut t, mut off, mut i) = ([(&[] as &[u8], &[] as &[u8]); 61], 0usize, 0usize);
    while i < 61 {
        let (k, v) = STATIC_RAW[i];
        let (nl, vl) = (k.len(), v.len());
        t[i] = (STATIC_PACKED_CONST.split_at(off).1.split_at(nl).0, STATIC_PACKED_CONST.split_at(off + nl).1.split_at(vl).0);
        off += nl + vl;
        i += 1;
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
pub(super) const RK_METHOD: u8 = 1;
pub(super) const RK_SCHEME: u8 = 2;
pub(super) const RK_AUTH: u8 = 3;
pub(super) const RK_PATH: u8 = 4;
pub(super) const RK_CL: u8 = 5;
pub(super) const RK_OTHER: u8 = 6;

#[cold]
#[inline(never)]
pub(super) fn next_seed64() -> u64 {
    next_intmap_seed() | 1
}

#[inline(always)]
pub(super) fn static_name_hash(seed: u64, static_idx: usize) -> u64 {
    splitmix64_mix(seed ^ (static_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

#[inline(always)]
pub(super) fn mix_val_hash(hn: u64, v: &[u8]) -> u64 {
    hash_bytes_wy::<false>(v, hn)
}

#[cold]
#[inline(never)]
fn eq_slice_cold(a: &[u8], b: &[u8]) -> bool {
    a == b
}

#[inline(always)]
fn eq_chunks_diff<const N: usize>(a: &[u8], b: &[u8]) -> u64 {
    let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<N>(), b.first_chunk::<N>(), a.last_chunk::<N>(), b.last_chunk::<N>()) else {
        return 1;
    };
    let mut diff = 0u64;
    for (ca, cb) in fa.as_chunks::<8>().0.iter().zip(fb.as_chunks::<8>().0) {
        diff |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    for (ca, cb) in la.as_chunks::<8>().0.iter().zip(lb.as_chunks::<8>().0) {
        diff |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    diff
}

#[inline(always)]
fn eq_tiny_diff(a: &[u8], b: &[u8], n: usize) -> u64 {
    if n >= 8 {
        eq_chunks_diff::<8>(a, b)
    } else if n >= 4 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
            return 1;
        };
        ((u32::from_ne_bytes(*fa) ^ u32::from_ne_bytes(*fb)) | (u32::from_ne_bytes(*la) ^ u32::from_ne_bytes(*lb))) as u64
    } else if n != 0 {
        ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
    } else {
        0
    }
}

#[inline(always)]
pub(super) fn eq_le128(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n >= 64 {
        eq_chunks_diff::<64>(a, b) == 0
    } else if n < 16 {
        eq_tiny_diff(a, b, n) == 0
    } else if n < 32 {
        eq_chunks_diff::<16>(a, b) == 0
    } else {
        eq_chunks_diff::<32>(a, b) == 0
    }
}

#[inline(always)]
pub(super) fn eq_4_16_diff(a: &[u8], b: &[u8]) -> u64 {
    if a.len() >= 8 {
        eq_chunks_diff::<8>(a, b)
    } else {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
            return 1;
        };
        ((u32::from_ne_bytes(*fa) ^ u32::from_ne_bytes(*fb)) | (u32::from_ne_bytes(*la) ^ u32::from_ne_bytes(*lb))) as u64
    }
}

#[inline(always)]
pub(super) fn eq_4_16(a: &[u8], b: &[u8]) -> bool {
    eq_4_16_diff(a, b) == 0
}

#[inline(always)]
pub(super) fn eq_le64_diff(a: &[u8], b: &[u8]) -> u64 {
    let n = a.len();
    if n <= 16 {
        eq_tiny_diff(a, b, n)
    } else if n <= 32 {
        eq_chunks_diff::<16>(a, b)
    } else {
        eq_chunks_diff::<32>(a, b)
    }
}

#[inline(always)]
pub(super) fn eq_le64(a: &[u8], b: &[u8]) -> bool {
    eq_le64_diff(a, b) == 0
}

#[inline(always)]
pub(super) fn eq_same_len_short(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n <= 16 {
        eq_tiny_diff(a, b, n) == 0
    } else if n <= 32 {
        eq_chunks_diff::<16>(a, b) == 0
    } else if n <= 64 {
        eq_chunks_diff::<32>(a, b) == 0
    } else {
        eq_slice_cold(a, b)
    }
}

#[inline(always)]
pub(super) const fn pack_exact_fp(h: u64, nl: usize, vl: usize) -> u32 {
    ((h as u32) ^ ((nl as u32) << 16) ^ (vl as u32)) | 1
}

#[cold]
#[inline(never)]
fn decode_int_cold(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    decode_int(buf, prefix_bits)
}

#[inline(always)]
pub(super) fn decode_int_fast<const PB: u8>(buf: &[u8], pos: usize) -> Result<(usize, usize), H2Error> {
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
        t[s] = (i + 1) as u8;
        i += 1;
    }
    t
});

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
pub(super) fn static_name_at(idx: usize) -> &'static [u8] {
    let m = STATIC_META_U32[idx];
    let (off, nl) = ((m & 0xFFF) as usize, ((m >> 12) & 0x3F) as usize);
    &STATIC_PACKED_BUF[off..off + nl]
}

#[inline(always)]
pub(super) fn find_static(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    if name.len() < 3 {
        return None;
    } else if name[0] == b':' {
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

macro_rules! impl_lru4_arena_slot {
    ($ty:ty, is_live: |$s_live:ident| $live:expr, invalidate: |$s_inv:ident| $inv:expr, aux_len: $aux_len:ident) => {
        impl marbhttp_header_secure::binary_http::Lru4ArenaSlot for $ty {
            const EMPTY: Self = Self::EMPTY;
            #[inline(always)]
            fn is_live(&self) -> bool {
                let $s_live = self;
                $live
            }
            #[inline(always)]
            fn invalidate(&mut self) {
                let $s_inv = self;
                $inv
            }
            #[inline(always)]
            fn buf_span(&self) -> (usize, usize) {
                (self.buf_off as usize, self.buf_len as usize)
            }
            #[inline(always)]
            fn aux_span(&self) -> (usize, usize) {
                (self.aux_off as usize, self.$aux_len as usize)
            }
            #[inline(always)]
            fn set_buf_off(&mut self, new_off: usize) {
                self.buf_off = new_off as u32;
            }
            #[inline(always)]
            fn set_aux_off(&mut self, new_off: usize) {
                self.aux_off = new_off as u16;
            }
        }
    };
}
pub(super) use impl_lru4_arena_slot;

pub(super) const BLOCK_HDR_MAX: usize = 64;
pub(super) const CACHE_SETS: usize = 8;
pub(super) const CACHE_WAYS: usize = 4;
pub(super) const CACHE_SLOTS: usize = CACHE_SETS * CACHE_WAYS;
pub(super) const DEC_CACHE_SETS: usize = 8;
pub(super) const DEC_CACHE_SLOTS: usize = DEC_CACHE_SETS * CACHE_WAYS;
pub(super) const CACHE_RECENT_LEN: usize = 64;

#[inline(always)]
pub(super) fn check_or_insert_recent(table: &mut [u16; CACHE_RECENT_LEN], sig: u64) -> bool {
    let tag = ((sig ^ (sig >> 32)) as u16) | 1;
    let base = (((sig >> 16) as usize) & ((CACHE_RECENT_LEN / 2) - 1)) * 2;
    if table[base] == tag || table[base + 1] == tag {
        return true;
    }
    table[base + 1] = table[base];
    table[base] = tag;
    false
}

#[inline]
pub(super) fn admit_or_init_sig<C>(
    cache: &mut Option<alloc::boxed::Box<C>>, last_sig: &mut u64, sig: u64, shape_sig: u64, alloc_cache: impl FnOnce(&mut Option<alloc::boxed::Box<C>>) -> &mut C,
    recent_parts: impl FnOnce(&mut C) -> (&mut [u16; CACHE_RECENT_LEN], &mut [u16; CACHE_RECENT_LEN]),
) -> bool {
    if let Some(c) = cache.as_deref_mut() {
        let (recent_exact, recent_shape) = recent_parts(c);
        let exact_hit = check_or_insert_recent(recent_exact, sig);
        let shape_hit = shape_sig != 0 && check_or_insert_recent(recent_shape, shape_sig);
        exact_hit || shape_hit
    } else if *last_sig == 0 {
        *last_sig = sig;
        false
    } else if *last_sig == sig || (shape_sig != 0 && *last_sig == shape_sig) {
        true
    } else {
        let prev = *last_sig;
        let (recent_exact, recent_shape) = recent_parts(alloc_cache(cache));
        let _ = check_or_insert_recent(recent_exact, prev);
        let _ = check_or_insert_recent(recent_exact, sig);
        if shape_sig != 0 {
            let _ = check_or_insert_recent(recent_shape, shape_sig);
        }
        false
    }
}

/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
#[inline]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), H2Error> {
    let (v, n) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        PrefixedIntError::Overflow => H2Error::IntegerOverflow,
        _ => H2Error::CompressionError,
    })?;
    Ok((usize::try_from(v).map_err(|_| H2Error::IntegerOverflow)?, n))
}

/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask` into any [`ByteSink`].
#[inline]
pub fn encode_int_into<S: ByteSink + ?Sized>(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut S) -> Result<(), SinkOverflow> {
    prefixed_int::encode_into(value as u64, prefix_bits, prefix_mask, out)
}

/// Encodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` in `1..=8` and high-bit `prefix_mask`.
#[inline]
pub fn encode_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let _ = encode_int_into(value, prefix_bits, prefix_mask, out);
}
