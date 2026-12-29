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
pub(super) static STATIC_PACKED_BUF: [u8; STATIC_ARENA_LEN + FIELD_BLOCK_INLINE_PAD] = build_static_packed_buf();
pub(super) static STATIC_META_U32: [u32; 64] = {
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
    const PACKED: &[u8] = &build_static_packed_buf();
    let (mut t, mut off, mut i) = ([(&[] as &[u8], &[] as &[u8]); 61], 0usize, 0usize);
    while i < 61 {
        let (k, v) = STATIC_RAW[i];
        let (nl, vl) = (k.len(), v.len());
        t[i] = (PACKED.split_at(off).1.split_at(nl).0, PACKED.split_at(off + nl).1.split_at(vl).0);
        off += nl + vl;
        i += 1;
    }
    t
};

pub(super) const STATIC_LEN: usize = STATIC_RAW.len();
pub(super) const STATIC_FAST_CAP: usize = 6;
pub(super) const NO_REQ_TABLE_SIZE_UPDATE: usize = usize::MAX;
pub(super) const DYN_META_IS_PRIORITY: u8 = 1 << 7;
pub(super) const SPAN_NONE: Span = Span { off: u32::MAX, len: 0 };
pub(super) const ZERO_SPAN: Span = Span { off: 0, len: 0 };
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

#[inline(always)]
fn eq_64_diff(a: &[u8; 64], b: &[u8; 64]) -> u64 {
    let ((ca, _), (cb, _)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
    let d0 = (u64::from_ne_bytes(ca[0]) ^ u64::from_ne_bytes(cb[0])) | (u64::from_ne_bytes(ca[1]) ^ u64::from_ne_bytes(cb[1]));
    let d1 = (u64::from_ne_bytes(ca[2]) ^ u64::from_ne_bytes(cb[2])) | (u64::from_ne_bytes(ca[3]) ^ u64::from_ne_bytes(cb[3]));
    let d2 = (u64::from_ne_bytes(ca[4]) ^ u64::from_ne_bytes(cb[4])) | (u64::from_ne_bytes(ca[5]) ^ u64::from_ne_bytes(cb[5]));
    let d3 = (u64::from_ne_bytes(ca[6]) ^ u64::from_ne_bytes(cb[6])) | (u64::from_ne_bytes(ca[7]) ^ u64::from_ne_bytes(cb[7]));
    (d0 | d1) | (d2 | d3)
}

#[inline(always)]
fn eq_32_diff(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let ((ca, _), (cb, _)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
    let d0 = (u64::from_ne_bytes(ca[0]) ^ u64::from_ne_bytes(cb[0])) | (u64::from_ne_bytes(ca[1]) ^ u64::from_ne_bytes(cb[1]));
    let d1 = (u64::from_ne_bytes(ca[2]) ^ u64::from_ne_bytes(cb[2])) | (u64::from_ne_bytes(ca[3]) ^ u64::from_ne_bytes(cb[3]));
    d0 | d1
}

#[inline(always)]
pub(super) fn eq_block_inline(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n >= 64 {
        if n <= 128 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<64>(), b.first_chunk::<64>(), a.last_chunk::<64>(), b.last_chunk::<64>()) else {
                return false;
            };
            (eq_64_diff(fa, fb) | eq_64_diff(la, lb)) == 0
        } else {
            a == b
        }
    } else if n >= 8 {
        if n <= 16 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) else {
                return false;
            };
            ((u64::from_ne_bytes(*fa) ^ u64::from_ne_bytes(*fb)) | (u64::from_ne_bytes(*la) ^ u64::from_ne_bytes(*lb))) == 0
        } else if n >= 32 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<32>(), b.first_chunk::<32>(), a.last_chunk::<32>(), b.last_chunk::<32>()) else {
                return false;
            };
            (eq_32_diff(fa, fb) | eq_32_diff(la, lb)) == 0
        } else {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<16>(), b.first_chunk::<16>(), a.last_chunk::<16>(), b.last_chunk::<16>()) else {
                return false;
            };
            fa == fb && la == lb
        }
    } else if n >= 4 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
            return false;
        };
        ((u32::from_ne_bytes(*fa) ^ u32::from_ne_bytes(*fb)) | (u32::from_ne_bytes(*la) ^ u32::from_ne_bytes(*lb))) == 0
    } else {
        n == 0 || (a[0] == b[0] && a[n - 1] == b[n - 1] && a[n >> 1] == b[n >> 1])
    }
}

#[inline(always)]
pub(super) fn eq_short_inline(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n <= 16 {
        if n >= 8 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) else {
                return false;
            };
            ((u64::from_ne_bytes(*fa) ^ u64::from_ne_bytes(*fb)) | (u64::from_ne_bytes(*la) ^ u64::from_ne_bytes(*lb))) == 0
        } else if n >= 4 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
                return false;
            };
            ((u32::from_ne_bytes(*fa) ^ u32::from_ne_bytes(*fb)) | (u32::from_ne_bytes(*la) ^ u32::from_ne_bytes(*lb))) == 0
        } else {
            n == 0 || (a[0] == b[0] && a[n - 1] == b[n - 1] && a[n >> 1] == b[n >> 1])
        }
    } else if n <= 32 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<16>(), b.first_chunk::<16>(), a.last_chunk::<16>(), b.last_chunk::<16>()) else {
            return false;
        };
        fa == fb && la == lb
    } else {
        a == b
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

pub(super) const BLOCK_HDR_MAX: usize = 32;
pub(super) const CACHE_SLOTS: usize = 8;
pub(super) const CACHE_RECENT_SIGS: usize = 16;

const fn init_order<const N: usize>() -> [u8; N] {
    let mut order = [0u8; N];
    let mut i = 0usize;
    while i < N {
        order[i] = i as u8;
        i += 1;
    }
    order
}

#[inline(always)]
const fn fold_sig32(s: u64) -> u32 {
    ((s ^ (s >> 32)) as u32) | 1
}

#[inline]
pub(super) fn admit_or_init_sig<C, const N: usize>(
    cache: &mut Option<alloc::boxed::Box<C>>, last_sig: &mut u64, sig: u64, shape_sig: u64, alloc_cache: impl FnOnce(&mut Option<alloc::boxed::Box<C>>) -> &mut C,
    recent_parts: impl FnOnce(&mut C) -> (&mut [u32; N], &mut u8, &mut [u32; N], &mut u8),
) -> bool {
    if let Some(c) = cache.as_deref_mut() {
        let (recent_exact, exact_pos, recent_shape, shape_pos) = recent_parts(c);
        let exact_tag = fold_sig32(sig);
        let shape_tag = if shape_sig != 0 { fold_sig32(shape_sig) } else { 0 };
        let mut hit = false;
        let mut i = 0usize;
        while i < N {
            hit |= (recent_exact[i] == exact_tag) | (shape_tag != 0 && recent_shape[i] == shape_tag);
            i += 1;
        }
        if hit {
            return true;
        }
        let pe = *exact_pos as usize;
        recent_exact[pe] = exact_tag;
        *exact_pos = ((pe + 1) & (N - 1)) as u8;
        if shape_tag != 0 {
            let ps = *shape_pos as usize;
            recent_shape[ps] = shape_tag;
            *shape_pos = ((ps + 1) & (N - 1)) as u8;
        }
        false
    } else if *last_sig == 0 {
        *last_sig = sig;
        false
    } else if *last_sig == sig || (shape_sig != 0 && *last_sig == shape_sig) {
        true
    } else {
        let prev = *last_sig;
        let (recent_exact, exact_pos, recent_shape, shape_pos) = recent_parts(alloc_cache(cache));
        recent_exact[0] = fold_sig32(prev);
        recent_exact[1] = fold_sig32(sig);
        *exact_pos = 2;
        if shape_sig != 0 {
            recent_shape[0] = fold_sig32(shape_sig);
            *shape_pos = 1;
        }
        false
    }
}

pub(super) trait CacheSlot {
    fn empty() -> Self;
    fn clear_slot(&mut self);
}

pub(super) trait MruArenaSlot: CacheSlot {
    fn tag(&self) -> u16;
    fn buf_span(&self) -> (usize, usize);
    fn set_buf_off(&mut self, off: usize);
    fn take_buf_len(&mut self) -> usize;
    fn wire_inline(&self) -> Option<&[u8]>;
    fn wire_buf_span(&self) -> (usize, usize);
}

pub(super) trait MruArenaRest<S: CacheSlot, const N: usize> {
    fn new_rest() -> Self;
    fn ring(&self) -> &SlotRing<S, N>;
    fn ring_mut(&mut self) -> &mut SlotRing<S, N>;
}

#[repr(C)]
#[derive(Clone, Debug)]
pub(super) struct MruByteArena<S: MruArenaSlot, R: MruArenaRest<S, N>, const N: usize> {
    pub(super) mru: S,
    pub(super) buf: Vec<u8>,
    pub(super) live_buf: usize,
    pub(super) rest: Option<alloc::boxed::Box<R>>,
}

impl<S: MruArenaSlot, R: MruArenaRest<S, N>, const N: usize> MruByteArena<S, R, N> {
    #[inline]
    pub(super) fn new() -> Self {
        Self { mru: S::empty(), buf: Vec::new(), live_buf: 0, rest: None }
    }

    #[inline(always)]
    pub(super) fn used_len(&self) -> usize {
        usize::from(self.mru.tag() != 0) + self.rest.as_deref().map_or(0, |r| r.ring().used as usize)
    }

    #[inline(always)]
    pub(super) fn tag(&self, rank: usize) -> u16 {
        if rank == 0 {
            self.mru.tag()
        } else {
            self.rest.as_deref().map_or(0, |r| r.ring().tags[rank - 1])
        }
    }

    #[inline(always)]
    pub(super) fn slot(&self, rank: usize) -> &S {
        if rank == 0 {
            &self.mru
        } else {
            match self.rest.as_deref() {
                Some(r) => r.ring().slot(rank - 1),
                None => &self.mru,
            }
        }
    }

    #[inline(always)]
    pub(super) fn slot_buf(&self, slot: &S) -> &[u8] {
        let (off, len) = slot.buf_span();
        &self.buf[off..off + len]
    }

    #[inline(always)]
    pub(super) fn slot_wire<'a>(&'a self, slot: &'a S) -> &'a [u8] {
        if let Some(inline) = slot.wire_inline() {
            inline
        } else {
            let (off, len) = slot.wire_buf_span();
            &self.buf[off..off + len]
        }
    }

    #[inline(always)]
    pub(super) fn promote_to_mru(&mut self, rank: usize) {
        if rank == 0 {
            return;
        }
        if let Some(r) = self.rest.as_deref_mut() {
            let rr = rank - 1;
            let ring = r.ring_mut();
            let idx = ring.slot_id(rr);
            core::mem::swap(&mut self.mru, &mut ring.slots[idx]);
            ring.tags[rr] = ring.slots[idx].tag();
            ring.promote_to_mru(rr);
        }
    }

    #[inline]
    pub(super) fn alloc_mru_buf(&mut self, need: usize) -> usize {
        let mru_tag = self.mru.tag();
        let evicted_blen = if mru_tag != 0 {
            let r = self.rest.get_or_insert_with(|| alloc::boxed::Box::new(R::new_rest()));
            let ring = r.ring_mut();
            let vid = ring.alloc_mru_id(mru_tag);
            let old = ring.slots[vid].take_buf_len();
            core::mem::swap(&mut self.mru, &mut ring.slots[vid]);
            old
        } else {
            self.mru.take_buf_len()
        };
        self.live_buf = self.live_buf.saturating_sub(evicted_blen);
        if self.live_buf == 0 {
            self.buf.clear();
        } else if self.buf.len() + need > self.live_buf.max(1024) * 2 || (self.buf.len() + need > self.buf.capacity() && self.buf.len() > self.live_buf) {
            let rest_slice = match self.rest.as_deref_mut() {
                Some(r) => &mut r.ring_mut().slots[..],
                None => &mut [],
            };
            self.live_buf = compact_byte_arena(&mut self.buf, &mut self.mru, rest_slice, S::buf_span, S::set_buf_off);
        }
        self.buf.reserve(need);
        self.buf.len()
    }

    #[inline]
    pub(super) fn clear(&mut self, reset_meta: bool) {
        self.mru.clear_slot();
        if let Some(r) = self.rest.as_deref_mut() {
            r.ring_mut().clear(reset_meta);
        }
        self.buf.clear();
        self.live_buf = 0;
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub(super) struct SlotRing<T: CacheSlot, const N: usize> {
    pub(super) slots: [T; N],
    pub(super) used: u8,
    order: [u8; N],
    pub(super) tags: [u16; N],
}

impl<T: CacheSlot, const N: usize> SlotRing<T, N> {
    #[inline]
    pub(super) fn new() -> Self {
        Self { slots: core::array::from_fn(|_| T::empty()), used: 0, order: init_order(), tags: [0; N] }
    }

    #[inline(always)]
    pub(super) fn slot_id(&self, rank: usize) -> usize {
        let idx = if rank < N { rank } else { 0 };
        self.order[idx] as usize
    }

    #[inline(always)]
    pub(super) fn slot(&self, rank: usize) -> &T {
        &self.slots[self.slot_id(rank)]
    }

    #[inline]
    pub(super) fn promote_to_mru(&mut self, rank: usize) {
        if rank > 0 && rank < self.used as usize {
            self.order[..=rank].rotate_right(1);
            self.tags[..=rank].rotate_right(1);
        }
    }

    #[inline]
    pub(super) fn alloc_mru_id(&mut self, tag: u16) -> usize {
        let used = self.used as usize;
        if used < N {
            if used > 0 {
                self.order[..=used].rotate_right(1);
                self.tags[..=used].rotate_right(1);
            }
            self.used = (used + 1) as u8;
        } else {
            self.order.rotate_right(1);
            self.tags.rotate_right(1);
        }
        self.tags[0] = tag;
        self.order[0] as usize
    }

    #[inline]
    pub(super) fn clear(&mut self, reset_meta: bool) {
        self.tags = [0; N];
        for s in &mut self.slots {
            s.clear_slot();
        }
        if reset_meta {
            self.used = 0;
            self.order = init_order();
        }
    }
}

#[cold]
#[inline(never)]
pub(super) fn compact_byte_arena<S>(buf: &mut Vec<u8>, mru: &mut S, rest: &mut [S], get_span: impl Fn(&S) -> (usize, usize), set_off: impl Fn(&mut S, usize)) -> usize {
    let mut order = [0usize; CACHE_SLOTS];
    let mut count = 0usize;
    if get_span(mru).1 > 0 {
        order[count] = 0;
        count += 1;
    }
    for (i, s) in rest.iter().enumerate() {
        if count < CACHE_SLOTS && get_span(s).1 > 0 {
            order[count] = i + 1;
            count += 1;
        }
    }
    let span_of = |idx: usize, m: &S, r: &[S]| if idx == 0 { get_span(m) } else { get_span(&r[idx - 1]) };
    let mut i = 1usize;
    while i < count {
        let idx = order[i];
        let off = span_of(idx, mru, rest).0;
        let mut j = i;
        while j > 0 && span_of(order[j - 1], mru, rest).0 > off {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = idx;
        i += 1;
    }
    let mut write_pos = 0usize;
    for &idx in &order[..count] {
        let (off, len) = span_of(idx, mru, rest);
        if off != write_pos {
            buf.copy_within(off..off + len, write_pos);
            if idx == 0 {
                set_off(mru, write_pos);
            } else {
                set_off(&mut rest[idx - 1], write_pos);
            }
        }
        write_pos += len;
    }
    buf.truncate(write_pos);
    write_pos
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
