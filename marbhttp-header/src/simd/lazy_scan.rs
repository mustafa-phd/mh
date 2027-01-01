//! Lazy head scanning, header indexing, folded-line detection, and value extraction.

use super::*;

#[cfg(target_arch = "x86_64")]
macro_rules! checked_lookup_simd_body {
    ($w:literal, $mask_ty:ty, $sl:expr, $hs:expr, $name:expr, $zero:expr, |$p:ident| $load:expr, |$dn:ident| $bad_name:expr, |$dv:ident| $bad_val:expr) => {{
        let (he, ptr, nlen, mut pos, mut found) = ($sl.len(), $sl.as_ptr(), $name.len(), $hs, None);
        if he < $w {
            return checked_lookup_swar($sl, $hs, $name);
        }
        let (mut dat, mut be, mut bn, mut bv, mut ms) = ($zero, 0usize, 0 as $mask_ty, 0 as $mask_ty, 0u8);
        while pos < he {
            let mut sp = pos;
            let cp = loop {
                if sp >= be {
                    let bp = if he - sp >= $w { sp } else { he - $w };
                    be = bp + $w;
                    let $p = ptr.add(bp);
                    dat = $load;
                    let $dn = dat;
                    bn = $bad_name;
                    ms = 1;
                } else if (ms & 1) == 0 {
                    let $dn = dat;
                    bn = $bad_name;
                    ms |= 1;
                }
                let comb = bn >> ($w - (be - sp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    sp = be;
                    continue;
                }
                break sp + comb.trailing_zeros() as usize;
            };
            if cp == pos || *ptr.add(cp) != b':' {
                return Err(Error::Invalid);
            }
            let mut vsp = cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let (le, next_pos) = loop {
                if vsp >= be {
                    loop {
                        let full = he - vsp >= $w;
                        let bp = if full { vsp } else { he - $w };
                        let $p = ptr.add(bp);
                        dat = $load;
                        let $dv = dat;
                        let m: $mask_ty = $bad_val;
                        if full && m == 0 {
                            vsp += $w;
                            if vsp >= he {
                                return Err(Error::Invalid);
                            }
                            continue;
                        }
                        (be, bv, ms) = (bp + $w, m, 2);
                        break;
                    }
                } else if (ms & 2) == 0 {
                    let $dv = dat;
                    bv = $bad_val;
                    ms |= 2;
                }
                let comb = bv >> ($w - (be - vsp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    vsp = be;
                    continue;
                }
                let at = vsp + comb.trailing_zeros() as usize;
                match check_val_eol(ptr, he, at) {
                    ValEol::Done(a, _, nx) => break (a, nx),
                    ValEol::Cont => vsp = at + 1,
                    ValEol::Eof | ValEol::CrEof | ValEol::Inv => return Err(Error::Invalid),
                }
            };
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), $name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            pos = next_pos;
        }
        Ok(found)
    }};
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2 and `sl.len() >= 32` with `hs <= sl.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
pub(crate) unsafe fn checked_lookup_avx2(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `sl.len() >= 32`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 32 <= he`.
    unsafe {
        let (v1, v33, m0f, z, lo_t, hi_t) = (
            _mm256_set1_epi8(1),
            _mm256_set1_epi8(33),
            _mm256_set1_epi8(0x0f),
            _mm256_setzero_si256(),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
        checked_lookup_simd_body!(32, u32, sl, hs, name, z, |p| _mm256_loadu_si256(p.cast()), |d| _mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, d)) as u32, |d| _mm256_movemask_epi8(_mm256_cmpgt_epi8(
            v33,
            _mm256_add_epi8(d, v1)
        )) as u32)
    }
}
/// # Safety
/// CPU must support AVX-512F/BW/VL and `sl.len() >= 64` with `hs <= sl.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline(never)]
pub(crate) unsafe fn checked_lookup_avx512(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    // SAFETY: Caller verified AVX-512F/BW/VL and `sl.len() >= 64`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 64 <= he`.
    unsafe {
        let (v1, v33, m0f, z, lo_t, hi_t) = (
            _mm512_set1_epi8(1),
            _mm512_set1_epi8(33),
            _mm512_set1_epi8(0x0f),
            _mm512_setzero_si512(),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_A.as_ptr().cast())),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
        checked_lookup_simd_body!(64, u64, sl, hs, name, z, |p| _mm512_loadu_si512(p.cast()), |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d), |d| _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(d, v1)))
    }
}
pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let sl = &buf[..he];
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx512!(return checked_lookup_avx512(sl, hs, name));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 32 {
        dispatch_avx2!(return checked_lookup_avx2(sl, hs, name));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 16 {
        dispatch_sse42!(return checked_lookup_sse42(sl, hs, name));
    }
    #[cfg(target_arch = "aarch64")]
    if he >= 16 && he.saturating_sub(hs) >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `he >= 16`.
        return unsafe { checked_lookup_neon(sl, hs, name) };
    }
    checked_lookup_swar(sl, hs, name)
}

// --- Consolidated lazy SIMD/SWAR kernels behind zero-cost SimdBlock trait ---
pub(crate) trait SimdBlock: Copy {
    const LANES: usize;
    type Vec: Copy;
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    unsafe fn load(ptr: *const u8) -> Self::Vec;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn splat(b: u8) -> Self::Vec;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn eq_mask(v: Self::Vec, t: Self::Vec) -> u64;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn folded_eq_mask(v: Self::Vec, f: Self::Vec, t: Self::Vec) -> u64;
}
macro_rules! impl_simd_block {
    (@w u, $e:expr) => {
        // SAFETY: caller upholds `SimdBlock` pointer/ISA invariants.
        unsafe { $e }
    };
    (@w s, $e:expr) => { $e };
    ($w:ident, $name:ident, $lanes:expr, $vec:ty, $(#[$tf:meta])*, |$p:ident| $load:expr, |$b:ident| $splat:expr, |$ve:ident, $te:ident| $eq:expr, |$vf:ident, $ff:ident, $tfv:ident| $folded:expr) => {
        #[derive(Clone, Copy)]
        pub struct $name;
        impl SimdBlock for $name {
            const LANES: usize = $lanes;
            type Vec = $vec;
            $(#[$tf])* #[inline] unsafe fn load($p: *const u8) -> $vec { impl_simd_block!(@w u, $load) }
            $(#[$tf])* #[inline] unsafe fn splat($b: u8) -> $vec { impl_simd_block!(@w $w, $splat) }
            $(#[$tf])* #[inline] unsafe fn eq_mask($ve: $vec, $te: $vec) -> u64 { impl_simd_block!(@w $w, $eq) }
            $(#[$tf])* #[inline] unsafe fn folded_eq_mask($vf: $vec, $ff: $vec, $tfv: $vec) -> u64 { impl_simd_block!(@w $w, $folded) }
        }
    };
}
impl_simd_block!(s, SwarBlock, 8, u64, , |p| u64::from_le(core::ptr::read_unaligned(p.cast())), |b| b as u64, |v, t| pack_swar_bits(word_has_mask(v, t as u8)), |v, f, t| pack_swar_bits(word_has_mask(
    v | (f * 0x0101_0101_0101_0101),
    t as u8
)));
cfg_tier!(sse42
    impl_simd_block!(
        s, Sse2Block, 16, __m128i, #[target_feature(enable = "sse2")],
        |p| _mm_loadu_si128(p.cast()),
        |b| _mm_set1_epi8(b as i8),
        |v, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(v, t)) as u32 & 0xFFFF) as u64,
        |v, f, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(v, f), t)) as u32 & 0xFFFF) as u64
    );
);
cfg_tier!(avx2
    impl_simd_block!(
        s, Avx2Block, 32, __m256i, #[target_feature(enable = "avx2")],
        |p| _mm256_loadu_si256(p.cast()),
        |b| _mm256_set1_epi8(b as i8),
        |v, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, t)) as u32) as u64,
        |v, f, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(v, f), t)) as u32) as u64
    );
);
cfg_tier!(avx512
    impl_simd_block!(
        s, Avx512Block, 64, __m512i, #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")],
        |p| _mm512_loadu_si512(p.cast()),
        |b| _mm512_set1_epi8(b as i8),
        |v, t| _mm512_cmpeq_epu8_mask(v, t),
        |v, f, t| _mm512_cmpeq_epu8_mask(_mm512_or_si512(v, f), t)
    );
);
cfg_tier!(
    neon
    impl_simd_block!(
        s,
        NeonBlock,
        16,
        uint8x16_t,
        #[target_feature(enable = "neon")],
        |p| vld1q_u8(p),
        |b| vdupq_n_u8(b),
        |v, t| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_mask_nonzero(vceqq_u8(v, t)) }
        },
        |v, f, t| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_mask_nonzero(vceqq_u8(vorrq_u8(v, f), t)) }
        }
    );
);
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
pub(crate) unsafe fn blank_search_tier<B: SimdBlock>(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
    if tot < B::LANES || hs == 0 || hs >= tot {
        return blank_search_scalar_tail(&buf[..tot], hs);
    }
    // SAFETY: caller verified `tot >= B::LANES`, `hs >= 1`, and CPU feature support for `B`.
    unsafe {
        let (cr, lf, ptr, mut bp, clip) = (B::splat(13), B::splat(10), buf.as_ptr(), hs - 1, if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 });
        let mut prev_lf = 0u64;
        while bp + B::LANES <= tot {
            let d = B::load(ptr.add(bp));
            let (crm, lfm) = (B::eq_mask(d, cr), B::eq_mask(d, lf));
            let next_lf = if bp + B::LANES < tot { u64::from(*ptr.add(bp + B::LANES) == b'\n') << (B::LANES - 1) } else { 0 };
            let blank = (((lfm << 1) | prev_lf) & (lfm | (crm & ((lfm >> 1) | next_lf)))) & clip;
            if blank != 0 {
                return Some(bp + blank.trailing_zeros() as usize);
            }
            prev_lf = (lfm >> (B::LANES - 1)) & 1;
            bp += B::LANES;
        }
        if bp < tot {
            let abp = tot - B::LANES;
            let sk = bp.max(hs) - abp;
            let d = B::load(ptr.add(abp));
            let (crm, lfm) = (B::eq_mask(d, cr), B::eq_mask(d, lf));
            let blank = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & clip & !((1u64 << sk) - 1);
            if blank != 0 {
                return Some(abp + blank.trailing_zeros() as usize);
            }
        }
        None
    }
}
#[inline(always)]
fn tier_tail_window(bp: usize, hs: usize, he: usize, tot: usize, lanes: usize, full_mask: u64) -> Option<(usize, u64)> {
    if bp + lanes <= tot {
        return Some((bp, (1u64 << (he - bp)) - 1));
    }
    let (abp, sb, eb) = (tot - lanes, bp - (tot - lanes) + usize::from(bp == hs), he - (tot - lanes));
    (sb < eb).then(|| (abp, (if eb >= lanes { full_mask } else { (1u64 << eb) - 1 }) & !((1u64 << sb) - 1)))
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
pub(crate) unsafe fn get_header_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    // SAFETY: caller verified `buf.len() >= B::LANES`, `he <= buf.len()`, and CPU feature support for `B`.
    unsafe {
        let (tot, ptr, lf, fv, tv, mut bp) = (buf.len(), buf.as_ptr(), B::splat(10), B::splat(fm0), B::splat(t0), hs);
        let full_mask = if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 };
        let v0 = 'hit: {
            macro_rules! check_block {
                ($at:expr, $vm:expr) => {{
                    let d = B::load(ptr.add($at));
                    let fm = B::folded_eq_mask(d, fv, tv) & $vm;
                    if fm != 0 {
                        let pe = if $at > hs { u64::from(buf[$at - 1] == b'\n') } else { 0 };
                        let cand = (((B::eq_mask(d, lf) << 1) | pe) & full_mask) & fm;
                        if cand != 0
                            && let Some(v) = check_candidates(buf, $at, cand, he, name, lf0, lt0)
                        {
                            break 'hit v;
                        }
                    }
                }};
            }
            while bp + B::LANES <= he {
                check_block!(bp, full_mask);
                bp += B::LANES;
            }
            if bp < he {
                let (abp, vm) = tier_tail_window(bp, hs, he, tot, B::LANES, full_mask)?;
                check_block!(abp, vm);
            }
            return None;
        };
        Some(extract_value_span_tier::<B>(buf, v0, he))
    }
}
macro_rules! def_tier_wrappers {
    (@mid $tier:ident, $(#[$attr:meta])* $blk:ty, $bhi:ident, $hf:ident) => {
        cfg_tier!($tier
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline(never)] pub(crate) unsafe fn $bhi(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { build_header_index_tier::<$blk>(buf, hs, he, idx) };
            }
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline] pub(crate) unsafe fn $hf(buf: &[u8], hs: usize, he: usize) -> bool {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { has_folded_line_tier::<$blk>(buf, hs, he) }
            }
        );
    };
    (@tail $tier:ident, $(#[$attr:meta])* $blk:ty, $bhi:ident, $hf:ident, $feol:ident, $nhmb:ident) => {
        def_tier_wrappers!(@mid $tier, $(#[$attr])* $blk, $bhi, $hf);
        cfg_tier!($tier
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline] pub(crate) unsafe fn $feol(buf: &[u8], p: usize, he: usize) -> usize {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { find_eol_tier::<$blk>(buf, p, he) }
            }
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline(never)] pub(crate) unsafe fn $nhmb(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { next_header_matches_batch_tier::<$blk>(buf, hs, he, name, pre, out) }
            }
        );
    };
    ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident, $bhi:ident, $hf:ident, $feol:ident, $nhmb:ident) => {
        def_tier_wrappers!(@head $tier, $(#[$attr])* $blk, $bs, $gh);
        def_tier_wrappers!(@tail $tier, $(#[$attr])* $blk, $bhi, $hf, $feol, $nhmb);
    };
    ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident, $bhi:ident, $hf:ident) => {
        def_tier_wrappers!(@head $tier, $(#[$attr])* $blk, $bs, $gh);
        def_tier_wrappers!(@mid $tier, $(#[$attr])* $blk, $bhi, $hf);
    };
    (@head $tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident) => {
        cfg_tier!($tier
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline] pub(crate) unsafe fn $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { blank_search_tier::<$blk>(buf, hs, tot) }
            }
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* #[inline] pub(crate) unsafe fn $gh(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { get_header_tier::<$blk>(buf, hs, he, name, pre) }
            }
        );
    };
}
#[cfg(target_arch = "x86_64")]
pub type HeaderIndexAvx512 = Avx512Block;
#[cfg(target_arch = "aarch64")]
pub type HeaderIndexNeon = NeonBlock;
def_tier_wrappers!(
    avx512,
    #[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
    HeaderIndexAvx512,
    blank_search_avx512,
    get_header_avx512,
    build_header_index_avx512,
    has_folded_line_avx512,
    find_eol_avx512,
    next_header_matches_batch_avx512
);
def_tier_wrappers!(
    @tail avx2,
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    Avx2Block, build_header_index_avx2_32, has_folded_line_avx2, find_eol_avx2, next_header_matches_batch_avx2
);
def_tier_wrappers!(
    sse42,
    #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
    Sse2Block,
    blank_search_sse2,
    get_header_sse42,
    build_header_index_sse2,
    has_folded_line_sse2
);
def_tier_wrappers!(
    neon,
    #[target_feature(enable = "neon")]
    HeaderIndexNeon,
    blank_search_neon,
    get_header_neon,
    build_header_index_neon,
    has_folded_line_neon,
    find_eol_neon,
    next_header_matches_batch_neon
);
cfg_tier!(avx2 macro_rules! avx2_scan_blank_mask {
    ($ptr:expr, $tot:expr, $base:expr, $mask:expr, |$e:ident, $c:ident| $on:expr) => {{
        let mut m: u64 = $mask;
        while m != 0 {
            let at = $base + m.trailing_zeros() as usize;
            avx2_blank_check!($ptr, $tot, at, |$e, $c| $on);
            m &= m - 1;
        }
    }};
});
cfg_tier!(avx2 macro_rules! blank_search_avx2_body {
    ($buf:expr, $hs:expr, $tot:expr) => {{
        let (lf, v14, v23, ptr, mut found) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), _mm256_set1_epi8(23), $buf.as_ptr(), None);
        macro_rules! pair_score {
            ($o:expr) => {{
                let a = _mm256_loadu_si256(ptr.add($o - 1).cast());
                _mm256_adds_epu8(a, _mm256_avg_epu8(a, _mm256_loadu_si256(ptr.add($o).cast())))
            }};
        }
        macro_rules! min4 {
            ($o:expr) => {
                _mm256_min_epu8(_mm256_min_epu8(pair_score!($o), pair_score!($o + 32)), _mm256_min_epu8(pair_score!($o + 64), pair_score!($o + 96)))
            };
        }
        macro_rules! no_hit {
            ($v:expr) => {{
                let h = _mm256_subs_epu8(v23, $v);
                _mm256_testz_si256(h, h) != 0
            }};
        }
        let mut bp = $hs;
        if bp + 2560 <= $tot && no_hit!(pair_score!(bp)) {
            bp += avx2_align32_advance(ptr.addr(), bp);
        }
        while bp + 256 <= $tot && no_hit!(_mm256_min_epu8(min4!(bp), min4!(bp + 128))) {
            bp += 256;
        }
        if bp + 128 < $tot && no_hit!(min4!(bp)) {
            bp += 128;
        }
        if bp + 64 < $tot && no_hit!(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32))) {
            bp += 64;
        }
        'bs: {
            macro_rules! scan_m {
                ($base:expr, $mask:expr) => {
                    avx2_scan_blank_mask!(ptr, $tot, $base, $mask, |e, c| {
                        found = Some((e, c));
                        break 'bs;
                    })
                };
            }
            while bp + 64 <= $tot {
                let (h0, h1) = (avx2_blank_hit32!(ptr, lf, v14, bp), avx2_blank_hit32!(ptr, lf, v14, bp + 32));
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) == 0 {
                    scan_m!(bp, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
                }
                bp += 64;
            }
            if bp < $tot {
                if $tot >= 33 {
                    if bp + 32 < $tot {
                        let h0 = avx2_blank_hit32!(ptr, lf, v14, bp);
                        if _mm256_testz_si256(h0, h0) == 0 {
                            scan_m!(bp, _mm256_movemask_epi8(h0) as u32 as u64);
                        }
                        bp += 32;
                    }
                    let (at0, skip) = ($tot - 32, bp.saturating_sub($tot - 32));
                    let h = avx2_blank_hit32!(ptr, lf, v14, at0);
                    if _mm256_testz_si256(h, h) == 0 {
                        scan_m!(at0, ((_mm256_movemask_epi8(h) as u32) & !((1u32 << (skip & 31)) - 1)) as u64);
                    }
                } else {
                    while bp < $tot {
                        if *ptr.add(bp - 1) == b'\n' {
                            avx2_blank_check!(ptr, $tot, bp, |e, c| {
                                found = Some((e, c));
                                break 'bs;
                            });
                        }
                        bp += 1;
                    }
                }
            }
        }
        found
    }};
});
def_avx2_fn!(
    fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `tot >= 32`, `hs < tot <= buf.len()`.
        unsafe { blank_search_avx2_body!(buf, hs, tot) }.map(|(at, _)| at)
    }
);
#[inline]
pub(crate) fn blank_search_swar(buf: &[u8], hs: usize) -> Option<usize> {
    let tot = buf.len();
    if tot >= 8 && hs > 0 {
        // SAFETY: `SwarBlock` requires no SIMD features and `tot >= 8`, `hs >= 1`.
        return unsafe { blank_search_tier::<SwarBlock>(buf, hs, tot) };
    }
    blank_search_scalar_tail(buf, hs)
}
#[inline(always)]
pub(crate) fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
    let tot = head.len();
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && (16..32).contains(&tot) {
        // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`.
        return unsafe { blank_search_sse2(head, hs, tot) };
    }
    dispatch_simd!(tot, avx512: return blank_search_avx512(head, hs, tot), avx2: return blank_search_avx2(head, hs, tot), sse42: return blank_search_sse2(head, hs, tot), neon: return blank_search_neon(head, hs, tot));
    blank_search_swar(head, hs)
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cold]
#[inline(never)]
pub(crate) unsafe fn parse_lazy_req_line_slow(head: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe {
        match parse_request_line_avx2_body!('rline, false, head) {
            Ok((m, p, v, h, _, _)) => Ok((m, p, v, h)),
            Err(e) => Err(e),
        }
    }
}
cfg_not_static_avx512! {
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `head.len() >= 36`.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    pub(crate) unsafe fn parse_lazy_head_avx2_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (tot, ptr) = (head.len(), head.as_ptr());
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        let (ms, ps, ver, hs) = parse_lazy_req_line_x86!(head, ptr, tot);
        #[cfg(target_arch = "x86")]
        let (ms, ps, ver, hs) = {
            let (m, p, v, h) = parse_lazy_req_line_slow(head)?;
            if h >= tot {
                return Err(Error::Incomplete);
            }
            (m, p, v, h)
        };
        macro_rules! scan_blank_mask {
            ($base:expr, $mask:expr) => {
                avx2_scan_blank_mask!(ptr, tot, $base, $mask, |e, c| {
                    return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c));
                })
            };
        }
        let (lf, v14) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14));
        if tot - hs <= 96 {
            if tot - hs <= 64 {
                let m: u64 = if tot - hs <= 32 {
                    ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32) >> (hs - (tot - 32))) as u64
                } else {
                    (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, hs)) as u32 as u64) | ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32 as u64) << (tot - 32 - hs))
                };
                scan_blank_mask!(hs, m);
            } else {
                let (h0, h1, h2) = (avx2_blank_hit32!(ptr, lf, v14, hs), avx2_blank_hit32!(ptr, lf, v14, hs + 32), avx2_blank_hit32!(ptr, lf, v14, tot - 32));
                let any01 = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any01, any01) == 0 {
                    scan_blank_mask!(hs, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
                }
                scan_blank_mask!(tot - 32, _mm256_movemask_epi8(h2) as u32 as u64);
            }
            return Err(Error::Incomplete);
        }
        {
            let (h0, h1) = (avx2_blank_hit32!(ptr, lf, v14, hs), avx2_blank_hit32!(ptr, lf, v14, hs + 32));
            let any01 = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any01, any01) == 0 {
                scan_blank_mask!(hs, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
            }
        }
        let Some((e, c)) = blank_search_avx2_body!(head, hs + 64, tot) else {
            return Err(Error::Incomplete);
        };
        Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c))
        }
    }
}
#[inline(always)]
pub(crate) fn parse_lazy_head(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    if head.len() >= 36 {
        try_x86_64_simd!(return parse_lazy_head_avx512_core(head), return parse_lazy_head_avx2_core(head), {});
    }
    #[cfg(target_arch = "x86")]
    if head.len() >= 36 {
        dispatch_avx2!(return parse_lazy_head_avx2_core(head));
    }
    #[cfg(target_arch = "aarch64")]
    if head.len() >= 18 && allow_neon_fast() {
        // SAFETY: NEON is baseline on aarch64 and `head.len() >= 18`.
        return unsafe { parse_lazy_head_neon_core(head) };
    }
    parse_lazy_head_fallback_direct(head)
}
pub(crate) fn parse_lazy_heads_batch_simd(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_lazy_heads_batch_avx512(buf, out, offsets),
        parse_lazy_heads_batch_avx2(buf, out, offsets),
        parse_lazy_heads_batch_sse42(buf, out, offsets),
        parse_lazy_heads_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, |sl, slot| crate::lazy::parse_head(sl).map(|(h, n)| {
            *slot = h;
            n
        }))
    )
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn build_header_index_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    // SAFETY: caller verified CPU feature support for `B` and `he >= B::LANES` with `hs < he <= buf.len()`.
    unsafe {
        let (ptr, vcol, vcr, vlf) = (buf.as_ptr(), B::splat(b':'), B::splat(b'\r'), B::splat(b'\n'));
        let (mut pos, mut slot) = (hs, 0usize);
        macro_rules! refill {
            ($p:expr) => {{
                let (bs, _) = simd_block_window(he, $p, B::LANES);
                let d = B::load(ptr.add(bs));
                let cm = B::eq_mask(d, vcol);
                let em = B::eq_mask(d, vcr) | B::eq_mask(d, vlf);
                (bs, cm, em)
            }};
        }
        let (mut bs, mut cm, mut em) = refill!(pos);
        macro_rules! adv_le {
            ($le:expr) => {
                if $le >= he {
                    he
                } else if $le + 1 < he && core::ptr::read_unaligned(ptr.add($le) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                    $le + 2
                } else {
                    $le + 1
                }
            };
        }
        while pos < he {
            let mut sp = pos;
            let (nlen, eol_start) = loop {
                if sp >= bs + B::LANES {
                    if sp >= he {
                        return;
                    }
                    (bs, cm, em) = refill!(sp);
                }
                let off = sp - bs;
                let (cm_s, em_s) = (cm >> off, em >> off);
                if (cm_s | em_s) != 0 {
                    let (ctz, etz) = (cm_s.trailing_zeros() as usize, em_s.trailing_zeros() as usize);
                    if cm_s != 0 && (em_s == 0 || ctz < etz) {
                        if em_s != 0 {
                            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), sp - pos + ctz), slot);
                            slot += 1;
                            pos = adv_le!(sp + etz);
                            break (usize::MAX, 0);
                        }
                        break (sp - pos + ctz, bs + B::LANES);
                    }
                    pos = adv_le!(sp + etz);
                    break (usize::MAX, 0);
                }
                sp = bs + B::LANES;
            };
            if nlen == usize::MAX {
                continue;
            }
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), nlen), slot);
            slot += 1;
            let mut ep = eol_start;
            let le = loop {
                if ep >= he {
                    break he;
                }
                if ep >= bs + B::LANES {
                    (bs, cm, em) = refill!(ep);
                }
                let m = em >> (ep - bs);
                if m != 0 {
                    break ep + m.trailing_zeros() as usize;
                }
                ep = bs + B::LANES;
            };
            pos = adv_le!(le);
        }
    }
}
#[inline]
pub(crate) fn build_header_index_simd(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    let mut idx = marbhttp_header_secure::HeaderIndex::empty();
    if hs >= he || he > buf.len() {
        return idx;
    }
    dispatch_simd!(
        he,
        avx512: { build_header_index_avx512(buf, hs, he, &mut idx); return idx; },
        avx2: { build_header_index_avx2_32(buf, hs, he, &mut idx); return idx; },
        sse42: {},
        neon: if he - hs >= 16 { build_header_index_neon(buf, hs, he, &mut idx); return idx; }
    );
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he - hs >= 16 {
        // SAFETY: SSE2 is baseline on x86_64 and `he - hs >= 16` with `he <= buf.len()`.
        unsafe { build_header_index_sse2(buf, hs, he, &mut idx) };
        return idx;
    }
    build_header_index_swar(buf, hs, he, 0, &mut idx);
    idx
}
macro_rules! def_parse_header_block_ctl_body {
    ($core:ident, $sl:expr, $hs:expr, $out:expr, $idx:expr) => {{
        let hstart = $out.as_mut_ptr();
        match $core::<Header, false, CTL_HOOK_INDEX>($sl, $hs, hstart, hstart, hstart.add($out.len()), 0, Some($idx)) {
            Ok((_, written, _)) => Ok(written),
            Err((line_start, written, _)) => parse_header_block_swar($sl, line_start, written, $out, $idx),
        }
    }};
}
def_avx512_uri_fn!(full #[inline(never)] ; pub(crate) unsafe fn parse_header_block_avx512_ctl_fast(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and buffer bounds.
    unsafe { def_parse_header_block_ctl_body!(parse_headers_avx512_ctl_core, sl, hs, out, idx) }
});
def_avx2_fn!(noinline_x64 fn parse_header_block_avx2_ctl_fast(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and buffer bounds.
    unsafe { def_parse_header_block_ctl_body!(parse_headers_avx2_ctl_core, sl, hs, out, idx) }
});
#[inline]
pub(crate) fn parse_header_block_into(buf: &[u8], hs: usize, he: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let sl = &buf[..he];
    dispatch_simd!(
        he,
        avx512: return parse_header_block_avx512_ctl_fast(sl, hs, out, idx),
        avx2: return parse_header_block_avx2_ctl_fast(sl, hs, out, idx),
        sse42: return parse_header_block_sse42(sl, hs, out, idx),
        neon: return parse_header_block_neon(sl, hs, out, idx)
    );
    parse_header_block_swar(sl, hs, 0, out, idx)
}

/// Generic `SimdBlock`-parameterized `obs-fold` (`\n ` or `\n\t`) detector.
///
/// # Safety
/// Caller must verify CPU features required by `B` and `hs < he <= buf.len()`.
#[inline(always)]
pub(crate) unsafe fn has_folded_line_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize) -> bool {
    if he < B::LANES + 1 {
        return false;
    }
    let mut p = hs + 1;
    // SAFETY: Caller verified CPU features for `B` and `he >= B::LANES + 1`, so `o >= 1` and `o + B::LANES <= he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), B::splat(10), B::splat(b' '), B::splat(b'\t'));
        while p + B::LANES <= he {
            if (B::eq_mask(B::load(ptr.add(p - 1)), lf) & (B::eq_mask(B::load(ptr.add(p)), sp) | B::eq_mask(B::load(ptr.add(p)), tb))) != 0 {
                return true;
            }
            p += B::LANES;
        }
        if p < he {
            let o = he - B::LANES;
            ((B::eq_mask(B::load(ptr.add(o - 1)), lf) & (B::eq_mask(B::load(ptr.add(o)), sp) | B::eq_mask(B::load(ptr.add(o)), tb))) >> (p - o)) != 0
        } else {
            false
        }
    }
}
pub(crate) fn has_folded_line_simd(buf: &[u8], mut pos: usize, he: usize) -> bool {
    if pos > he || he > buf.len() {
        return true;
    }
    if pos == he || matches!(buf[pos], b' ' | b'\t') {
        return pos < he;
    }
    dispatch_simd!(
        he - pos,
        avx512: if he - pos >= 65 { return has_folded_line_avx512(buf, pos, he); },
        avx2: if he - pos >= 33 { return has_folded_line_avx2(buf, pos, he); },
        sse42: if allow_sse2_fast() && he >= 17 { return has_folded_line_sse2(buf, pos, he); },
        neon: if he >= 17 { return has_folded_line_neon(buf, pos, he); }
    );
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he >= 17 {
        // SAFETY: SSE2 is baseline on x86_64, `he >= 17`, and `pos < he <= buf.len()`.
        return unsafe { has_folded_line_sse2(buf, pos, he) };
    }
    while pos + 8 <= he {
        let mut h = word_has_mask(read_le_u64(buf, pos), b'\n');
        while h != 0 {
            let nl = pos + ((h.trailing_zeros() as usize) >> 3);
            if nl + 1 < he && matches!(buf[nl + 1], b' ' | b'\t') {
                return true;
            }
            h &= h - 1;
        }
        pos += 8;
    }
    (pos..he).any(|p| buf[p] == b'\n' && p + 1 < he && matches!(buf[p + 1], b' ' | b'\t'))
}
/// Generic `SimdBlock`-parameterized CR/LF EOL scanner.
///
/// # Safety
/// Caller must verify CPU features required by `B` and `p <= he <= buf.len()`.
#[inline(always)]
pub(crate) unsafe fn find_eol_tier<B: SimdBlock>(buf: &[u8], mut p: usize, he: usize) -> usize {
    // SAFETY: Caller verified CPU features for `B` and `he <= buf.len()`; loop checks `p + B::LANES <= he`.
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), B::splat(13), B::splat(10));
        while p + B::LANES <= he {
            let d = B::load(ptr.add(p));
            let m = B::eq_mask(d, cr) | B::eq_mask(d, lf);
            if m != 0 {
                return p + m.trailing_zeros() as usize;
            }
            p += B::LANES;
        }
    }
    find_eol_swar(buf, p, he)
}
#[cold]
#[inline(never)]
pub(crate) fn extract_value_span_slow(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let vs = trim_leading_ows(buf, v0, he);
    let le = 'eol: {
        dispatch_simd!(
            he.saturating_sub(vs),
            avx512: break 'eol find_eol_avx512(buf, vs, he),
            avx2: break 'eol find_eol_avx2(buf, vs, he),
            sse42: break 'eol find_eol_tier::<Sse2Block>(buf, vs, he),
            neon: break 'eol find_eol_neon(buf, vs, he)
        );
        #[cfg(target_arch = "x86_64")]
        if allow_sse2_fast() && vs + 16 <= he {
            // SAFETY: SSE2 is baseline on x86_64 and `vs + 16 <= he <= buf.len()`.
            break 'eol unsafe { find_eol_tier::<Sse2Block>(buf, vs, he) };
        }
        find_eol_swar(buf, vs, he)
    };
    (finish_value_span(buf, vs, le), le)
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[inline(always)]
pub(crate) unsafe fn finish_extract_value_mask(ptr: *const u8, v0: usize, he: usize, mask: u64) -> Option<(Span, usize)> {
    // SAFETY: Caller guarantees `v0 < he <= buf.len()` and `mask` marks CR/LF bytes starting at `v0`.
    unsafe {
        if mask != 0 {
            let (vs_off, rel_le) = (usize::from(*ptr.add(v0) == b' '), mask.trailing_zeros() as usize);
            let (vs, le) = (v0 + vs_off, v0 + rel_le);
            if rel_le > vs_off && le <= he && *ptr.add(vs) > b' ' && *ptr.add(le - 1) > b' ' {
                return Some((Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le));
            }
        }
        None
    }
}
/// # Safety
/// Caller must verify CPU features required by `B` and `he <= buf.len()`.
#[inline(always)]
unsafe fn extract_value_span_tier<B: SimdBlock>(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let tot = buf.len();
    if tot >= B::LANES && he <= tot && v0 < he {
        let ptr = buf.as_ptr();
        let (at, sh) = if v0 + B::LANES <= tot { (v0, 0) } else { (tot - B::LANES, v0 - (tot - B::LANES)) };
        // SAFETY: Caller verified CPU features for `B` and `at + B::LANES <= tot`.
        unsafe {
            let d = B::load(ptr.add(at));
            if let Some(found) = finish_extract_value_mask(ptr, v0, he, (B::eq_mask(d, B::splat(13)) | B::eq_mask(d, B::splat(10))) >> sh) {
                return found;
            }
        }
    }
    extract_value_span_slow(buf, v0, he)
}
#[inline(always)]
pub(crate) fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() {
        let tot = buf.len();
        if tot >= 16 && he <= tot && v0 < he {
            let ptr = buf.as_ptr();
            // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`, `v0 < he <= tot`.
            unsafe {
                let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                if v0 + 16 <= tot {
                    let d0 = _mm_loadu_si128(ptr.add(v0).cast());
                    let m0 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32;
                    if m0 != 0 {
                        if let Some(found) = finish_extract_value_mask(ptr, v0, he, u64::from(m0)) {
                            return found;
                        }
                    } else if v0 + 32 <= tot {
                        let d1 = _mm_loadu_si128(ptr.add(v0 + 16).cast());
                        let m1 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d1, cr), _mm_cmpeq_epi8(d1, lf))) as u32;
                        if m1 != 0
                            && let Some(found) = finish_extract_value_mask(ptr, v0, he, u64::from(m1) << 16)
                        {
                            return found;
                        }
                    }
                } else {
                    let (at, sh) = (tot - 16, v0 - (tot - 16));
                    let d0 = _mm_loadu_si128(ptr.add(at).cast());
                    let m0 = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32) >> sh;
                    if m0 != 0
                        && let Some(found) = finish_extract_value_mask(ptr, v0, he, u64::from(m0))
                    {
                        return found;
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { extract_value_span_tier::<NeonBlock>(buf, v0, he) };
    }
    extract_value_span_slow(buf, v0, he)
}
cfg_tier!(avx2 macro_rules! avx2_header_cand_loop {
        ($buf:expr, $hs:expr, $he:expr, $nlen:expr, $fm0:expr, $t0:expr, $lf0:expr, $lt0:expr, |$base:ident, $m:ident, $bp_id:ident| $on:expr) => {{
            let (ptr, scan_end) = ($buf.as_ptr(), $he.saturating_sub($nlen));
            let (lf, fv, tv, lfv, ltv, mut $bp_id) = (_mm256_set1_epi8(10), _mm256_set1_epi8($fm0 as i8), _mm256_set1_epi8($t0 as i8), _mm256_set1_epi8($lf0 as i8), _mm256_set1_epi8($lt0 as i8), $hs + 1);
            macro_rules! load_hit32 {
                ($o:expr) => {{
                    let (d, dl) = (_mm256_loadu_si256(ptr.add($o).cast()), _mm256_loadu_si256(ptr.add($o + $nlen - 1).cast()));
                    (d, _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_or_si256(d, fv), tv), _mm256_cmpeq_epi8(_mm256_or_si256(dl, lfv), ltv)))
                }};
            }
            while $bp_id + 64 <= scan_end {
                let ((d0, h0), (d1, h1), $base) = (load_hit32!($bp_id), load_hit32!($bp_id + 32), $bp_id);
                $bp_id += 64;
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) != 0 {
                    continue;
                }
                let lf64 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf)) as u32 as u64) << 32);
                let hm = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                let mut $m = ((lf64 << 1) | u64::from(*ptr.add($base - 1) == b'\n')) & hm;
                if $m != 0 {
                    let _ = &mut $m;
                    $on
                }
            }
            macro_rules! emit_cand32 {
                ($at:expr, $keep:expr) => {{
                    let ($base, (d, h)) = ($at, load_hit32!($at));
                    if _mm256_testz_si256(h, h) == 0 {
                        let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                        let plf = u32::from($base > 0 && *ptr.add($base - 1) == b'\n');
                        let mut $m = ((((lfm << 1) | plf) & (_mm256_movemask_epi8(h) as u32)) & $keep) as u64;
                        if $m != 0 {
                            let _ = &mut $m;
                            $on
                        }
                    }
                }};
            }
            if $bp_id + 32 <= scan_end {
                let at = $bp_id;
                $bp_id += 32;
                emit_cand32!(at, u32::MAX);
            }
            if $bp_id < scan_end {
                if scan_end >= 32 {
                    let (at, skip) = (scan_end - 32, $bp_id - (scan_end - 32));
                    $bp_id = scan_end;
                    emit_cand32!(at, !((1u32 << skip) - 1));
                } else {
                    let (mut $m, $base) = (0u64, $bp_id);
                    while $bp_id < scan_end {
                        if *ptr.add($bp_id - 1) == b'\n' && (*ptr.add($bp_id) | $fm0) == $t0 && (*ptr.add($bp_id + $nlen - 1) | $lf0) == $lt0 {
                            $m |= 1u64 << ($bp_id - $base);
                        }
                        $bp_id += 1;
                    }
                    if $m != 0 {
                        let _ = &mut $m;
                        $on
                    }
                }
            }
            let _ = $bp_id;
        }}; });
def_avx2_fn!(inline fn find_header_v0_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<usize> {
    let nlen = name.len();
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
    unsafe {
        avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, _bp| if let Some(v) = check_candidates(buf, base, m, he, name, lf0, lt0) {
            return Some(v);
        });
    }
    None
});
def_avx2_fn!(
    fn get_header_avx2_pre(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
        let buf = buf.get(..he)?;
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
        let v0 = unsafe { find_header_v0_avx2(buf, hs, he, name, pre) }?;
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `he <= buf.len()`.
        Some(unsafe { extract_value_span_tier::<Avx2Block>(buf, v0, he) })
    }
);
#[cold]
#[inline(never)]
pub(crate) fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if !name.is_empty() && buf.len() >= 8 {
        // SAFETY: `SwarBlock` requires no SIMD features and `buf.len() >= 8`.
        return unsafe { get_header_tier::<SwarBlock>(buf, hs, he, name, name_pre(name)) };
    }
    get_header_scalar_tail(buf, hs, he, name)
}
#[inline(always)]
pub(crate) fn first_line_match_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    let nlen = name.len();
    if he > buf.len() || hs + nlen >= he {
        return None;
    }
    let ptr = buf.as_ptr();
    // SAFETY: `hs + nlen < he <= buf.len()`.
    unsafe {
        if *ptr.add(hs + nlen) != b':' {
            return None;
        }
        let matched = if nlen == 4 && name[0].is_ascii_alphabetic() && name[1].is_ascii_alphabetic() && name[2].is_ascii_alphabetic() && name[3].is_ascii_alphabetic() {
            let a = core::ptr::read_unaligned(ptr.add(hs) as *const u32);
            let b = core::ptr::read_unaligned(name.as_ptr() as *const u32);
            ((a ^ b) & !0x2020_2020) == 0
        } else {
            name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(hs), nlen), name) && !has_header_name_delim(name)
        };
        if !matched {
            return None;
        }
    }
    Some(extract_value_span(buf, hs + nlen + 1, he))
}
#[inline]
pub(crate) fn dispatch_get_header_tier(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && !name.is_empty() && buf.len() >= 16 {
        if end.saturating_sub(pos) >= 64 {
            dispatch_avx512!(return get_header_avx512(buf, pos, end, name, pre));
        }
        if buf.len() >= 32 {
            dispatch_avx2!(return get_header_avx2_pre(buf, pos, end, name, pre));
        }
        // SAFETY: SSE2 is baseline on x86_64 and `buf.len() >= 16`.
        return unsafe { get_header_sse42(buf, pos, end, name, pre) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && !name.is_empty() && buf.len() >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() >= 16`.
        return unsafe { get_header_neon(buf, pos, end, name, pre) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = pre;
    get_header_swar(buf, pos, end, name)
}
#[inline(never)]
pub(crate) fn get_header_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    if name.is_empty() {
        return get_header_swar(buf, hs, he, name).map(|(sp, _)| sp);
    }
    dispatch_get_header_tier(buf, hs, he, name, name_pre(name)).map(|(sp, _)| sp).filter(|_| !has_header_name_delim(name))
}
#[inline]
pub(crate) fn next_header_match(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    first_line_match_fast(buf, pos, end, name).or_else(|| dispatch_get_header_tier(buf, pos, end, name, pre))
}
/// # Safety
/// Caller must verify CPU features required by `B` and `buf.len() >= B::LANES`, `he <= buf.len()`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn next_header_matches_batch_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
    let (nlen, cap, mut cnt) = (name.len(), out.len(), 0usize);
    if cap == 0 || hs >= he || he > buf.len() || buf.len() < B::LANES {
        return (0, he);
    }
    // SAFETY: Caller verified `buf.len() >= B::LANES`, `he <= buf.len()`, and CPU feature support for `B`.
    unsafe {
        let (tot, ptr, lf, fv, tv, mut bp) = (buf.len(), buf.as_ptr(), B::splat(10), B::splat(fm0), B::splat(t0), hs);
        let full_mask = if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 };
        macro_rules! scan_blk {
            ($at:expr, $vm:expr) => {{
                let d = B::load(ptr.add($at));
                let fm = B::folded_eq_mask(d, fv, tv) & $vm;
                if fm != 0 {
                    let pe = if $at > hs { u64::from(buf[$at - 1] == b'\n') } else { 0 };
                    let mut cand = (((B::eq_mask(d, lf) << 1) | pe) & full_mask) & fm;
                    while cand != 0 {
                        let pos = $at + cand.trailing_zeros() as usize;
                        cand &= cand - 1;
                        if pos + nlen < he && (buf[pos + nlen - 1] | lf0) == lt0 && buf[pos + nlen] == b':' && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
                            let (sp, le) = extract_value_span_tier::<B>(buf, pos + nlen + 1, he);
                            out[cnt] = sp;
                            cnt += 1;
                            let nxt = advance_eol_idx(buf, le, he);
                            if cnt >= cap {
                                return (cnt, nxt);
                            }
                            if nxt > bp {
                                bp = nxt;
                                break;
                            }
                            let rel = nxt.saturating_sub($at);
                            if rel < B::LANES {
                                cand &= !((1u64 << rel) - 1);
                            } else {
                                break;
                            }
                        }
                    }
                }
            }};
        }
        while bp + B::LANES <= he {
            let at = bp;
            bp += B::LANES;
            scan_blk!(at, full_mask);
        }
        if bp < he {
            let Some((abp, vm)) = tier_tail_window(bp, hs, he, tot, B::LANES, full_mask) else {
                return (cnt, he);
            };
            bp = he;
            scan_blk!(abp, vm);
            let _ = bp;
        }
        (cnt, he)
    }
}
#[inline(never)]
pub fn next_header_matches_batch(buf: &[u8], mut pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span; 8]) -> (usize, usize) {
    let mut cnt = 0usize;
    while cnt < 8 && pos < end {
        let Some((sp, le)) = first_line_match_fast(buf, pos, end, name) else {
            break;
        };
        out[cnt] = sp;
        cnt += 1;
        pos = advance_eol_idx(buf, le, end);
    }
    if cnt >= 8 || pos >= end {
        return (cnt, pos);
    }
    if !name.is_empty() {
        dispatch_simd!(
            buf.len(),
            avx512: { let (added, next_pos) = next_header_matches_batch_avx512(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + added, next_pos); },
            avx2: { let (added, next_pos) = next_header_matches_batch_avx2(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + added, next_pos); },
            sse42: {},
            neon: { let (added, next_pos) = next_header_matches_batch_neon(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + added, next_pos); }
        );
    }
    while cnt < 8 && pos < end {
        let Some((sp, le)) = next_header_match(buf, pos, end, name, pre) else {
            return (cnt, end);
        };
        out[cnt] = sp;
        cnt += 1;
        pos = advance_eol_idx(buf, le, end);
    }
    (cnt, pos)
}
