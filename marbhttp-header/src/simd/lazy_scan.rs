//! Lazy head scanning, header indexing, folded-line detection, and value extraction.

use super::*;

#[cfg(target_arch = "x86_64")]
macro_rules! checked_lookup_simd_body {
    ($w:literal, $mask_ty:ty, $sl:expr, $hs:expr, $name:expr, $zero:expr, |$p:ident| $load:expr, |$dn:ident| $bad_name:expr, |$dv:ident| $bad_val:expr) => {{
        let (he, ptr, nlen, mut pos, mut found) = ($sl.len(), $sl.as_ptr(), $name.len(), $hs, None);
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
    if allow_neon_fast() && he.saturating_sub(hs) >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { checked_lookup_neon(sl, hs, name) };
    }
    let (nlen, mut found) = (name.len(), None);
    for_each_checked_header_swar(sl, hs, |ns, vs| {
        if found.is_none() && ns.len as usize == nlen && name_eq_ci_unchecked(ns.as_slice(sl), name) {
            found = Some(vs);
        }
        Ok(())
    })?;
    Ok(found)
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
    // SAFETY: caller verified `tot >= B::LANES`, `hs >= 1`, and CPU feature support for `B`.
    unsafe {
        let (cr, lf, ptr, mut bp, clip) = (B::splat(13), B::splat(10), buf.as_ptr(), hs - 1, if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 });
        while bp + 1 < tot {
            let abp = if bp + B::LANES <= tot { bp } else { tot - B::LANES };
            let (last, d) = (abp + B::LANES >= tot, B::load(ptr.add(abp)));
            let (crm, lfm) = (B::eq_mask(d, cr), B::eq_mask(d, lf));
            let mut blank = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & clip;
            if last {
                let sk = (bp + 1) - abp;
                if sk >= B::LANES {
                    break;
                }
                blank &= !((1u64 << sk) - 1);
            } else {
                blank &= (1u64 << (B::LANES - 1)) - 1;
            }
            if blank != 0 {
                return Some(abp + blank.trailing_zeros() as usize);
            } else if last {
                break;
            }
            bp += B::LANES - 2;
        }
        None
    }
}
def_avx2_fn!(inline fn find_eol_avx2(buf: &[u8], mut p: usize, he: usize) -> usize {
    let ptr = buf.as_ptr();
    // SAFETY: caller verified AVX2 and `he <= buf.len()`; loop bounds guard all 32-byte loads.
    unsafe {
        let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
        macro_rules! eol32 {
            ($o:expr) => {{
                let d = _mm256_loadu_si256(ptr.add($o).cast());
                _mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))
            }};
        }
        while p + 128 <= he {
            let (h0, h1, h2, h3) = (eol32!(p), eol32!(p + 32), eol32!(p + 64), eol32!(p + 96));
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                let m0 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                if m0 != 0 {
                    return p + m0.trailing_zeros() as usize;
                }
                let m1 = (_mm256_movemask_epi8(h2) as u32 as u64) | ((_mm256_movemask_epi8(h3) as u32 as u64) << 32);
                return p + 64 + m1.trailing_zeros() as usize;
            }
            p += 128;
        }
        while p + 32 <= he {
            let h = eol32!(p);
            if _mm256_testz_si256(h, h) == 0 {
                return p + (_mm256_movemask_epi8(h) as u32).trailing_zeros() as usize;
            }
            p += 32;
        }
    }
    find_eol_swar(buf, p, he)
});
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
                let (abp, vm) = if bp + B::LANES <= tot {
                    (bp, (1u64 << (he - bp)) - 1)
                } else {
                    let (abp, sb, eb) = (tot - B::LANES, bp - (tot - B::LANES) + usize::from(bp == hs), he - (tot - B::LANES));
                    if sb >= eb {
                        return None;
                    }
                    (abp, (if eb >= B::LANES { full_mask } else { (1u64 << eb) - 1 }) & !((1u64 << sb) - 1))
                };
                check_block!(abp, vm);
            }
            return None;
        };
        Some(extract_value_span(buf, v0, he))
    }
}
macro_rules! def_tier_wrappers { ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident, $bhi:ident) => { cfg_tier!($tier
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline] pub(crate) unsafe fn $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { blank_search_tier::<$blk>(buf, hs, tot) } }
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline] pub(crate) unsafe fn $gh(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { get_header_tier::<$blk>(buf, hs, he, name, pre) } }
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline(never)] pub(crate) unsafe fn $bhi(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { build_header_index_tier::<$blk>(buf, hs, he, idx) }; } ); }; }
#[cfg(target_arch = "x86_64")]
pub type HeaderIndexAvx512 = Avx512Block;
#[cfg(target_arch = "aarch64")]
pub type HeaderIndexNeon = NeonBlock;
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
pub fn restore_compat_written<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], raw: u64) {
    avx2_only::restore_compat_count(headers, ((raw >> 16) & 0xFFFF_FFFF) as usize);
}
def_tier_wrappers!(
    avx512,
    #[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
    HeaderIndexAvx512,
    blank_search_avx512,
    get_header_avx512,
    build_header_index_avx512
);
def_tier_wrappers!(
    sse42,
    #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
    Sse2Block,
    blank_search_sse2,
    get_header_sse42,
    build_header_index_sse2
);
def_tier_wrappers!(
    neon,
    #[target_feature(enable = "neon")]
    HeaderIndexNeon,
    blank_search_neon,
    get_header_neon,
    build_header_index_neon
);
cfg_tier!(avx2 macro_rules! avx2_scan_128 {
    ($ptr:expr, $start:expr, $end:expr, |$o:ident| $hit32:expr, |$b:ident, $m:ident| $chk:expr, |$sb:ident| $scalar:expr) => {{
        macro_rules! chk64 {
            ($base:expr, $a:expr, $b2:expr) => {{
                let m = (_mm256_movemask_epi8($a) as u32 as u64) | ((_mm256_movemask_epi8($b2) as u32 as u64) << 32);
                if m != 0 {
                    let ($b, $m) = ($base, m);
                    $chk;
                }
            }};
        }
        let mut bp = $start;
        while bp + 256 <= $end {
            let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 });
            let (h4, h5, h6, h7) = ({ let $o = bp + 128; $hit32 }, { let $o = bp + 160; $hit32 }, { let $o = bp + 192; $hit32 }, { let $o = bp + 224; $hit32 });
            let (any0, any1) = (_mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3)), _mm256_or_si256(_mm256_or_si256(h4, h5), _mm256_or_si256(h6, h7)));
            let any = _mm256_or_si256(any0, any1);
            if _mm256_testz_si256(any, any) == 0 {
                if _mm256_testz_si256(any0, any0) == 0 {
                    chk64!(bp, h0, h1);
                    chk64!(bp + 64, h2, h3);
                }
                chk64!(bp + 128, h4, h5);
                chk64!(bp + 192, h6, h7);
            }
            bp += 256;
        }
        if bp + 128 <= $end {
            let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 });
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                chk64!(bp, h0, h1);
                chk64!(bp + 64, h2, h3);
            }
            bp += 128;
        }
        if bp + 64 <= $end {
            let (h0, h1) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 });
            if _mm256_testz_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h0, h1)) == 0 {
                chk64!(bp, h0, h1);
            }
            bp += 64;
        }
        if bp < $end {
            if $end >= 33 {
                if bp + 32 < $end {
                    let h0 = { let $o = bp; $hit32 };
                    if _mm256_testz_si256(h0, h0) == 0 {
                        let ($b, $m) = (bp, _mm256_movemask_epi8(h0) as u32 as u64);
                        $chk;
                    }
                    bp += 32;
                }
                let (at, skip) = ($end - 32, bp - ($end - 32));
                let h = { let $o = at; $hit32 };
                if _mm256_testz_si256(h, h) == 0 {
                    let m = ((_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)) as u64;
                    if m != 0 {
                        let ($b, $m) = (at, m);
                        $chk;
                    }
                }
            } else {
                while bp < $end {
                    let $sb = bp;
                    $scalar;
                    bp += 1;
                }
            }
        }
    }};
});
#[cfg(any(target_arch = "x86", target_arch = "x86_64", kani))]
#[inline(always)]
pub(crate) const fn avx2_align32_advance(addr: usize, bp: usize) -> usize {
    32 - (addr.wrapping_add(bp) & 31)
}
cfg_tier!(avx2 macro_rules! blank_search_avx2_body {
    ($buf:expr, $hs:expr, $tot:expr) => {{
        let (lf, v14, v23, ptr, mut found) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), _mm256_set1_epi8(23), $buf.as_ptr(), None);
        macro_rules! pair_score {
            ($o:expr) => {{
                let a = _mm256_loadu_si256(ptr.add($o - 1).cast());
                _mm256_adds_epu8(a, _mm256_avg_epu8(a, _mm256_loadu_si256(ptr.add($o).cast())))
            }};
        }
        let mut bp = $hs;
        if bp + 2560 <= $tot {
            let hit0 = _mm256_subs_epu8(v23, pair_score!(bp));
            if _mm256_testz_si256(hit0, hit0) != 0 {
                bp += avx2_align32_advance(ptr.addr(), bp);
            }
        }
        while bp + 256 <= $tot {
            let m0 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)), _mm256_min_epu8(pair_score!(bp + 64), pair_score!(bp + 96)));
            let m1 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp + 128), pair_score!(bp + 160)), _mm256_min_epu8(pair_score!(bp + 192), pair_score!(bp + 224)));
            let hit = _mm256_subs_epu8(v23, _mm256_min_epu8(m0, m1));
            if _mm256_testz_si256(hit, hit) == 0 {
                break;
            }
            bp += 256;
        }
        if bp + 128 < $tot {
            let m0 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)), _mm256_min_epu8(pair_score!(bp + 64), pair_score!(bp + 96)));
            let hit = _mm256_subs_epu8(v23, m0);
            if _mm256_testz_si256(hit, hit) != 0 {
                bp += 128;
            }
        }
        if bp + 64 < $tot {
            let hit = _mm256_subs_epu8(v23, _mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)));
            if _mm256_testz_si256(hit, hit) != 0 {
                bp += 64;
            }
        }
        if bp + 64 >= $tot && $tot >= 33 {
            if bp < $tot {
                macro_rules! scan_m {
                    ($base:expr, $mask:expr) => {{
                        let mut m: u32 = $mask;
                        while m != 0 {
                            let at = $base + m.trailing_zeros() as usize;
                            avx2_blank_check!(ptr, $tot, at, |e, c| {
                                found = Some((e, c));
                                break;
                            });
                            m &= m - 1;
                        }
                    }};
                }
                if bp + 32 < $tot {
                    scan_m!(bp, _mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, bp)) as u32);
                }
                if found.is_none() {
                    let at0 = $tot - 32;
                    let skip = bp.saturating_sub(at0);
                    scan_m!(at0, (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, at0)) as u32) & !((1u32 << (skip & 31)) - 1));
                }
            }
            found
        } else {
            'bs: {
                avx2_scan_128!(
                    ptr,
                    bp,
                    $tot,
                    |o| avx2_blank_hit32!(ptr, lf, v14, o),
                    |base, m| {
                        let mut m = m;
                        while m != 0 {
                            let at = base + m.trailing_zeros() as usize;
                            avx2_blank_check!(ptr, $tot, at, |e, c| {
                                found = Some((e, c));
                                break 'bs;
                            });
                            m &= m - 1;
                        }
                    },
                    |sb| if *ptr.add(sb - 1) == b'\n' {
                        avx2_blank_check!(ptr, $tot, sb, |e, c| {
                            found = Some((e, c));
                            break 'bs;
                        });
                    }
                );
            }
            found
        }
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
            ($base:expr, $mask:expr) => {{
                let mut m: u64 = $mask;
                while m != 0 {
                    let p = $base + m.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, tot, p, |e, c| {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c));
                    });
                    m &= m - 1;
                }
            }};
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
#[cold]
#[inline(never)]
pub(crate) fn parse_lazy_head_fallback_direct(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
    let tot = head.len();
    let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
    let e = end.ok_or(Error::Incomplete)?;
    Ok((crate::lazy::LazyHead { method: m, path: p, version: v, headers_start: hs as u32, headers_end: e as u32 }, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r')))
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
        parse_batch_scalar(buf, out, offsets, |sl, slot| {
            let (h, n) = crate::lazy::parse_head(sl)?;
            *slot = h;
            Ok(n)
        })
    )
}
#[inline(always)]
pub(crate) const fn simd_block_window(he: usize, p: usize, width: usize) -> (usize, usize) {
    let lim = he - width;
    let bs = if p < lim { p } else { lim };
    (bs, p - bs)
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
def_avx2_fn!(
    noinline fn build_header_index_avx2_32(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) -> () {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 32` with `hs < he <= buf.len()`.
        unsafe { build_header_index_tier::<Avx2Block>(buf, hs, he, idx) };
    }
);
#[inline]
pub(crate) fn build_header_index_simd(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    let mut idx = marbhttp_header_secure::HeaderIndex::empty();
    if hs >= he || he > buf.len() {
        return idx;
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx512!({
            build_header_index_avx512(buf, hs, he, &mut idx);
            return idx;
        });
    }
    if he >= 32 {
        dispatch_avx2!({
            build_header_index_avx2_32(buf, hs, he, &mut idx);
            return idx;
        });
    }
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he - hs >= 16 {
        // SAFETY: SSE2 is baseline on x86_64 and `he - hs >= 16` with `he <= buf.len()`.
        unsafe { build_header_index_sse2(buf, hs, he, &mut idx) };
        return idx;
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he - hs >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `he - hs >= 16` with `he <= buf.len()`.
        unsafe { build_header_index_neon(buf, hs, he, &mut idx) };
        return idx;
    }
    build_header_index_swar(buf, hs, he, 0, &mut idx);
    idx
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_parse_header_block_ctl_fast {
    ($(#[$attr:meta])* $name:ident, $core:ident) => {
        /// # Safety
        /// Caller must ensure the required SIMD target features are enabled and `hs < sl.len()`.
        #[cfg(target_arch = "x86_64")]
        $(#[$attr])*
        #[inline(never)]
        pub(crate) unsafe fn $name(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
            // SAFETY: Caller verified target features and buffer bounds.
            unsafe {
                let hstart = out.as_mut_ptr();
                match $core::<Header, false, CTL_HOOK_INDEX>(sl, hs, hstart, hstart, hstart.add(out.len()), 0, Some(idx)) {
                    Ok((_, written, _)) => Ok(written),
                    Err((line_start, written, _)) => parse_header_block_swar(sl, line_start, written, out, idx),
                }
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
def_parse_header_block_ctl_fast!(
    #[cfg_attr(
        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
        target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
    )]
    parse_header_block_avx512_ctl_fast,
    parse_headers_avx512_ctl_core
);
#[cfg(target_arch = "x86_64")]
def_parse_header_block_ctl_fast!(
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    parse_header_block_avx2_ctl_fast,
    parse_headers_avx2_ctl_core
);
#[inline]
pub(crate) fn parse_header_block_into(buf: &[u8], hs: usize, he: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let sl = &buf[..he];
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx512!(return parse_header_block_avx512_ctl_fast(sl, hs, out, idx));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 32 {
        dispatch_avx2!(return parse_header_block_avx2_ctl_fast(sl, hs, out, idx));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 16 {
        dispatch_sse42!(return parse_header_block_sse42(sl, hs, out, idx));
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `he >= 16`.
        return unsafe { parse_header_block_neon(sl, hs, out, idx) };
    }
    parse_header_block_swar(sl, hs, 0, out, idx)
}

#[cfg(target_arch = "x86_64")]
macro_rules! has_folded_line_loop {
    ($w:literal, $hs:expr, $he:expr, |$o:ident| $hit_mask:expr) => {{
        let (he, mut p) = ($he, $hs + 1);
        'hfl: {
            if p + $w > he {
                let $o = he - $w;
                break 'hfl ($hit_mask >> (p - $o)) != 0;
            }
            while p + $w <= he {
                let $o = p;
                if $hit_mask != 0 {
                    break 'hfl true;
                }
                p += $w;
            }
            if p < he {
                let $o = he - $w;
                ($hit_mask >> (p - $o)) != 0
            } else {
                false
            }
        }
    }};
}
/// # Safety
/// CPU must support AVX-512F/BW/VL and `hs + 1 < he <= buf.len()` with `he - hs >= 65`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub(crate) unsafe fn has_folded_line_avx512(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: Caller verified AVX-512F/BW/VL and `he - hs >= 65`, `he <= buf.len()`, so `p >= 1` and all 64-byte loads stay in bounds.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), _mm512_set1_epi8(10), _mm512_set1_epi8(b' ' as i8), _mm512_set1_epi8(b'\t' as i8));
        has_folded_line_loop!(64, hs, he, |o| {
            let cur = _mm512_loadu_si512(ptr.add(o).cast());
            let prev = _mm512_loadu_si512(ptr.add(o - 1).cast());
            _mm512_cmpeq_epi8_mask(prev, lf) & (_mm512_cmpeq_epi8_mask(cur, sp) | _mm512_cmpeq_epi8_mask(cur, tb))
        })
    }
}
def_avx2_fn!(inline fn has_folded_line_avx2(buf: &[u8], hs: usize, he: usize) -> bool {
    let ptr = buf.as_ptr();
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `hs + 1 < he <= buf.len()`.
    unsafe {
        let (lf, sp, tb) = (_mm256_set1_epi8(10), _mm256_set1_epi8(b' ' as i8), _mm256_set1_epi8(b'\t' as i8));
        avx2_scan_128!(
            ptr,
            hs + 1,
            he,
            |o| {
                let (cur, prev) = (_mm256_loadu_si256(ptr.add(o).cast()), _mm256_loadu_si256(ptr.add(o - 1).cast()));
                _mm256_and_si256(_mm256_cmpeq_epi8(prev, lf), _mm256_or_si256(_mm256_cmpeq_epi8(cur, sp), _mm256_cmpeq_epi8(cur, tb)))
            },
            |_b, _m| return true,
            |sb| if buf[sb - 1] == b'\n' && matches!(buf[sb], b' ' | b'\t') {
                return true;
            }
        );
    }
    false
});
/// # Safety
/// CPU must support SSE2 and all buffer offsets must stay in bounds.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) unsafe fn has_folded_line_sse2(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), _mm_set1_epi8(10), _mm_set1_epi8(b' ' as i8), _mm_set1_epi8(b'\t' as i8));
        has_folded_line_loop!(16, hs, he, |o| {
            let cur = _mm_loadu_si128(ptr.add(o).cast());
            let hit = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(o - 1).cast()), lf), _mm_or_si128(_mm_cmpeq_epi8(cur, sp), _mm_cmpeq_epi8(cur, tb)));
            _mm_movemask_epi8(hit) as u32
        })
    }
}
def_neon_fn!(inline pub(crate) unsafe fn has_folded_line_neon(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: NEON is enabled and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), vdupq_n_u8(10), vdupq_n_u8(b' '), vdupq_n_u8(b'\t'));
        let mut p = hs + 1;
        let mut prev_vec = vdupq_n_u8(*ptr.add(hs));
        while p + 16 <= he {
            let cur = vld1q_u8(ptr.add(p));
            let prev = vextq_u8::<15>(prev_vec, cur);
            if neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(cur, sp), vceqq_u8(cur, tb)))) != 0 {
                return true;
            }
            prev_vec = cur;
            p += 16;
        }
        if p < he {
            let at = he - 16;
            let cur = vld1q_u8(ptr.add(at));
            let prev = vld1q_u8(ptr.add(at - 1));
            let hit = neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(cur, sp), vceqq_u8(cur, tb)))) >> ((p - at) << 2);
            if hit != 0 {
                return true;
            }
        }
        false
    }
});
pub(crate) fn has_folded_line_simd(buf: &[u8], mut pos: usize, he: usize) -> bool {
    if pos > he || he > buf.len() {
        return true;
    }
    if pos == he || matches!(buf[pos], b' ' | b'\t') {
        return pos < he;
    }
    #[cfg(target_arch = "x86_64")]
    if he - pos >= 65 {
        dispatch_avx512!(return has_folded_line_avx512(buf, pos, he));
    }
    if he - pos >= 33 {
        dispatch_avx2!(return has_folded_line_avx2(buf, pos, he));
    }
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he >= 17 {
        // SAFETY: SSE2 is baseline on x86_64, `he >= 17`, and `pos < he <= buf.len()`.
        return unsafe { has_folded_line_sse2(buf, pos, he) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he >= 17 {
        // SAFETY: NEON verified by `allow_neon_fast()`, `he >= 17`, and `pos < he <= buf.len()`.
        return unsafe { has_folded_line_neon(buf, pos, he) };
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
def_neon_fn!(inline pub(crate) unsafe fn find_eol_neon(buf: &[u8], mut p: usize, he: usize) -> usize {
    // SAFETY: Caller verified NEON support and `he <= buf.len()`; loop checks `p + 16 <= he`.
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), vdupq_n_u8(13), vdupq_n_u8(10));
        while p + 16 <= he {
            let d = vld1q_u8(ptr.add(p));
            let m = neon_nibble_mask(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf)));
            if m != 0 {
                return p + ((m.trailing_zeros() >> 2) as usize);
            }
            p += 16;
        }
    }
    find_eol_swar(buf, p, he)
});
/// # Safety
/// CPU must support AVX-512F/BW/VL and `p <= he <= buf.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub(crate) unsafe fn find_eol_avx512(buf: &[u8], mut p: usize, he: usize) -> usize {
    // SAFETY: Caller verified AVX-512F/BW/VL and `he <= buf.len()`; loop checks `p + 64 <= he`.
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm512_set1_epi8(13), _mm512_set1_epi8(10));
        while p + 64 <= he {
            let d = _mm512_loadu_si512(ptr.add(p).cast());
            let m = _mm512_cmpeq_epi8_mask(d, cr) | _mm512_cmpeq_epi8_mask(d, lf);
            if m != 0 {
                return p + m.trailing_zeros() as usize;
            }
            p += 64;
        }
    }
    find_eol_swar(buf, p, he)
}
#[cold]
#[inline(never)]
pub(crate) fn extract_value_span_slow(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let vs = trim_leading_ows(buf, v0, he);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let le = 'eol: {
        #[cfg(target_arch = "x86_64")]
        if he.saturating_sub(vs) >= 64 {
            dispatch_avx512!(break 'eol find_eol_avx512(buf, vs, he));
        }
        if he.saturating_sub(vs) >= 32 {
            dispatch_avx2!(break 'eol find_eol_avx2(buf, vs, he));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut p = vs;
            if allow_sse2_fast() && p + 16 <= he {
                // SAFETY: SSE2 is baseline on x86_64 and `p + 16 <= he <= buf.len()`.
                unsafe {
                    let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                    while p + 16 <= he {
                        let d = load16_sse2(buf, p);
                        let m = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32;
                        if m != 0 {
                            break 'eol p + m.trailing_zeros() as usize;
                        }
                        p += 16;
                    }
                }
            }
            break 'eol find_eol_swar(buf, p, he);
        }
        #[cfg(not(target_arch = "x86_64"))]
        find_eol_swar(buf, vs, he)
    };
    #[cfg(target_arch = "aarch64")]
    let le = if allow_neon_fast() && vs + 16 <= he {
        // SAFETY: NEON verified by `allow_neon_fast()` and `vs + 16 <= he <= buf.len()`.
        unsafe { find_eol_neon(buf, vs, he) }
    } else {
        find_eol_swar(buf, vs, he)
    };
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let le = find_eol_swar(buf, vs, he);
    (finish_value_span(buf, vs, le), le)
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn finish_extract_value_mask(ptr: *const u8, v0: usize, he: usize, mask: u32) -> Option<(Span, usize)> {
    // SAFETY: Caller guarantees `v0 < he <= buf.len()` and `mask` marks CR/LF bytes starting at `v0`.
    unsafe {
        let vs_off = usize::from(*ptr.add(v0) == b' ');
        if mask != 0 {
            let rel_le = mask.trailing_zeros() as usize;
            let vs = v0 + vs_off;
            let le = v0 + rel_le;
            if rel_le > vs_off && le <= he && *ptr.add(vs) > b' ' && *ptr.add(le - 1) > b' ' {
                return Some((Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le));
            }
        }
        None
    }
}
/// # Safety
/// CPU must support AVX2 and `ptr` must be valid for 32 bytes at `ptr.add(at)`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"))]
#[inline]
unsafe fn extract_value_mask_avx2(ptr: *const u8, at: usize, sh: usize) -> u32 {
    // SAFETY: Caller verified AVX2 and `at + 32 <= tot`.
    unsafe {
        let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
        let d = _mm256_loadu_si256(ptr.add(at).cast());
        (_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))) as u32) >> sh
    }
}
/// # Safety
/// CPU must support AVX-512F/BW/VL and `v0 < he <= buf.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
unsafe fn extract_value_span_avx512(ptr: *const u8, v0: usize, he: usize) -> Option<(Span, usize)> {
    // SAFETY: Caller verified AVX-512F/BW/VL and `v0 < he <= tot`.
    unsafe {
        let rem = (he - v0).min(64);
        let k = avx512_ctl_tail_mask(rem);
        let d = _mm512_maskz_loadu_epi8(k, ptr.add(v0).cast());
        let mask = _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(13)) | _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(10));
        if mask != 0 {
            let vs_off = usize::from(*ptr.add(v0) == b' ');
            let rel_le = mask.trailing_zeros() as usize;
            let (vs, le) = (v0 + vs_off, v0 + rel_le);
            if rel_le > vs_off && le <= he && *ptr.add(vs) > b' ' && *ptr.add(le - 1) > b' ' {
                return Some((Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le));
            }
        }
        None
    }
}
#[inline]
pub(crate) fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() {
        let tot = buf.len();
        if he <= tot && v0 < he {
            let ptr = buf.as_ptr();
            dispatch_avx512!({
                if let Some(found) = extract_value_span_avx512(ptr, v0, he) {
                    return found;
                }
            });
            if tot >= 16 {
                if v0 + 16 <= tot {
                    // SAFETY: SSE2 is baseline on x86_64 and `v0 + 16 <= tot`.
                    let mask = unsafe {
                        let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                        let d0 = _mm_loadu_si128(ptr.add(v0).cast());
                        _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32
                    };
                    if mask != 0 {
                        // SAFETY: `v0 < he <= tot` and `mask` was computed from bytes starting at `v0`.
                        if let Some(found) = unsafe { finish_extract_value_mask(ptr, v0, he, mask) } {
                            return found;
                        }
                    }
                }
                if tot >= 32 {
                    let (at, sh) = if v0 + 32 <= tot { (v0, 0) } else { (tot - 32, v0 - (tot - 32)) };
                    let mask = try_x86_64_avx2!(extract_value_mask_avx2(ptr, at, sh), {
                        // SAFETY: SSE2 is baseline on x86_64, `tot >= 32`, and `v0 < he <= tot`.
                        unsafe {
                            let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                            let d0 = _mm_loadu_si128(ptr.add(at).cast());
                            let d1 = _mm_loadu_si128(ptr.add(at + 16).cast());
                            let m0 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32;
                            let m1 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d1, cr), _mm_cmpeq_epi8(d1, lf))) as u32;
                            (m0 | (m1 << 16)) >> sh
                        }
                    });
                    // SAFETY: `v0 < he <= tot` and `mask` was computed from bytes starting at `v0`.
                    if let Some(found) = unsafe { finish_extract_value_mask(ptr, v0, he, mask) } {
                        return found;
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        let tot = buf.len();
        if tot >= 16 && he <= tot && v0 < he {
            let vs = v0 + usize::from(buf[v0] == b' ');
            if vs < he && buf[vs] > b' ' {
                // SAFETY: NEON verified by `allow_neon_fast()` and `tot >= 16`, `vs < he <= tot`.
                let found_le = unsafe {
                    let (ptr, cr, lf) = (buf.as_ptr(), vdupq_n_u8(13), vdupq_n_u8(10));
                    let at = vs.min(tot - 16);
                    let d = vld1q_u8(ptr.add(at));
                    let m = neon_nibble_mask(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf))) >> ((vs - at) << 2);
                    if m != 0 {
                        (vs + ((m.trailing_zeros() >> 2) as usize)).min(he)
                    } else {
                        0
                    }
                };
                if found_le > vs && buf[found_le - 1] > b' ' {
                    return (Span { off: vs as u32, len: (found_le - vs) as u32 }, found_le);
                }
            }
        }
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
        let vs = trim_leading_ows(buf, v0, he);
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `vs <= he <= buf.len()`.
        let le = unsafe { find_eol_avx2(buf, vs, he) };
        Some((finish_value_span(buf, vs, le), le))
    }
);
def_avx2_fn!(
    fn get_header_avx2_span(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<Span> {
        let buf = buf.get(..he)?;
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
        let v0 = unsafe { find_header_v0_avx2(buf, hs, he, name, pre) }?;
        Some(extract_value_span(buf, v0, he).0)
    }
);
def_avx2_fn!(noinline fn next_header_matches_batch_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
    let Some(buf) = buf.get(..he) else { return (0, he); };
    let (nlen, cap, mut cnt) = (name.len(), out.len(), 0usize);
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
    unsafe {
        avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, bp| {
            while m != 0 {
                let pos = base + m.trailing_zeros() as usize;
                m &= m - 1;
                if pos + nlen < he && buf[pos + nlen] == b':' && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
                    let (sp, le) = extract_value_span(buf, pos + nlen + 1, he);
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
                    let rel = nxt.saturating_sub(base);
                    if rel < 64 {
                        m &= !((1u64 << rel) - 1);
                    } else {
                        break;
                    }
                }
            }
        });
    }
    (cnt, he)
});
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
    get_header_slow(buf, pos, end, name)
}
#[inline(never)]
pub(crate) fn get_header_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    if name.is_empty() {
        return get_header_slow(buf, hs, he, name).map(|(sp, _)| sp);
    }
    let pre = name_pre(name);
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he - hs >= 32 && he - hs < 64 {
        dispatch_avx2!(return get_header_avx2_span(buf, hs, he, name, pre).filter(|_| !has_header_name_delim(name)));
    }
    dispatch_get_header_tier(buf, hs, he, name, pre).map(|(sp, _)| sp).filter(|_| !has_header_name_delim(name))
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
                            let (sp, le) = extract_value_span(buf, pos + nlen + 1, he);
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
            let (abp, vm) = if bp + B::LANES <= tot {
                (bp, (1u64 << (he - bp)) - 1)
            } else {
                let (abp, sb, eb) = (tot - B::LANES, bp - (tot - B::LANES) + usize::from(bp == hs), he - (tot - B::LANES));
                if sb >= eb {
                    return (cnt, he);
                }
                (abp, (if eb >= B::LANES { full_mask } else { (1u64 << eb) - 1 }) & !((1u64 << sb) - 1))
            };
            bp = he;
            scan_blk!(abp, vm);
            let _ = bp;
        }
        (cnt, he)
    }
}
cfg_tier!(avx512
    /// # Safety
    /// CPU must support AVX-512F/BW/VL and `buf.len() >= 64`.
    #[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
    #[inline(never)]
    pub(crate) unsafe fn next_header_matches_batch_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
        // SAFETY: AVX-512F/BW/VL enabled by attribute; caller verified `buf.len() >= 64`.
        unsafe { next_header_matches_batch_tier::<Avx512Block>(buf, hs, he, name, pre, out) }
    }
);
def_neon_fn!(never pub(crate) unsafe fn next_header_matches_batch_neon(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
    // SAFETY: NEON enabled by attribute; caller verified `buf.len() >= 16`.
    unsafe { next_header_matches_batch_tier::<NeonBlock>(buf, hs, he, name, pre, out) }
});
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
        #[cfg(target_arch = "x86_64")]
        if buf.len() >= 64 {
            dispatch_avx512!({
                let (added, next_pos) = next_header_matches_batch_avx512(buf, pos, end, name, pre, &mut out[cnt..]);
                return (cnt + added, next_pos);
            });
        }
        if buf.len() >= 32 {
            dispatch_avx2!({
                let (added, next_pos) = next_header_matches_batch_avx2(buf, pos, end, name, pre, &mut out[cnt..]);
                return (cnt + added, next_pos);
            });
        }
        #[cfg(target_arch = "aarch64")]
        if buf.len() >= 16 && allow_neon_fast() {
            // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() >= 16`.
            let (added, next_pos) = unsafe { next_header_matches_batch_neon(buf, pos, end, name, pre, &mut out[cnt..]) };
            return (cnt + added, next_pos);
        }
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
#[cold]
#[inline(never)]
pub(crate) fn get_header_slow(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if name.is_empty() {
        return get_header_swar(buf, hs, he, name);
    }
    let pre = name_pre(name);
    dispatch_simd!(
        buf.len(),
        avx512: return get_header_avx512(buf, hs, he, name, pre),
        avx2: return get_header_avx2_pre(buf, hs, he, name, pre),
        sse42: return get_header_sse42(buf, hs, he, name, pre),
        neon: return get_header_neon(buf, hs, he, name, pre)
    );
    get_header_swar(buf, hs, he, name)
}
