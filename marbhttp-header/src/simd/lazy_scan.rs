//! Lazy head scanning, header indexing, folded-line detection, and value extraction.

use super::*;

def_avx2_fn!(noinline_x64 fn checked_lookup_avx2(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `sl.len() >= 32`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 32 <= he`.
    unsafe {
        let ((v1, v33), (lo_t, hi_t, m0f, z)) = ((_mm256_set1_epi8(1), _mm256_set1_epi8(33)), nibble_lut_init!(256 TCHAR_A));
        checked_lookup_x86::<__m256i, 32>(
            sl, hs, name, z, |p| _mm256_loadu_si256(p.cast()),
            |d| _mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, d)) as u32 as u64,
            |d| _mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, _mm256_add_epi8(d, v1))) as u32 as u64,
        )
    }
});
def_avx512_uri_fn!(base #[inline(never)] ; pub(crate) unsafe fn checked_lookup_avx512(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    // SAFETY: Caller verified AVX-512F/BW/VL and `sl.len() >= 64`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 64 <= he`.
    unsafe {
        let ((v1, v33), (lo_t, hi_t, m0f, z)) = ((_mm512_set1_epi8(1), _mm512_set1_epi8(33)), nibble_lut_init!(512 TCHAR_A));
        checked_lookup_x86::<__m512i, 64>(
            sl, hs, name, z, |p| _mm512_loadu_si512(p.cast()),
            |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d), |d| _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(d, v1)),
        )
    }
});
#[inline]
pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let sl = &buf[..he];
    dispatch_simd!(
        he,
        avx512: return checked_lookup_avx512(sl, hs, name),
        avx2: return checked_lookup_avx2(sl, hs, name),
        sse42: return checked_lookup_sse42(sl, hs, name),
        neon: if he.saturating_sub(hs) >= 16 { return checked_lookup_neon(sl, hs, name); }
    );
    checked_lookup_swar(sl, hs, name)
}

// --- Consolidated lazy SIMD/SWAR kernels behind zero-cost SimdBlock trait ---
pub(crate) trait SimdBlock: Copy {
    const LANES: usize;
    const FULL_MASK: u64 = if Self::LANES == 64 { u64::MAX } else { (1u64 << Self::LANES) - 1 };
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
    ($name:ident, $lanes:expr, $vec:ty, $(#[$tf:meta])*, |$p:ident| $load:expr, |$b:ident| $splat:expr, |$ve:ident, $te:ident| $eq:expr, |$vf:ident, $ff:ident, $tfv:ident| $folded:expr) => {
        #[derive(Clone, Copy)]
        pub struct $name;
        impl SimdBlock for $name {
            const LANES: usize = $lanes;
            type Vec = $vec;
            $(#[$tf])* #[inline] unsafe fn load($p: *const u8) -> $vec {
                // SAFETY: caller upholds `SimdBlock` pointer/ISA invariants.
                unsafe { $load }
            }
            $(#[$tf])* #[inline] unsafe fn splat($b: u8) -> $vec { $splat }
            $(#[$tf])* #[inline] unsafe fn eq_mask($ve: $vec, $te: $vec) -> u64 { $eq }
            $(#[$tf])* #[inline] unsafe fn folded_eq_mask($vf: $vec, $ff: $vec, $tfv: $vec) -> u64 { $folded }
        }
    };
}
impl_simd_block!(
    SwarBlock, 8, u64, ,
    |p| u64::from_le(core::ptr::read_unaligned(p.cast())), |b| b as u64,
    |v, t| pack_swar_bits(word_has_mask(v, t as u8)), |v, f, t| pack_swar_bits(word_has_mask(v | (f * 0x0101_0101_0101_0101), t as u8))
);
cfg_tier!(sse42 impl_simd_block!(
    Sse2Block, 16, __m128i, #[target_feature(enable = "sse2")],
    |p| _mm_loadu_si128(p.cast()), |b| _mm_set1_epi8(b as i8),
    |v, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(v, t)) as u32 & 0xFFFF) as u64,
    |v, f, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(v, f), t)) as u32 & 0xFFFF) as u64
););
cfg_tier!(avx2 impl_simd_block!(
    Avx2Block, 32, __m256i, #[target_feature(enable = "avx2")],
    |p| _mm256_loadu_si256(p.cast()), |b| _mm256_set1_epi8(b as i8),
    |v, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, t)) as u32) as u64,
    |v, f, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(v, f), t)) as u32) as u64
););
cfg_tier!(avx512 impl_simd_block!(
    Avx512Block, 64, __m512i, #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")],
    |p| _mm512_loadu_si512(p.cast()), |b| _mm512_set1_epi8(b as i8),
    |v, t| _mm512_cmpeq_epu8_mask(v, t), |v, f, t| _mm512_cmpeq_epu8_mask(_mm512_or_si512(v, f), t)
););
cfg_tier!(neon impl_simd_block!(
    NeonBlock, 16, uint8x16_t, #[target_feature(enable = "neon")],
    |p| vld1q_u8(p), |b| vdupq_n_u8(b),
    |v, t| { /* SAFETY: NEON enabled. */ unsafe { neon_mask_nonzero(vceqq_u8(v, t)) } },
    |v, f, t| { /* SAFETY: NEON enabled. */ unsafe { neon_mask_nonzero(vceqq_u8(vorrq_u8(v, f), t)) } }
););
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
pub(crate) unsafe fn blank_search_tier<B: SimdBlock>(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
    if tot < B::LANES || hs == 0 || hs >= tot {
        return blank_search_scalar_tail(&buf[..tot], hs);
    }
    // SAFETY: caller verified `tot >= B::LANES`, `hs >= 1`, and CPU feature support for `B`.
    unsafe {
        let (cr, lf, ptr, mut bp, mut prev_lf) = (B::splat(13), B::splat(10), buf.as_ptr(), hs - 1, 0u64);
        let scan_block = |at: usize, plf: u64, nlf: u64, keep: u64| {
            let d = B::load(ptr.add(at));
            let (crm, lfm) = (B::eq_mask(d, cr), B::eq_mask(d, lf));
            let blank = (((lfm << 1) | plf) & (lfm | (crm & ((lfm >> 1) | nlf)))) & keep;
            ((blank != 0).then(|| at + blank.trailing_zeros() as usize), (lfm >> (B::LANES - 1)) & 1)
        };
        while bp + B::LANES <= tot {
            let next_lf = if bp + B::LANES < tot { u64::from(*ptr.add(bp + B::LANES) == b'\n') << (B::LANES - 1) } else { 0 };
            let (hit, plf) = scan_block(bp, prev_lf, next_lf, B::FULL_MASK);
            if hit.is_some() {
                return hit;
            }
            (prev_lf, bp) = (plf, bp + B::LANES);
        }
        if bp < tot {
            let abp = tot - B::LANES;
            return scan_block(abp, 0, 0, B::FULL_MASK & !((1u64 << (bp.max(hs) - abp)) - 1)).0;
        }
        None
    }
}
#[inline]
fn tier_tail_window<B: SimdBlock>(bp: usize, hs: usize, he: usize, tot: usize) -> Option<(usize, u64)> {
    if bp + B::LANES <= tot {
        return Some((bp, (1u64 << (he - bp)) - 1));
    }
    let (abp, sb, eb) = (tot - B::LANES, bp - (tot - B::LANES) + usize::from(bp == hs), he - (tot - B::LANES));
    (sb < eb).then(|| (abp, (if eb >= B::LANES { B::FULL_MASK } else { (1u64 << eb) - 1 }) & !((1u64 << sb) - 1)))
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
unsafe fn header_cand_mask<B: SimdBlock>(buf: &[u8], ptr: *const u8, at: usize, hs: usize, (lf, fv, tv): (B::Vec, B::Vec, B::Vec), vm: u64) -> u64 {
    // SAFETY: caller guarantees `at + B::LANES <= buf.len()` and CPU feature support for `B`.
    unsafe {
        let d = B::load(ptr.add(at));
        let fm = B::folded_eq_mask(d, fv, tv) & vm;
        if fm == 0 {
            return 0;
        }
        let pe = if at > hs { u64::from(buf[at - 1] == b'\n') } else { 0 };
        (((B::eq_mask(d, lf) << 1) | pe) & B::FULL_MASK) & fm
    }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
pub(crate) unsafe fn get_header_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    // SAFETY: caller verified `buf.len() >= B::LANES`, `he <= buf.len()`, and CPU feature support for `B`.
    unsafe {
        let (tot, ptr, vecs, mut bp) = (buf.len(), buf.as_ptr(), (B::splat(10), B::splat(fm0), B::splat(t0)), hs);
        let probe = |at, vm| {
            let cand = header_cand_mask::<B>(buf, ptr, at, hs, vecs, vm);
            (cand != 0).then(|| check_candidates(buf, at, cand, he, name, lf0, lt0)).flatten()
        };
        let v0 = 'hit: {
            while bp + B::LANES <= he {
                if let Some(v) = probe(bp, B::FULL_MASK) {
                    break 'hit v;
                }
                bp += B::LANES;
            }
            if bp < he
                && let Some((abp, vm)) = tier_tail_window::<B>(bp, hs, he, tot)
                && let Some(v) = probe(abp, vm)
            {
                break 'hit v;
            }
            return None;
        };
        Some(extract_value_span_tier::<B>(buf, v0, he))
    }
}
macro_rules! def_tier_wrappers {
    (@fn $tier:ident, $(#[$attr:meta])*, $name:ident ($($arg:ident : $ty:ty),*) -> $ret:ty => $target:ident::<$blk:ty>) => {
        cfg_tier!($tier
            /// # Safety
            /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
            $(#[$attr])* pub(crate) unsafe fn $name($($arg: $ty),*) -> $ret {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { $target::<$blk>($($arg),*) }
            }
        );
    };
    (@core $t:ident, #[$a:meta] $b:ty, $bhi:ident, $hf:ident $(, $feol:ident, $nhmb:ident)?) => {
        def_tier_wrappers!(@fn $t, #[$a] #[inline(never)], $bhi(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) -> () => build_header_index_tier::<$b>);
        def_tier_wrappers!(@fn $t, #[$a] #[inline], $hf(buf: &[u8], hs: usize, he: usize) -> bool => has_folded_line_tier::<$b>);
        $(
            def_tier_wrappers!(@fn $t, #[$a] #[inline], $feol(buf: &[u8], p: usize, he: usize) -> usize => find_eol_tier::<$b>);
            def_tier_wrappers!(@fn $t, #[$a] #[inline(never)], $nhmb(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) => next_header_matches_batch_tier::<$b>);
        )?
    };
    ($t:ident, #[$a:meta] $b:ty, $bs:ident, $gh:ident, $($rest:ident),+) => {
        def_tier_wrappers!(@fn $t, #[$a] #[inline], $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> => blank_search_tier::<$b>);
        def_tier_wrappers!(@fn $t, #[$a] #[inline], $gh(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> => get_header_tier::<$b>);
        def_tier_wrappers!(@core $t, #[$a] $b, $($rest),+);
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
    @core avx2, #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    Avx2Block, build_header_index_avx2_32, has_folded_line_avx2, find_eol_avx2, next_header_matches_batch_avx2
);
def_tier_wrappers!(
    sse42,
    #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
    Sse2Block,
    blank_search_sse2,
    get_header_sse42,
    build_header_index_sse2,
    has_folded_line_sse2,
    find_eol_sse2,
    next_header_matches_batch_sse42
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
def_avx2_fn!(inline fn blank_search_avx2_from(buf: &[u8], hs: usize, tot: usize) -> Option<(usize, usize)> {
    let (ptr, mut found, mut bp) = (buf.as_ptr(), None, hs);
    let (lf, v14, v23) = avx2_op!((_mm256_set1_epi8(10), _mm256_set1_epi8(14), _mm256_set1_epi8(23)));
    let pair_score = |o: usize| {
        // SAFETY: caller guarantees `1 <= o` and `o + 32 <= tot <= buf.len()`.
        unsafe {
            let a = _mm256_loadu_si256(ptr.add(o - 1).cast());
            _mm256_adds_epu8(a, _mm256_avg_epu8(a, _mm256_loadu_si256(ptr.add(o).cast())))
        }
    };
    let min2 = |a, b| avx2_op!(_mm256_min_epu8(a, b));
    let min4 = |o: usize| min2(min2(pair_score(o), pair_score(o + 32)), min2(pair_score(o + 64), pair_score(o + 96)));
    let no_hit = |v| {
        avx2_op!({
            let h = _mm256_subs_epu8(v23, v);
            _mm256_testz_si256(h, h) != 0
        })
    };
    if bp + 2560 <= tot && no_hit(pair_score(bp)) {
        bp += avx2_align32_advance(ptr.addr(), bp);
    }
    while bp + 256 <= tot && no_hit(min2(min4(bp), min4(bp + 128))) {
        bp += 256;
    }
    if bp + 128 < tot && no_hit(min4(bp)) {
        bp += 128;
    }
    if bp + 64 < tot && no_hit(min2(pair_score(bp), pair_score(bp + 32))) {
        bp += 64;
    }
    'bs: {
        macro_rules! scan_m {
            ($base:expr, $mask:expr) => {
                // SAFETY: `ptr` is valid for `tot` bytes and `avx2_scan_blank_mask!` checks bounds.
                unsafe {
                    avx2_scan_blank_mask!(ptr, tot, $base, $mask, |e, c| {
                        found = Some((e, c));
                        break 'bs;
                    })
                }
            };
        }
        while bp + 64 <= tot {
            // SAFETY: `bp >= 1` and `bp + 64 <= tot <= buf.len()`.
            let mask = unsafe {
                let (h0, h1) = (avx2_blank_hit32!(ptr, lf, v14, bp), avx2_blank_hit32!(ptr, lf, v14, bp + 32));
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) == 0 {
                    (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32)
                } else {
                    0
                }
            };
            if mask != 0 {
                scan_m!(bp, mask);
            }
            bp += 64;
        }
        if bp < tot {
            if tot >= 33 {
                macro_rules! scan32 {
                    ($at:expr, $keep:expr) => {{
                        // SAFETY: `$at >= 1` and `$at + 32 <= tot <= buf.len()`.
                        let mask = unsafe {
                            let h = avx2_blank_hit32!(ptr, lf, v14, $at);
                            if _mm256_testz_si256(h, h) == 0 { ((_mm256_movemask_epi8(h) as u32) & $keep) as u64 } else { 0 }
                        };
                        if mask != 0 {
                            scan_m!($at, mask);
                        }
                    }};
                }
                if bp + 32 < tot {
                    scan32!(bp, u32::MAX);
                    bp += 32;
                }
                let (at0, skip) = (tot - 32, bp.saturating_sub(tot - 32));
                scan32!(at0, !((1u32 << (skip & 31)) - 1));
            } else {
                while bp < tot {
                    if buf[bp - 1] == b'\n' {
                        // SAFETY: `bp < tot <= buf.len()`.
                        unsafe {
                            avx2_blank_check!(ptr, tot, bp, |e, c| {
                                found = Some((e, c));
                                break 'bs;
                            });
                        }
                    }
                    bp += 1;
                }
            }
        }
    }
    found
});
def_avx2_fn!(
    fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        if tot < 32 || hs == 0 || hs >= tot || tot > buf.len() {
            return None;
        }
        // SAFETY: caller verified AVX2+BMI1+BMI2 and we verified `tot >= 32`, `1 <= hs < tot <= buf.len()`.
        unsafe { blank_search_avx2_from(buf, hs, tot) }.map(|(at, _)| at)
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
#[inline]
pub(crate) fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
    let tot = head.len();
    dispatch_simd!(
        tot,
        avx512: return blank_search_avx512(head, hs, tot),
        avx2: return blank_search_avx2(head, hs, tot),
        sse42: return blank_search_sse2(head, hs, tot),
        neon: return blank_search_neon(head, hs, tot),
        sse2: return blank_search_sse2(head, hs, tot)
    );
    blank_search_swar(head, hs)
}
#[cfg(target_arch = "x86_64")]
def_avx2_fn!(@emit_item #[cold] #[inline(never)] ; pub(crate) unsafe fn parse_lazy_req_line_slow(head: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe { parse_request_line_avx2_body!('rline, false, head) }.map(|(m, p, v, h, _, _)| (m, p, v, h))
});
cfg_not_static_avx512! {
    def_avx2_fn!(inline fn parse_lazy_head_avx2_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
        let (tot, ptr) = (head.len(), head.as_ptr());
        #[cfg(target_arch = "x86_64")]
        // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
        let (ms, ps, ver, hs) = unsafe { parse_lazy_req_line_x86(head, ptr, tot)? };
        #[cfg(target_arch = "x86")]
        let (ms, ps, ver, hs) = {
            // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
            let (m, p, v, h) = unsafe { parse_lazy_req_line_slow(head)? };
            if h >= tot {
                return Err(Error::Incomplete);
            }
            (m, p, v, h)
        };
        macro_rules! scan_blank_mask {
            ($base:expr, $mask:expr) => {
                // SAFETY: `ptr` is valid for `tot` bytes and `avx2_scan_blank_mask!` checks bounds.
                unsafe {
                    avx2_scan_blank_mask!(ptr, tot, $base, $mask, |e, c| {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c));
                    })
                }
            };
        }
        let (lf, v14) = avx2_op!((_mm256_set1_epi8(10), _mm256_set1_epi8(14)));
        if tot - hs <= 64 {
            // SAFETY: `tot >= 36` and `1 <= hs < tot`, so both `tot - 32` and `hs` loads are in bounds.
            let m: u64 = unsafe {
                if tot - hs <= 32 {
                    ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32) >> (hs - (tot - 32))) as u64
                } else {
                    (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, hs)) as u32 as u64) | ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32 as u64) << (tot - 32 - hs))
                }
            };
            scan_blank_mask!(hs, m);
            return Err(Error::Incomplete);
        }
        // SAFETY: `tot - hs > 64` and `hs >= 1`, so `hs` and `hs + 32` 32-byte loads are in bounds.
        let m01 = unsafe {
            let (h0, h1) = (avx2_blank_hit32!(ptr, lf, v14, hs), avx2_blank_hit32!(ptr, lf, v14, hs + 32));
            let any01 = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any01, any01) == 0 {
                (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32)
            } else {
                0
            }
        };
        if m01 != 0 {
            scan_blank_mask!(hs, m01);
        }
        if tot - hs <= 96 {
            // SAFETY: `tot >= 36`, so `tot - 32 >= 4` is in bounds for `avx2_blank_hit32!`.
            let mt = unsafe { _mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32 as u64 };
            scan_blank_mask!(tot - 32, mt);
            return Err(Error::Incomplete);
        }
        // SAFETY: AVX2+BMI1+BMI2 verified by caller and `1 <= hs + 64 < tot <= head.len()`.
        let Some((e, c)) = (unsafe { blank_search_avx2_from(head, hs + 64, tot) }) else {
            return Err(Error::Incomplete);
        };
        Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c))
    });
}
#[inline]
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
        parse_batch_idx(buf, out.len(), offsets, |sl, idx| match crate::lazy::parse_head(sl) {
            Ok((h, n)) => {
                out[idx] = h;
                Ok(Some(n))
            }
            Err(Error::Incomplete) => Ok(None),
            Err(e) => Err(e),
        })
    )
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn build_header_index_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    let ptr = buf.as_ptr();
    // SAFETY: caller verified CPU feature support for `B`.
    let (vcol, vcr, vlf) = unsafe { (B::splat(b':'), B::splat(b'\r'), B::splat(b'\n')) };
    let (mut pos, mut slot, mut bs, mut cm, mut em, mut need_load) = (hs, 0usize, 0usize, 0u64, 0u64, true);
    while pos < he {
        let (mut sp, mut want_colon) = (pos, true);
        let le = loop {
            if sp >= he {
                return;
            }
            if need_load || sp >= bs + B::LANES {
                bs = simd_block_window(he, sp, B::LANES).0;
                // SAFETY: caller verified `he >= B::LANES` and `he <= buf.len()`, so `bs + B::LANES <= buf.len()`.
                let d = unsafe { B::load(ptr.add(bs)) };
                // SAFETY: CPU feature support for `B` verified by caller.
                (cm, em, need_load) = unsafe { (B::eq_mask(d, vcol), B::eq_mask(d, vcr) | B::eq_mask(d, vlf), false) };
            }
            let (cm_s, em_s) = (if want_colon { cm >> (sp - bs) } else { 0 }, em >> (sp - bs));
            if (cm_s | em_s) != 0 {
                let (ctz, etz) = (cm_s.trailing_zeros() as usize, em_s.trailing_zeros() as usize);
                if cm_s != 0 && (em_s == 0 || ctz < etz) {
                    record_known_header_slot(idx, &buf[pos..sp + ctz], slot);
                    slot += 1;
                    if em_s == 0 {
                        (sp, want_colon) = (bs + B::LANES, false);
                        continue;
                    }
                }
                break sp + etz;
            }
            sp = bs + B::LANES;
        };
        pos = advance_eol_idx(buf, le, he);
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
        sse42: if allow_sse2_fast() && he - hs >= 16 { build_header_index_sse2(buf, hs, he, &mut idx); return idx; },
        neon: if he - hs >= 16 { build_header_index_neon(buf, hs, he, &mut idx); return idx; },
        sse2: if he - hs >= 16 { build_header_index_sse2(buf, hs, he, &mut idx); return idx; }
    );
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
#[inline]
pub(crate) unsafe fn has_folded_line_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize) -> bool {
    if he < B::LANES + 1 {
        return false;
    }
    let mut p = hs + 1;
    // SAFETY: Caller verified CPU features for `B` and `he >= B::LANES + 1`, so `o >= 1` and `o + B::LANES <= he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), B::splat(10), B::splat(b' '), B::splat(b'\t'));
        let hit = |o: usize| {
            let cur = B::load(ptr.add(o));
            B::eq_mask(B::load(ptr.add(o - 1)), lf) & (B::eq_mask(cur, sp) | B::eq_mask(cur, tb))
        };
        while p + B::LANES <= he {
            if hit(p) != 0 {
                return true;
            }
            p += B::LANES;
        }
        p < he && (hit(he - B::LANES) >> (p - (he - B::LANES))) != 0
    }
}
pub(crate) fn has_folded_line_simd(buf: &[u8], pos: usize, he: usize) -> bool {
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
        neon: if he >= 17 { return has_folded_line_neon(buf, pos, he); },
        sse2: if he >= 17 { return has_folded_line_sse2(buf, pos, he); }
    );
    if he >= 9 {
        // SAFETY: `SwarBlock` requires no SIMD features and `pos < he <= buf.len()` with `he >= 9`.
        return unsafe { has_folded_line_tier::<SwarBlock>(buf, pos, he) };
    }
    (pos..he).any(|p| buf[p] == b'\n' && p + 1 < he && matches!(buf[p + 1], b' ' | b'\t'))
}
/// Generic `SimdBlock`-parameterized CR/LF EOL scanner.
///
/// # Safety
/// Caller must verify CPU features required by `B` and `p <= he <= buf.len()`.
#[inline]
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
            sse42: break 'eol find_eol_sse2(buf, vs, he),
            neon: break 'eol find_eol_neon(buf, vs, he),
            sse2: break 'eol find_eol_sse2(buf, vs, he)
        );
        find_eol_swar(buf, vs, he)
    };
    (finish_value_span(buf, vs, le), le)
}
#[inline]
pub(crate) fn finish_extract_value_mask(buf: &[u8], v0: usize, he: usize, mask: u64) -> Option<(Span, usize)> {
    if mask == 0 || v0 >= he || he > buf.len() {
        return None;
    }
    let (vs_off, rel_le) = (usize::from(buf[v0] == b' '), mask.trailing_zeros() as usize);
    let (vs, le) = (v0 + vs_off, v0 + rel_le);
    (rel_le > vs_off && le <= he && buf[vs] > b' ' && buf[le - 1] > b' ').then_some((Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le))
}
/// # Safety
/// Caller must verify CPU features required by `B` and `he <= buf.len()`.
#[inline]
unsafe fn extract_value_span_tier<B: SimdBlock>(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let tot = buf.len();
    if tot >= B::LANES && he <= tot && v0 < he {
        let ptr = buf.as_ptr();
        // SAFETY: Caller verified CPU features for `B` and `tot >= B::LANES`, `v0 < he <= tot`.
        unsafe {
            let (cr, lf) = (B::splat(13), B::splat(10));
            let eol_m = |at: usize| {
                let d = B::load(ptr.add(at));
                B::eq_mask(d, cr) | B::eq_mask(d, lf)
            };
            let (at, sh) = if v0 + B::LANES <= tot { (v0, 0) } else { (tot - B::LANES, v0 - (tot - B::LANES)) };
            let m0 = eol_m(at) >> sh;
            if let Some(found) = finish_extract_value_mask(buf, v0, he, m0) {
                return found;
            }
            if B::LANES == 16
                && m0 == 0
                && v0 + 32 <= tot
                && let Some(found) = finish_extract_value_mask(buf, v0, he, eol_m(v0 + 16) << 16)
            {
                return found;
            }
        }
    }
    extract_value_span_slow(buf, v0, he)
}
#[inline]
pub(crate) fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() {
        // SAFETY: SSE2 is baseline on x86_64.
        return unsafe { extract_value_span_tier::<Sse2Block>(buf, v0, he) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { extract_value_span_tier::<NeonBlock>(buf, v0, he) };
    }
    extract_value_span_slow(buf, v0, he)
}
def_avx2_fn!(
    inline fn get_header_avx2_pre(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
        let (buf, nlen) = (buf.get(..he)?, name.len());
        let (ptr, scan_end, mut bp) = (buf.as_ptr(), he.saturating_sub(nlen), hs + 1);
        let (lf, fv, tv, lfv, ltv) = avx2_op!((_mm256_set1_epi8(10), _mm256_set1_epi8(fm0 as i8), _mm256_set1_epi8(t0 as i8), _mm256_set1_epi8(lf0 as i8), _mm256_set1_epi8(lt0 as i8)));
        macro_rules! load_hit32 {
            ($o:expr) => {{
                // SAFETY: caller guarantees `$o + nlen - 1 + 32 <= he == buf.len()`.
                unsafe {
                    let (d, dl) = (_mm256_loadu_si256(ptr.add($o).cast()), _mm256_loadu_si256(ptr.add($o + nlen - 1).cast()));
                    (d, _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_or_si256(d, fv), tv), _mm256_cmpeq_epi8(_mm256_or_si256(dl, lfv), ltv)))
                }
            }};
        }
        let check = |base, m| (m != 0).then(|| check_candidates(buf, base, m, he, name, lf0, lt0)).flatten();
        let v0 = 'find: {
            while bp + 64 <= scan_end {
                let ((d0, h0), (d1, h1), base_at) = (load_hit32!(bp), load_hit32!(bp + 32), bp);
                bp += 64;
                let mask = avx2_op!({
                    let any = _mm256_or_si256(h0, h1);
                    if _mm256_testz_si256(any, any) != 0 {
                        0
                    } else {
                        let lf64 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf)) as u32 as u64) << 32);
                        let hm = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                        ((lf64 << 1) | u64::from(buf[base_at - 1] == b'\n')) & hm
                    }
                });
                if let Some(v) = check(base_at, mask) {
                    break 'find Some(v);
                }
            }
            macro_rules! emit_cand32 {
                ($at:expr, $keep:expr) => {{
                    let (base_at, (d, h)) = ($at, load_hit32!($at));
                    let mask = avx2_op!({
                        if _mm256_testz_si256(h, h) == 0 {
                            let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                            let plf = u32::from(base_at > 0 && buf[base_at - 1] == b'\n');
                            ((((lfm << 1) | plf) & (_mm256_movemask_epi8(h) as u32)) & $keep) as u64
                        } else {
                            0
                        }
                    });
                    if let Some(v) = check(base_at, mask) {
                        break 'find Some(v);
                    }
                }};
            }
            if bp + 32 <= scan_end {
                let at = bp;
                bp += 32;
                emit_cand32!(at, u32::MAX);
            }
            if bp < scan_end {
                if scan_end >= 32 {
                    let (at, skip) = (scan_end - 32, bp - (scan_end - 32));
                    emit_cand32!(at, !((1u32 << skip) - 1));
                } else {
                    let (mut m_tail, base_at) = (0u64, bp);
                    while bp < scan_end {
                        if buf[bp - 1] == b'\n' && (buf[bp] | fm0) == t0 && (buf[bp + nlen - 1] | lf0) == lt0 {
                            m_tail |= 1u64 << (bp - base_at);
                        }
                        bp += 1;
                    }
                    break 'find check(base_at, m_tail);
                }
            }
            None
        }?;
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
    let line = buf.get(hs..he)?;
    if line.get(nlen) != Some(&b':') {
        return None;
    }
    let matched =
        if nlen == 4 && name.iter().all(u8::is_ascii_alphabetic) { ((read_le_u32(line, 0) ^ read_le_u32(name, 0)) & !0x2020_2020) == 0 } else { name_eq_ci_unchecked(&line[..nlen], name) && !has_header_name_delim(name) };
    matched.then(|| extract_value_span(buf, hs + nlen + 1, he))
}
#[inline]
pub(crate) fn dispatch_get_header_tier(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    if !name.is_empty() {
        dispatch_simd!(
            buf.len(),
            avx512: if end.saturating_sub(pos) >= 64 { return get_header_avx512(buf, pos, end, name, pre); } else { return get_header_avx2_pre(buf, pos, end, name, pre); },
            avx2: return get_header_avx2_pre(buf, pos, end, name, pre),
            sse42: if allow_sse2_fast() { return get_header_sse42(buf, pos, end, name, pre); },
            neon: return get_header_neon(buf, pos, end, name, pre),
            sse2: return get_header_sse42(buf, pos, end, name, pre)
        );
    }
    let _ = pre;
    get_header_swar(buf, pos, end, name)
}
#[inline(never)]
pub(crate) fn get_header_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    let pre = if name.is_empty() { (0, 0, 0, 0) } else { name_pre(name) };
    dispatch_get_header_tier(buf, hs, he, name, pre).map(|(sp, _)| sp).filter(|_| !has_header_name_delim(name))
}
#[inline]
pub(crate) fn next_header_match(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    first_line_match_fast(buf, pos, end, name).or_else(|| dispatch_get_header_tier(buf, pos, end, name, pre))
}
/// # Safety
/// Caller must verify CPU features required by `B` and `buf.len() >= B::LANES`, `he <= buf.len()`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn next_header_matches_batch_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
    let (nlen, cap, mut cnt) = (name.len(), out.len(), 0usize);
    if cap == 0 || hs >= he || he > buf.len() || buf.len() < B::LANES {
        return (0, he);
    }
    let (tot, ptr, mut bp) = (buf.len(), buf.as_ptr(), hs);
    // SAFETY: Caller verified CPU feature support for `B`.
    let vecs = unsafe { (B::splat(10), B::splat(fm0), B::splat(t0)) };
    while bp < he {
        let (at, vm, next_bp) = if bp + B::LANES <= he {
            (bp, B::FULL_MASK, bp + B::LANES)
        } else if let Some((abp, vm)) = tier_tail_window::<B>(bp, hs, he, tot) {
            (abp, vm, he)
        } else {
            break;
        };
        bp = next_bp;
        // SAFETY: `at + B::LANES <= tot == buf.len()` and CPU feature support for `B` verified by caller.
        let mut cand = unsafe { header_cand_mask::<B>(buf, ptr, at, hs, vecs, vm) };
        while cand != 0 {
            let pos = at + cand.trailing_zeros() as usize;
            cand &= cand - 1;
            if pos + nlen < he && (buf[pos + nlen - 1] | lf0) == lt0 && buf[pos + nlen] == b':' && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
                // SAFETY: `he <= buf.len()` and CPU feature support for `B` verified by caller.
                let (sp, le) = unsafe { extract_value_span_tier::<B>(buf, pos + nlen + 1, he) };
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
                let rel = nxt.saturating_sub(at);
                if rel < B::LANES {
                    cand &= !((1u64 << rel) - 1);
                } else {
                    break;
                }
            }
        }
    }
    (cnt, he)
}
#[inline(never)]
pub fn next_header_matches_batch(buf: &[u8], mut pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span; 8]) -> (usize, usize) {
    let mut cnt = 0usize;
    while cnt < 8 && pos < end {
        let Some((sp, le)) = first_line_match_fast(buf, pos, end, name) else { break };
        (out[cnt], cnt, pos) = (sp, cnt + 1, advance_eol_idx(buf, le, end));
    }
    if cnt >= 8 || pos >= end {
        return (cnt, pos);
    }
    if !name.is_empty() {
        dispatch_simd!(
            buf.len(),
            avx512: { let (a, np) = next_header_matches_batch_avx512(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + a, np); },
            avx2: { let (a, np) = next_header_matches_batch_avx2(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + a, np); },
            sse42: { let (a, np) = next_header_matches_batch_sse42(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + a, np); },
            neon: { let (a, np) = next_header_matches_batch_neon(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + a, np); },
            sse2: { let (a, np) = next_header_matches_batch_sse42(buf, pos, end, name, pre, &mut out[cnt..]); return (cnt + a, np); }
        );
    }
    while cnt < 8 && pos < end {
        let Some((sp, le)) = next_header_match(buf, pos, end, name, pre) else { return (cnt, end) };
        (out[cnt], cnt, pos) = (sp, cnt + 1, advance_eol_idx(buf, le, end));
    }
    (cnt, pos)
}
